package hellcat

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const dialTimeout = 10 * time.Second

// rawConnHolder keeps the underlying TCP connection visible while exposing the
// TLS/REALITY conn. XTLS Vision's direct-copy mode switches the downlink to the
// raw TCP socket once the inner TLS stream is detected; Xray does the same via
// UnwrapRawConn.
type rawConnHolder struct {
	net.Conn
	raw net.Conn
}

func (c *rawConnHolder) RawConn() net.Conn { return c.raw }

type rawConnCarrier interface {
	RawConn() net.Conn
}

func proxyTLSConfig(ep *Endpoint) *tls.Config {
	serverName := ep.SNI
	if serverName == "" {
		serverName = ep.Server
	}
	return &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: ep.Insecure, //nolint:gosec // load-testing raw clients often use self-signed nodes
		MinVersion:         tls.VersionTLS12,
	}
}

func dialServerTCP(ctx context.Context, ep *Endpoint) (net.Conn, error) {
	if len(ep.Upstreams) == 0 {
		return (&net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}).DialContext(ctx, "tcp", ep.address())
	}
	return dialProxyChain(ctx, ep.upstreamChain(), ep.address())
}

func dialUpstream(ctx context.Context, ep *Endpoint) (net.Conn, error) {
	if ep.Mode == "xhttp" {
		return dialXHTTP(ctx, ep)
	}
	if ep.Mode == "grpc" {
		if ep.grpc == nil {
			return nil, fmt.Errorf("grpc transport is not initialized")
		}
		return ep.grpc.open()
	}
	if ep.Reality != nil {
		return dialREALITY(ctx, ep, nil)
	}
	if ep.Mode == "ws" {
		return dialWebSocket(ctx, ep)
	}
	if ep.Mode == "httpupgrade" {
		return dialHTTPUpgrade(ctx, ep)
	}
	conn, err := dialServerTCP(ctx, ep)
	if err != nil {
		return nil, err
	}
	if !ep.TLS {
		return conn, nil
	}
	tlsConn := tls.Client(conn, proxyTLSConfig(ep))
	handshakeCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	if err := tlsConn.HandshakeContext(handshakeCtx); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("tls handshake: %w", err)
	}
	return &rawConnHolder{Conn: tlsConn, raw: conn}, nil
}

func dialWebSocket(ctx context.Context, ep *Endpoint) (net.Conn, error) {
	scheme := "ws"
	if ep.TLS {
		scheme = "wss"
	}
	wsURL := &url.URL{
		Scheme: scheme,
		Host:   ep.address(),
		Path:   ep.WSPath,
	}
	if wsURL.Path == "" {
		wsURL.Path = "/"
	}
	dialer := websocket.Dialer{
		HandshakeTimeout: dialTimeout,
		Proxy:            nil,
		NetDialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialServerTCP(ctx, ep)
		},
	}
	if ep.TLS {
		dialer.TLSClientConfig = proxyTLSConfig(ep)
	}
	headers := http.Header{}
	if ep.WSHost != "" {
		headers.Set("Host", ep.WSHost)
	}
	conn, resp, err := dialer.DialContext(ctx, wsURL.String(), headers)
	if err != nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		return nil, err
	}
	return newWSConn(conn), nil
}

// wsConn adapts a WebSocket to net.Conn. Xray's VLESS/VMess/Trojan
// WebSocket transports carry the protocol stream in binary messages.
type wsConn struct {
	conn    *websocket.Conn
	writeMu sync.Mutex
	reader  io.Reader
}

func newWSConn(conn *websocket.Conn) *wsConn {
	return &wsConn{conn: conn}
}

func (c *wsConn) Read(p []byte) (int, error) {
	for {
		if c.reader != nil {
			n, err := c.reader.Read(p)
			if n > 0 {
				return n, nil
			}
			if err == io.EOF {
				c.reader = nil
				continue
			}
			if err != nil {
				return 0, err
			}
			continue
		}
		_, reader, err := c.conn.NextReader()
		if err != nil {
			return 0, err
		}
		c.reader = reader
	}
}

func (c *wsConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	writer, err := c.conn.NextWriter(websocket.BinaryMessage)
	if err != nil {
		return 0, err
	}
	n, err := writer.Write(p)
	if err != nil {
		_ = writer.Close()
		return n, err
	}
	if err := writer.Close(); err != nil {
		return n, err
	}
	return n, nil
}

func (c *wsConn) Close() error {
	return c.conn.Close()
}

func (c *wsConn) LocalAddr() net.Addr {
	if conn := c.conn.UnderlyingConn(); conn != nil {
		return conn.LocalAddr()
	}
	return c.conn.LocalAddr()
}

func (c *wsConn) RemoteAddr() net.Addr {
	if conn := c.conn.UnderlyingConn(); conn != nil {
		return conn.RemoteAddr()
	}
	return c.conn.RemoteAddr()
}

func (c *wsConn) SetDeadline(t time.Time) error {
	if err := c.conn.SetReadDeadline(t); err != nil {
		return err
	}
	return c.conn.SetWriteDeadline(t)
}

func (c *wsConn) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}

func (c *wsConn) SetWriteDeadline(t time.Time) error {
	return c.conn.SetWriteDeadline(t)
}

func dialHTTPUpgrade(ctx context.Context, ep *Endpoint) (net.Conn, error) {
	conn, err := dialServerTCP(ctx, ep)
	if err != nil {
		return nil, err
	}
	if ep.TLS {
		cfg := proxyTLSConfig(ep)
		cfg.NextProtos = []string{"http/1.1"}
		tlsConn := tls.Client(conn, cfg)
		handshakeCtx, cancel := context.WithTimeout(ctx, dialTimeout)
		defer cancel()
		if err := tlsConn.HandshakeContext(handshakeCtx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("tls handshake: %w", err)
		}
		conn = tlsConn
	}
	scheme := "http"
	if ep.TLS {
		scheme = "https"
	}
	host := ep.WSHost
	if host == "" {
		if ep.TLS {
			host = ep.SNI
		} else {
			host = ep.address()
		}
	}
	u := &url.URL{Scheme: scheme, Host: ep.address(), Path: ep.WSPath}
	if u.Path == "" {
		u.Path = "/"
	}
	req := &http.Request{
		Method: http.MethodGet,
		URL:    u,
		Host:   host,
		Header: make(http.Header),
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	key := make([]byte, 16)
	if _, err := rand.Read(key); err != nil {
		_ = conn.Close()
		return nil, err
	}
	req.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString(key))
	if err := req.Write(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, req)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols ||
		!strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") ||
		!strings.EqualFold(resp.Header.Get("Connection"), "upgrade") {
		_ = conn.Close()
		return nil, fmt.Errorf("httpupgrade: unexpected response %s", resp.Status)
	}
	return &bufferedConn{Conn: conn, reader: reader}, nil
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}
