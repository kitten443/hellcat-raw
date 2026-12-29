package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const dialTimeout = 10 * time.Second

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

func dialUpstream(ctx context.Context, ep *Endpoint) (net.Conn, error) {
	if ep.Mode == "ws" {
		return dialWebSocket(ctx, ep)
	}
	dialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", ep.address())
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
	return tlsConn, nil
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
