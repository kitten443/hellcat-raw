// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// XHTTP wire behavior follows Xray-core (MPL-2.0).

package hellcat

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
)

const (
	xhttpModeAuto      = "auto"
	xhttpModePacketUp  = "packet-up"
	xhttpModeStreamUp  = "stream-up"
	xhttpModeStreamOne = "stream-one"
)

type xhttpConn struct {
	ctx    context.Context
	cancel context.CancelFunc

	uploadClient    *http.Client
	downloadClient  *http.Client
	uploadCarrier   *xhttpCarrier
	downloadCarrier *xhttpCarrier
	uploadPool      *xhttpPool
	downloadPool    *xhttpPool
	sameCarrier     bool

	mode         string
	cfg          *XHTTPConfig
	downloadCfg  *XHTTPConfig
	uploadBase   *url.URL
	downloadBase *url.URL
	sessionID    string

	uploadPipe     *io.PipeWriter
	readPipe       *io.PipeReader
	downloadWriter *io.PipeWriter

	upCh chan []byte
	seq  int64

	mu     sync.Mutex
	closed bool
}

func dialXHTTP(ctx context.Context, ep *Endpoint) (net.Conn, error) {
	cfg := ep.XHTTP
	if cfg == nil {
		cfg = buildXHTTPConfigDefaults(ep)
		ep.XHTTP = cfg
	}
	mode := cfg.Mode
	if mode == "" || mode == xhttpModeAuto {
		if ep.Reality != nil {
			mode = xhttpModeStreamOne
		} else {
			mode = xhttpModePacketUp
		}
	}
	h3 := cfg.H3 && ep.Reality == nil
	useH2 := ep.TLS || ep.Reality != nil
	if h3 {
		useH2 = false
	}
	if (mode == xhttpModeStreamOne || mode == xhttpModeStreamUp) && !useH2 && !h3 {
		return nil, fmt.Errorf("xhttp: mode %q requires TLS, REALITY or HTTP/3", mode)
	}
	if ep.xhttpUploadPool == nil {
		if err := ep.initXHTTPPools(); err != nil {
			return nil, err
		}
	}
	uploadCarrier, err := ep.xhttpUploadPool.acquire()
	if err != nil {
		return nil, err
	}
	uploadBase, err := xhttpBaseURL(cfg, ep, useH2 || h3)
	if err != nil {
		ep.xhttpUploadPool.release(uploadCarrier)
		return nil, err
	}
	conn := &xhttpConn{
		uploadClient:    uploadCarrier.client,
		downloadClient:  uploadCarrier.client,
		uploadCarrier:   uploadCarrier,
		downloadCarrier: uploadCarrier,
		uploadPool:      ep.xhttpUploadPool,
		downloadPool:    ep.xhttpUploadPool,
		sameCarrier:     true,
		downloadCfg:     cfg,
		uploadBase:      uploadBase,
		downloadBase:    uploadBase,
		mode:            mode,
		cfg:             cfg,
	}
	conn.ctx, conn.cancel = context.WithCancel(context.Background())

	if cfg.Download != nil {
		if mode == xhttpModeStreamOne {
			ep.xhttpUploadPool.release(uploadCarrier)
			conn.cancel()
			return nil, fmt.Errorf("xhttp: downloadSettings cannot be used with stream-one")
		}
		dl := cfg.Download
		dlEp := &Endpoint{
			Proto:     "xhttp",
			Server:    dl.Server,
			Port:      dl.Port,
			TLS:       dl.UseTLS,
			SNI:       dl.SNI,
			Insecure:  ep.Insecure || dl.Insecure,
			Upstreams: ep.Upstreams,
		}
		if ep.xhttpDownloadPool == nil {
			ep.xhttpUploadPool.release(uploadCarrier)
			conn.cancel()
			return nil, fmt.Errorf("xhttp: download client pool is not initialized")
		}
		downloadCarrier, err := ep.xhttpDownloadPool.acquire()
		if err != nil {
			ep.xhttpUploadPool.release(uploadCarrier)
			conn.cancel()
			return nil, err
		}
		downloadBase, err := xhttpBaseURL(dl.Config, dlEp, dl.UseTLS || dl.H3)
		if err != nil {
			ep.xhttpDownloadPool.release(downloadCarrier)
			ep.xhttpUploadPool.release(uploadCarrier)
			conn.cancel()
			return nil, err
		}
		conn.downloadClient = downloadCarrier.client
		conn.downloadCarrier = downloadCarrier
		conn.downloadPool = ep.xhttpDownloadPool
		conn.sameCarrier = false
		conn.downloadCfg = dl.Config
		conn.downloadBase = downloadBase
	}

	if mode != xhttpModeStreamOne {
		conn.sessionID = cfg.newSessionID()
	}

	switch mode {
	case xhttpModeStreamOne:
		conn.startStreamOne()
	case xhttpModeStreamUp:
		conn.startStreamUp()
	case xhttpModePacketUp:
		conn.startPacketUp()
	default:
		conn.closeClients()
		conn.cancel()
		return nil, fmt.Errorf("xhttp: unknown mode %q", mode)
	}
	return conn, nil
}

func (c *xhttpConn) startStreamOne() {
	uploadReader, uploadWriter := io.Pipe()
	readPipe, readWriter := io.Pipe()
	c.uploadPipe = uploadWriter
	c.readPipe = readPipe
	c.downloadWriter = readWriter
	go func() {
		req, err := xhttpNewRequest(c.ctx, c.cfg.UplinkHTTPMethod, c.uploadBase, c.cfg, "", "", uploadReader, true, nil)
		if err != nil {
			_ = readWriter.CloseWithError(err)
			return
		}
		resp, err := c.uploadClient.Do(req)
		if err != nil {
			_ = readWriter.CloseWithError(err)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			_ = readWriter.CloseWithError(fmt.Errorf("xhttp: stream-one status %s", resp.Status))
			return
		}
		_, err = io.Copy(readWriter, resp.Body)
		_ = readWriter.CloseWithError(err)
	}()
}

func (c *xhttpConn) startDownload() {
	go func() {
		req, err := xhttpNewRequest(c.ctx, http.MethodGet, c.downloadBase, c.downloadCfg, c.sessionID, "", nil, false, nil)
		if err != nil {
			_ = c.downloadWriter.CloseWithError(err)
			return
		}
		resp, err := c.downloadClient.Do(req)
		if err != nil {
			_ = c.downloadWriter.CloseWithError(err)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			_ = c.downloadWriter.CloseWithError(fmt.Errorf("xhttp: download status %s", resp.Status))
			return
		}
		_, err = io.Copy(c.downloadWriter, resp.Body)
		_ = c.downloadWriter.CloseWithError(err)
	}()
}

func (c *xhttpConn) startStreamUp() {
	uploadReader, uploadWriter := io.Pipe()
	readPipe, readWriter := io.Pipe()
	c.uploadPipe = uploadWriter
	c.readPipe = readPipe
	c.downloadWriter = readWriter
	c.startDownload()
	go func() {
		req, err := xhttpNewRequest(c.ctx, c.cfg.UplinkHTTPMethod, c.uploadBase, c.cfg, c.sessionID, "", uploadReader, true, nil)
		if err != nil {
			_ = uploadReader.CloseWithError(err)
			return
		}
		resp, err := c.uploadClient.Do(req)
		if err != nil {
			_ = uploadReader.CloseWithError(err)
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()
}

func (c *xhttpConn) startPacketUp() {
	readPipe, readWriter := io.Pipe()
	c.readPipe = readPipe
	c.downloadWriter = readWriter
	buffered := c.cfg.ScMaxBufferedPosts
	if buffered <= 0 {
		buffered = 30
	}
	c.upCh = make(chan []byte, buffered)
	c.startDownload()
	go c.uploadLoop()
}

func (c *xhttpConn) uploadLoop() {
	for {
		select {
		case <-c.ctx.Done():
			return
		case data, ok := <-c.upCh:
			if !ok {
				return
			}
			if err := c.postPackets(data); err != nil {
				if c.downloadWriter != nil {
					_ = c.downloadWriter.CloseWithError(err)
				}
				return
			}
		}
	}
}

func (c *xhttpConn) postPackets(data []byte) error {
	maxChunk := c.cfg.ScMaxEachPostBytes.To
	if maxChunk <= 0 {
		maxChunk = 1000000
	}
	method := c.cfg.UplinkHTTPMethod
	if method == "" {
		method = http.MethodPost
	}
	for len(data) > 0 {
		n := len(data)
		if n > maxChunk {
			n = maxChunk
		}
		chunk := data[:n]
		data = data[n:]
		if c.seq > 0 {
			if delay := c.cfg.ScMinPostsIntervalMs.rand(); delay > 0 {
				select {
				case <-c.ctx.Done():
					return c.ctx.Err()
				case <-time.After(time.Duration(delay) * time.Millisecond):
				}
			}
		}
		seq := c.seq
		c.seq++
		req, err := xhttpNewRequest(c.ctx, method, c.uploadBase, c.cfg, c.sessionID, strconv.FormatInt(seq, 10), nil, false, chunk)
		if err != nil {
			return err
		}
		resp, err := c.uploadClient.Do(req)
		if err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("xhttp: packet-up upload status %s", resp.Status)
		}
	}
	return nil
}

func xhttpNewRequest(ctx context.Context, method string, base *url.URL, cfg *XHTTPConfig, sessionID, seq string, body io.Reader, stream bool, packetData []byte) (*http.Request, error) {
	u := *base
	var bodyReader io.Reader = body
	if packetData != nil {
		placement := cfg.UplinkDataPlacement
		if placement == "" || placement == "auto" {
			placement = "body"
		}
		if placement == "body" {
			bodyReader = bytes.NewReader(packetData)
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bodyReader)
	if err != nil {
		return nil, err
	}
	for key, value := range cfg.Headers {
		req.Header.Set(key, value)
	}
	if packetData != nil {
		placement := cfg.UplinkDataPlacement
		if placement == "" || placement == "auto" {
			placement = "body"
		}
		switch placement {
		case "header":
			for key, value := range xhttpEncodeHeaderPayload(packetData, cfg) {
				req.Header.Set(key, value)
			}
		case "cookie":
			xhttpAddCookiePayload(req, packetData, cfg)
		case "body":
			req.ContentLength = int64(len(packetData))
		}
	}
	if stream && body != nil && !cfg.NoGRPCHeader {
		req.Header.Set("Content-Type", "application/grpc")
	}
	xhttpApplyPadding(req, cfg)
	xhttpApplyMeta(req, cfg, sessionID, seq)
	return req, nil
}

func base64RawURLEncode(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

func xhttpAddCookiePayload(req *http.Request, data []byte, cfg *XHTTPConfig) {
	encoded := base64RawURLEncode(data)
	key := cfg.UplinkDataKey
	if key == "" {
		key = "x_data"
	}
	chunkRange := cfg.UplinkChunkSize
	if !chunkRange.isSet() {
		chunkRange = xhttpRange{2048, 3072}
	}
	for i := 0; len(encoded) > 0; i++ {
		size := chunkRange.rand()
		if size > len(encoded) {
			size = len(encoded)
		}
		req.AddCookie(&http.Cookie{Name: fmt.Sprintf("%s_%d", key, i), Value: encoded[:size]})
		encoded = encoded[size:]
	}
}

func xhttpApplyPadding(req *http.Request, cfg *XHTTPConfig) {
	placement := cfg.XPaddingPlacement
	key := cfg.XPaddingKey
	header := cfg.XPaddingHeader
	method := cfg.XPaddingMethod
	if !cfg.XPaddingObfsMode {
		placement = "queryInHeader"
		key = "x_padding"
		header = "Referer"
		method = "repeat-x"
	}
	if key == "" {
		key = "x_padding"
	}
	if header == "" {
		header = "X-Padding"
	}
	value := xhttpGeneratePadding(method, cfg.XPaddingBytes.rand())
	switch placement {
	case "query":
		q := req.URL.Query()
		q.Set(key, value)
		req.URL.RawQuery = q.Encode()
	case "header":
		req.Header.Set(header, value)
	case "cookie":
		req.AddCookie(&http.Cookie{Name: key, Value: value})
	default: // queryInHeader
		u := *req.URL
		u.RawQuery = key + "=" + value
		req.Header.Set(header, u.String())
	}
}

func xhttpApplyMeta(req *http.Request, cfg *XHTTPConfig, sessionID, seq string) {
	if sessionID != "" {
		xhttpApplyPlacement(req, cfg.SessionIDPlacement, cfg.SessionIDKey, sessionID)
	}
	if seq != "" {
		xhttpApplyPlacement(req, cfg.SeqPlacement, cfg.SeqKey, seq)
	}
}

func xhttpApplyPlacement(req *http.Request, placement, key, value string) {
	switch placement {
	case "query":
		q := req.URL.Query()
		q.Set(key, value)
		req.URL.RawQuery = q.Encode()
	case "header":
		req.Header.Set(key, value)
	case "cookie":
		req.AddCookie(&http.Cookie{Name: key, Value: value})
	default: // path
		appendXHTTPPathValue(req.URL, value)
	}
}

func appendXHTTPPathValue(u *url.URL, value string) {
	if u.Path == "" {
		u.Path = "/"
	}
	if strings.HasSuffix(u.Path, "/") {
		u.Path += value
	} else {
		u.Path += "/" + value
	}
}

func xhttpBaseURL(cfg *XHTTPConfig, ep *Endpoint, secure bool) (*url.URL, error) {
	scheme := "http"
	if secure {
		scheme = "https"
	}
	host := cfg.Host
	if host == "" {
		host = ep.Server
	}
	path, query := cfg.basePath()
	return &url.URL{Scheme: scheme, Host: host, Path: path, RawQuery: query}, nil
}

func newXHTTPClient(ep *Endpoint, useH2, useH3 bool) (*http.Client, func(), error) {
	if useH3 {
		if ep.Reality != nil {
			return nil, nil, fmt.Errorf("xhttp: REALITY uses HTTP/2, not HTTP/3")
		}
		if !ep.TLS {
			return nil, nil, fmt.Errorf("xhttp: HTTP/3 requires TLS")
		}
		if len(ep.Upstreams) > 0 {
			return nil, nil, fmt.Errorf("xhttp: HTTP/3 cannot use -proxy chains")
		}
		udpAddr, err := net.ResolveUDPAddr("udp", ep.address())
		if err != nil {
			return nil, nil, err
		}
		udpConn, err := net.ListenUDP("udp", nil)
		if err != nil {
			return nil, nil, err
		}
		quicTr := &quic.Transport{Conn: udpConn}
		tlsCfg := proxyTLSConfig(ep)
		tlsCfg.NextProtos = []string{"h3"}
		transport := &http3.Transport{
			TLSClientConfig: tlsCfg,
			QUICConfig: &quic.Config{
				KeepAlivePeriod: 15 * time.Second,
				MaxIdleTimeout:  30 * time.Second,
			},
			Dial: func(ctx context.Context, _ string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
				return quicTr.Dial(ctx, udpAddr, tlsCfg, cfg)
			},
		}
		closer := func() {
			_ = transport.Close()
			quicTr.Close()
			_ = udpConn.Close()
		}
		return &http.Client{Transport: transport}, closer, nil
	}
	if useH2 {
		transport := &http2.Transport{
			DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
				if ep.Reality != nil {
					return dialREALITY(ctx, ep, []string{"h2"})
				}
				conn, err := dialServerTCP(ctx, ep)
				if err != nil {
					return nil, err
				}
				cfg := proxyTLSConfig(ep)
				cfg.NextProtos = []string{"h2"}
				tlsConn := tls.Client(conn, cfg)
				hctx, cancel := context.WithTimeout(ctx, dialTimeout)
				defer cancel()
				if err := tlsConn.HandshakeContext(hctx); err != nil {
					_ = conn.Close()
					return nil, fmt.Errorf("xhttp TLS handshake: %w", err)
				}
				return tlsConn, nil
			},
		}
		transport.DisableCompression = true
		return &http.Client{Transport: transport}, transport.CloseIdleConnections, nil
	}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialServerTCP(ctx, ep)
		},
		DisableCompression: true,
		ForceAttemptHTTP2:  false,
	}
	return &http.Client{Transport: transport}, transport.CloseIdleConnections, nil
}

func (c *xhttpConn) Read(p []byte) (int, error) {
	return c.readPipe.Read(p)
}

func (c *xhttpConn) Write(p []byte) (int, error) {
	if c.mode == xhttpModePacketUp {
		data := append([]byte(nil), p...)
		select {
		case <-c.ctx.Done():
			return 0, context.Canceled
		case c.upCh <- data:
			return len(p), nil
		}
	}
	if c.uploadPipe == nil {
		return 0, fmt.Errorf("xhttp: upload stream is closed")
	}
	return c.uploadPipe.Write(p)
}

func (c *xhttpConn) closeClients() {
	if !c.sameCarrier && c.downloadCarrier != nil && c.downloadPool != nil {
		c.downloadPool.release(c.downloadCarrier)
	}
	if c.uploadCarrier != nil && c.uploadPool != nil {
		c.uploadPool.release(c.uploadCarrier)
	}
}

func (c *xhttpConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.mu.Unlock()
	c.cancel()
	if c.uploadPipe != nil {
		_ = c.uploadPipe.Close()
	}
	if c.readPipe != nil {
		_ = c.readPipe.Close()
	}
	c.closeClients()
	return nil
}

func (c *xhttpConn) LocalAddr() net.Addr              { return xhttpAddr("local") }
func (c *xhttpConn) RemoteAddr() net.Addr             { return xhttpAddr("remote") }
func (c *xhttpConn) SetDeadline(time.Time) error      { return nil }
func (c *xhttpConn) SetReadDeadline(time.Time) error  { return nil }
func (c *xhttpConn) SetWriteDeadline(time.Time) error { return nil }

type xhttpAddr string

func (a xhttpAddr) Network() string { return "xhttp" }
func (a xhttpAddr) String() string  { return string(a) }
