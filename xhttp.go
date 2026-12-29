// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// XHTTP wire behavior follows Xray-core (MPL-2.0).

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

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

	client *http.Client
	closer func()

	mode       string
	uploadPipe *io.PipeWriter
	readPipe   *io.PipeReader

	upCh   chan []byte
	psBase *url.URL
	seq    int64
	mu     sync.Mutex
	closed bool
}

func dialXHTTP(ctx context.Context, ep *Endpoint) (net.Conn, error) {
	mode := ep.XHTTPMode
	if mode == "" || mode == xhttpModeAuto {
		if ep.Reality != nil {
			mode = xhttpModeStreamOne
		} else {
			mode = xhttpModePacketUp
		}
	}
	useH2 := ep.TLS || ep.Reality != nil
	if (mode == xhttpModeStreamOne || mode == xhttpModeStreamUp) && !useH2 {
		return nil, fmt.Errorf("xhttp: mode %q requires TLS or REALITY", mode)
	}
	client, closeClient, err := newXHTTPClient(ep, useH2)
	if err != nil {
		return nil, err
	}
	conn := &xhttpConn{
		client: client,
		closer: closeClient,
		mode:   mode,
	}
	conn.ctx, conn.cancel = context.WithCancel(context.Background())

	scheme := "http"
	if useH2 {
		scheme = "https"
	}
	host := ep.WSHost
	if host == "" {
		if ep.TLS || ep.Reality != nil {
			host = ep.SNI
		} else {
			host = ep.Server
		}
	}
	if host == "" {
		host = ep.Server
	}
	path, rawQuery := splitXHTTPPath(ep.WSPath)
	base := &url.URL{Scheme: scheme, Host: host, Path: path, RawQuery: rawQuery}
	sessionID := ""
	if mode != xhttpModeStreamOne {
		sessionID = newXHTTPSessionID()
	}
	streamBase := xhttpRequestURL(base)

	switch mode {
	case xhttpModeStreamOne:
		uploadReader, uploadWriter := io.Pipe()
		readPipe, readWriter := io.Pipe()
		conn.uploadPipe = uploadWriter
		conn.readPipe = readPipe
		go func() {
			req, err := http.NewRequestWithContext(conn.ctx, http.MethodPost, streamBase, uploadReader)
			if err != nil {
				_ = readWriter.CloseWithError(err)
				return
			}
			req.Header.Set("Content-Type", "application/grpc")
			resp, err := client.Do(req)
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
	case xhttpModeStreamUp:
		uploadReader, uploadWriter := io.Pipe()
		readPipe, readWriter := io.Pipe()
		conn.uploadPipe = uploadWriter
		conn.readPipe = readPipe
		downloadURL := xhttpRequestURL(appendXHTTPPath(base, sessionID, ""))
		go func() {
			req, err := http.NewRequestWithContext(conn.ctx, http.MethodGet, downloadURL, nil)
			if err != nil {
				_ = readWriter.CloseWithError(err)
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				_ = readWriter.CloseWithError(err)
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				_ = readWriter.CloseWithError(fmt.Errorf("xhttp: stream-up download status %s", resp.Status))
				return
			}
			_, err = io.Copy(readWriter, resp.Body)
			_ = readWriter.CloseWithError(err)
		}()
		uploadURL := xhttpRequestURL(appendXHTTPPath(base, sessionID, ""))
		go func() {
			req, err := http.NewRequestWithContext(conn.ctx, http.MethodPost, uploadURL, uploadReader)
			if err != nil {
				_ = uploadReader.CloseWithError(err)
				return
			}
			req.Header.Set("Content-Type", "application/grpc")
			resp, err := client.Do(req)
			if err != nil {
				_ = uploadReader.CloseWithError(err)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}()
	case xhttpModePacketUp:
		readPipe, readWriter := io.Pipe()
		conn.readPipe = readPipe
		conn.upCh = make(chan []byte, 32)
		downloadURL := xhttpRequestURL(appendXHTTPPath(base, sessionID, ""))
		go func() {
			req, err := http.NewRequestWithContext(conn.ctx, http.MethodGet, downloadURL, nil)
			if err != nil {
				_ = readWriter.CloseWithError(err)
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				_ = readWriter.CloseWithError(err)
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				_ = readWriter.CloseWithError(fmt.Errorf("xhttp: packet-up download status %s", resp.Status))
				return
			}
			_, err = io.Copy(readWriter, resp.Body)
			_ = readWriter.CloseWithError(err)
		}()
		conn.psBase = appendXHTTPPath(base, sessionID, "")
		go conn.uploadLoop()
	default:
		closeClient()
		conn.cancel()
		return nil, fmt.Errorf("xhttp: unknown mode %q", mode)
	}
	return conn, nil
}

func newXHTTPClient(ep *Endpoint, useH2 bool) (*http.Client, func(), error) {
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

func splitXHTTPPath(raw string) (string, string) {
	if raw == "" {
		return "/", ""
	}
	if !strings.HasPrefix(raw, "/") {
		raw = "/" + raw
	}
	path, query := raw, ""
	if idx := strings.Index(raw, "?"); idx >= 0 {
		path, query = raw[:idx], raw[idx+1:]
	}
	if !strings.HasSuffix(path, "/") {
		path += "/"
	}
	return path, query
}

func appendXHTTPPath(base *url.URL, sessionID, seq string) *url.URL {
	out := *base
	path := out.Path
	if path == "" {
		path = "/"
	}
	if sessionID != "" {
		if strings.HasSuffix(path, "/") {
			path += sessionID
		} else {
			path += "/" + sessionID
		}
	}
	if seq != "" {
		if strings.HasSuffix(path, "/") {
			path += seq
		} else {
			path += "/" + seq
		}
	}
	out.Path = path
	return &out
}

func xhttpRequestURL(u *url.URL) string {
	out := *u
	q := out.Query()
	q.Set("x_padding", strings.Repeat("X", 256))
	out.RawQuery = q.Encode()
	return out.String()
}

func newXHTTPSessionID() string {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(buf[:])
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
				return
			}
		}
	}
}

func (c *xhttpConn) postPackets(data []byte) error {
	const maxChunk = 900 * 1024
	for len(data) > 0 {
		n := len(data)
		if n > maxChunk {
			n = maxChunk
		}
		chunk := data[:n]
		data = data[n:]
		c.mu.Lock()
		seq := c.seq
		c.seq++
		c.mu.Unlock()
		urlStr := xhttpRequestURL(appendXHTTPPath(c.psBase, "", strconv.FormatInt(seq, 10)))
		req, err := http.NewRequestWithContext(c.ctx, http.MethodPost, urlStr, bytes.NewReader(chunk))
		if err != nil {
			return err
		}
		req.ContentLength = int64(len(chunk))
		resp, err := c.client.Do(req)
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
	if c.closer != nil {
		c.closer()
	}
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
