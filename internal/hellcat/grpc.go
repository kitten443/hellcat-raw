// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// gRPC transport wire format follows Xray-core (MPL-2.0).

package hellcat

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/encoding/protowire"
)

// hunkMessage is the protobuf message used by Xray's gRPC transport:
//
//	message Hunk { bytes data = 1; }
type hunkMessage struct {
	Data []byte
}

type hunkCodec struct{}

func (hunkCodec) Name() string { return "xray-hunk" }

func (hunkCodec) Marshal(v interface{}) ([]byte, error) {
	msg, ok := v.(*hunkMessage)
	if !ok {
		return nil, fmt.Errorf("xray-hunk: unexpected message type %T", v)
	}
	out := protowire.AppendTag(nil, 1, protowire.BytesType)
	out = protowire.AppendBytes(out, msg.Data)
	return out, nil
}

func (hunkCodec) Unmarshal(data []byte, v interface{}) error {
	msg, ok := v.(*hunkMessage)
	if !ok {
		return fmt.Errorf("xray-hunk: unexpected message type %T", v)
	}
	msg.Data = nil
	for len(data) > 0 {
		num, typ, n := protowire.ConsumeTag(data)
		if n < 0 {
			return protowire.ParseError(n)
		}
		data = data[n:]
		if num == 1 && typ == protowire.BytesType {
			value, m := protowire.ConsumeBytes(data)
			if m < 0 {
				return protowire.ParseError(m)
			}
			msg.Data = append(msg.Data, value...)
			data = data[m:]
			continue
		}
		m := protowire.ConsumeFieldValue(num, typ, data)
		if m < 0 {
			return protowire.ParseError(m)
		}
		data = data[m:]
	}
	return nil
}

type grpcTransport struct {
	ctx     context.Context
	cancel  context.CancelFunc
	cc      *grpc.ClientConn
	service string
}

func newGRPCTransport(ep *Endpoint) (*grpcTransport, error) {
	service := ep.ServiceName
	if service == "" {
		service = "GunService"
	}
	ctx, cancel := context.WithCancel(context.Background())
	opts := []grpc.DialOption{
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(dctx context.Context, _ string) (net.Conn, error) {
			if ep.Reality != nil {
				return dialREALITY(dctx, ep, []string{"h2"})
			}
			conn, err := dialServerTCP(dctx, ep)
			if err != nil {
				return nil, err
			}
			if ep.TLS {
				cfg := proxyTLSConfig(ep)
				cfg.NextProtos = []string{"h2"}
				tlsConn := tls.Client(conn, cfg)
				if err := tlsConn.HandshakeContext(dctx); err != nil {
					_ = conn.Close()
					return nil, fmt.Errorf("gRPC TLS handshake: %w", err)
				}
				return tlsConn, nil
			}
			return conn, nil
		}),
	}
	if ep.Authority != "" {
		opts = append(opts, grpc.WithAuthority(ep.Authority))
	}
	cc, err := grpc.NewClient("passthrough:///"+ep.address(), opts...)
	if err != nil {
		cancel()
		return nil, err
	}
	return &grpcTransport{ctx: ctx, cancel: cancel, cc: cc, service: service}, nil
}

func (t *grpcTransport) open() (net.Conn, error) {
	streamCtx, cancel := context.WithCancel(t.ctx)
	stream, err := t.cc.NewStream(streamCtx, &grpc.StreamDesc{
		ServerStreams: true,
		ClientStreams: true,
	}, "/"+t.service+"/Tun", grpc.ForceCodec(hunkCodec{}))
	if err != nil {
		cancel()
		return nil, err
	}
	return &grpcStreamConn{stream: stream, cancel: cancel}, nil
}

func (t *grpcTransport) close() {
	t.cancel()
	_ = t.cc.Close()
}

type grpcStreamConn struct {
	stream    grpc.ClientStream
	cancel    context.CancelFunc
	sendMu    sync.Mutex
	recvMu    sync.Mutex
	recvBuf   []byte
	closed    atomic.Bool
	closeOnce sync.Once
}

func (c *grpcStreamConn) Read(p []byte) (int, error) {
	c.recvMu.Lock()
	defer c.recvMu.Unlock()
	for {
		if len(c.recvBuf) > 0 {
			n := copy(p, c.recvBuf)
			c.recvBuf = c.recvBuf[n:]
			return n, nil
		}
		if len(p) == 0 {
			return 0, nil
		}
		var msg hunkMessage
		if err := c.stream.RecvMsg(&msg); err != nil {
			if err == io.EOF {
				return 0, io.EOF
			}
			return 0, err
		}
		c.recvBuf = msg.Data
	}
}

func (c *grpcStreamConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	if err := c.stream.SendMsg(&hunkMessage{Data: append([]byte(nil), p...)}); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *grpcStreamConn) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		c.cancel()
	})
	return nil
}

func (c *grpcStreamConn) LocalAddr() net.Addr              { return grpcAddr("local") }
func (c *grpcStreamConn) RemoteAddr() net.Addr             { return grpcAddr("remote") }
func (c *grpcStreamConn) SetDeadline(time.Time) error      { return nil }
func (c *grpcStreamConn) SetReadDeadline(time.Time) error  { return nil }
func (c *grpcStreamConn) SetWriteDeadline(time.Time) error { return nil }

type grpcAddr string

func (a grpcAddr) Network() string { return "grpc" }
func (a grpcAddr) String() string  { return string(a) }
