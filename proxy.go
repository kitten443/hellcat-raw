package main

import (
	"context"
	"fmt"
	"net"
	"strconv"

	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/vmess"
	"github.com/Asutorufa/yuhaiin/pkg/protos/node/protocol"
	sscore "github.com/go-gost/go-shadowsocks2/core"
	sssocks "github.com/go-gost/go-shadowsocks2/socks"
	ssutils "github.com/go-gost/go-shadowsocks2/utils"
)

// Proxy opens a TCP connection to a target through one proxy endpoint.
type Proxy interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
	Close() error
}

type endpointProxy struct {
	ep    *Endpoint
	uuid  [16]byte
	vmess netapi.Proxy
	ss    *sscore.TCPClient
}

func newProxy(ep *Endpoint) (Proxy, error) {
	p := &endpointProxy{ep: ep}
	switch ep.Proto {
	case "vless":
		uuid, err := parseUUID(ep.UUID)
		if err != nil {
			return nil, fmt.Errorf("vless: %w", err)
		}
		p.uuid = uuid
	case "trojan":
		if ep.Password == "" {
			return nil, fmt.Errorf("trojan: password is missing")
		}
	case "vmess":
		cfg := &protocol.Vmess{}
		cfg.SetUuid(ep.UUID)
		security := ep.Security
		if security == "" {
			security = "auto"
		}
		cfg.SetSecurity(security)
		cfg.SetAlterId(strconv.Itoa(ep.AlterID))
		vmessProxy, err := vmess.NewClient(cfg, &vmessUpstream{ep: ep})
		if err != nil {
			return nil, fmt.Errorf("vmess: %w", err)
		}
		p.vmess = vmessProxy
	case "ss":
		cipher, err := ssutils.PickCipher(ep.Method, ep.Password)
		if err != nil {
			return nil, fmt.Errorf("shadowsocks: %w", err)
		}
		client := sscore.NewTCPClient(sscore.ClientConfig{Cipher: cipher})
		p.ss = &client
	default:
		return nil, fmt.Errorf("unsupported protocol %q", ep.Proto)
	}
	return p, nil
}

// vmessUpstream dials the proxy server and lets yuhaiin's VMess client do the
// VMess header and AEAD framing on top of that connection.
type vmessUpstream struct {
	ep *Endpoint
}

func (u *vmessUpstream) Conn(ctx context.Context, _ netapi.Address) (net.Conn, error) {
	return dialUpstream(ctx, u.ep)
}

func (u *vmessUpstream) PacketConn(context.Context, netapi.Address) (net.PacketConn, error) {
	return nil, fmt.Errorf("vmess UDP is not implemented")
}

func (u *vmessUpstream) Dispatch(_ context.Context, addr netapi.Address) (netapi.Address, error) {
	return addr, nil
}

func (p *endpointProxy) DialContext(ctx context.Context, _ string, addr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid target %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid target port %q", portStr)
	}

	switch p.ep.Proto {
	case "vmess":
		target := netapi.ParseAddressPort("tcp", host, uint16(port))
		conn, err := p.vmess.Conn(ctx, target)
		if err != nil {
			return nil, fmt.Errorf("vmess dial: %w", err)
		}
		return conn, nil
	case "ss":
		upstream, err := dialUpstream(ctx, p.ep)
		if err != nil {
			return nil, err
		}
		target := sssocks.ParseAddr(net.JoinHostPort(host, strconv.Itoa(port)))
		if target == nil {
			_ = upstream.Close()
			return nil, fmt.Errorf("shadowsocks: invalid target address")
		}
		conn, err := p.ss.WrapConn(upstream, target)
		if err != nil {
			_ = upstream.Close()
			return nil, fmt.Errorf("shadowsocks dial: %w", err)
		}
		return conn, nil
	}

	upstream, err := dialUpstream(ctx, p.ep)
	if err != nil {
		return nil, err
	}
	var request []byte
	switch p.ep.Proto {
	case "vless":
		request, err = buildVLESSRequest(p.uuid, host, uint16(port))
	case "trojan":
		request, err = buildTrojanRequest(p.ep.Password, host, uint16(port))
	default:
		err = fmt.Errorf("unsupported protocol %q", p.ep.Proto)
	}
	if err != nil {
		_ = upstream.Close()
		return nil, err
	}
	if err := writeAll(upstream, request); err != nil {
		_ = upstream.Close()
		return nil, fmt.Errorf("%s handshake: %w", p.ep.Proto, err)
	}
	if p.ep.Proto == "vless" {
		return newVLESSConn(upstream), nil
	}
	return upstream, nil
}

func (p *endpointProxy) Close() error {
	return nil
}
