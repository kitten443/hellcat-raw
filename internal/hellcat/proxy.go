package hellcat

import (
	"context"
	"fmt"
	"net"
	"strconv"

	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/vmess"
	"github.com/Asutorufa/yuhaiin/pkg/protos/node/protocol"
	hyclient "github.com/apernet/hysteria/core/v2/client"
	"github.com/apernet/hysteria/extras/v2/obfs"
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
	ep       *Endpoint
	uuid     [16]byte
	vmess    netapi.Proxy
	ss       *sscore.TCPClient
	hysteria hyclient.Client
}

func newProxy(ctx context.Context, ep *Endpoint) (Proxy, error) {
	if ep.Proxy != nil {
		chain := make([]ProxySpec, 0, len(ep.Upstreams)+1)
		chain = append(chain, ep.Upstreams...)
		chain = append(chain, *ep.Proxy)
		return &directProxy{chain: chain}, nil
	}
	if len(ep.Upstreams) > 0 && (ep.Proto == "hysteria2" || ep.Proto == "masque") {
		return nil, fmt.Errorf("%s uses UDP/QUIC and cannot be chained through TCP proxy -proxy", ep.Proto)
	}
	if ep.Mode == "xhttp" {
		if err := ep.initXHTTPPools(); err != nil {
			return nil, err
		}
	}
	if ep.Mode == "grpc" {
		gt, err := newGRPCTransport(ep)
		if err != nil {
			return nil, fmt.Errorf("grpc: %w", err)
		}
		ep.grpc = gt
	}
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
	case "hysteria2":
		hysteriaClient, err := newHysteria2Client(ep)
		if err != nil {
			return nil, fmt.Errorf("hysteria2: %w", err)
		}
		p.hysteria = hysteriaClient
	case "masque":
		return newMasqueProxy(ctx, ep)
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
	case "hysteria2":
		conn, err := p.hysteria.TCP(addr)
		if err != nil {
			return nil, fmt.Errorf("hysteria2 dial: %w", err)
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
	if p.ep.Proto == "vless" && p.ep.Encryption != nil {
		encrypted, err := p.ep.Encryption.Handshake(upstream)
		if err != nil {
			_ = upstream.Close()
			return nil, fmt.Errorf("vless encryption handshake: %w", err)
		}
		upstream = encrypted
	}
	var request []byte
	switch p.ep.Proto {
	case "vless":
		request, err = buildVLESSRequest(p.uuid, host, uint16(port), p.ep.Flow)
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
		conn := newVLESSConn(upstream)
		if p.ep.Flow == "xtls-rprx-vision" {
			return newVisionConn(conn, p.uuid), nil
		}
		return conn, nil
	}
	return upstream, nil
}

func (p *endpointProxy) Close() error {
	if p.ep.xhttpUploadPool != nil {
		p.ep.xhttpUploadPool.close()
	}
	if p.ep.xhttpDownloadPool != nil {
		p.ep.xhttpDownloadPool.close()
	}
	if p.ep.grpc != nil {
		p.ep.grpc.close()
	}
	if p.hysteria != nil {
		return p.hysteria.Close()
	}
	return nil
}

// hysteriaConnFactory makes the UDP socket used by Hysteria2, optionally
// wrapped in Salamander obfuscation.
type hysteriaConnFactory struct {
	obfs string
	psk  []byte
}

func (f *hysteriaConnFactory) New(net.Addr) (net.PacketConn, error) {
	conn, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, err
	}
	if f.obfs == "" {
		return conn, nil
	}
	if f.obfs != "salamander" {
		_ = conn.Close()
		return nil, fmt.Errorf("unsupported obfs %q", f.obfs)
	}
	wrapped, err := obfs.WrapPacketConnSalamander(conn, f.psk)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return wrapped, nil
}

func newHysteria2Client(ep *Endpoint) (hyclient.Client, error) {
	serverAddr, err := net.ResolveUDPAddr("udp", ep.address())
	if err != nil {
		return nil, err
	}
	cfg := &hyclient.Config{
		ConnFactory: &hysteriaConnFactory{obfs: ep.Obfs, psk: []byte(ep.ObfsPassword)},
		ServerAddr:  serverAddr,
		Auth:        ep.Password,
		TLSConfig: hyclient.TLSConfig{
			ServerName:         ep.SNI,
			InsecureSkipVerify: ep.Insecure, //nolint:gosec
		},
	}
	client, _, err := hyclient.NewClient(cfg)
	if err != nil {
		return nil, err
	}
	return client, nil
}
