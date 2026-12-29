package hellcat

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const defaultMasquePath = "/.well-known/masque/ip/*/*/"

var defaultMasqueDNS = []string{"1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"}

func parseMasqueLink(raw string) (*Endpoint, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid masque URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "masque") {
		return nil, fmt.Errorf("not a masque:// link")
	}
	host := u.Hostname()
	if err := validateHost(host); err != nil {
		return nil, fmt.Errorf("masque: %w", err)
	}
	port, err := parsePort(u.Port(), 443)
	if err != nil {
		return nil, fmt.Errorf("masque: %w", err)
	}
	user, pass := "", ""
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	if user == "" || pass == "" {
		return nil, fmt.Errorf("masque: username and password are required (WARP is not implemented yet)")
	}
	q := u.Query()
	if q.Get("warp") != "" {
		return nil, fmt.Errorf("masque: WARP mode is not implemented yet")
	}
	security := strings.ToLower(queryValue(q, "security"))
	if security != "" && security != "tls" {
		return nil, fmt.Errorf("masque: only TLS security is supported")
	}
	alpn := lowerCSV(queryValue(q, "alpn"))
	useH3 := true
	for _, value := range alpn {
		switch value {
		case "h3":
		case "h2":
			useH3 = false
		default:
			return nil, fmt.Errorf("masque: unsupported ALPN %q", value)
		}
	}
	if !useH3 {
		return nil, fmt.Errorf("masque: HTTP/2 mode is not implemented yet (use alpn=h3)")
	}
	sni := queryValue(q, "sni")
	if sni == "" {
		sni = host
	}
	authority := queryValue(q, "host", "authority")
	if authority == "" {
		authority = sni
		if port != 443 {
			authority = net.JoinHostPort(sni, strconv.Itoa(port))
		}
	}
	path := queryValue(q, "path")
	if path == "" {
		path = defaultMasquePath
	}
	path = strings.NewReplacer(
		"{target}", "*", "{ipproto}", "*",
		"{?target,ipproto}", "?target=*&ipproto=*", "{?ipproto,target}", "?ipproto=*&target=*",
		"{&target,ipproto}", "&target=*&ipproto=*", "{&ipproto,target}", "&ipproto=*&target=*",
	).Replace(path)
	if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "{}") {
		return nil, fmt.Errorf("masque: invalid path %q", path)
	}
	remoteDNS, err := parseDNSList(queryValue(q, "remoteDNS", "remoteDns"))
	if err != nil {
		return nil, fmt.Errorf("masque: %w", err)
	}
	mtu := 1280
	if raw := queryValue(q, "mtu"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1280 || value > 65535 {
			return nil, fmt.Errorf("masque: invalid mtu %q", raw)
		}
		mtu = value
	}
	return &Endpoint{
		Proto:     "masque",
		Server:    host,
		Port:      port,
		TLS:       true,
		Insecure:  boolValue(q, "insecure", "allowInsecure"),
		SNI:       sni,
		Username:  user,
		Password:  pass,
		Authority: authority,
		Path:      path,
		RemoteDNS: remoteDNS,
		MTU:       mtu,
	}, nil
}

func lowerCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if part = strings.ToLower(strings.TrimSpace(part)); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func parseDNSList(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return append([]string(nil), defaultMasqueDNS...), nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if _, err := netip.ParseAddr(part); err != nil {
			return nil, fmt.Errorf("remoteDNS must contain IP addresses, got %q", part)
		}
		out = append(out, part)
	}
	if len(out) == 0 {
		return append([]string(nil), defaultMasqueDNS...), nil
	}
	return out, nil
}

// masqueProxy owns one MASQUE CONNECT-IP tunnel and exposes its netstack as a
// dialer. All workers share this tunnel, just like one Xray MASQUE outbound.
type masqueProxy struct {
	netstack *netstack.Net
	ipConn   *connectip.Conn
	tunDev   tun.Device
	h3       *http3.Transport
	quicConn *quic.Conn
	quicTr   *quic.Transport
	udpConn  *net.UDPConn

	closeOnce sync.Once
	closeErr  error
}

func newMasqueProxy(ctx context.Context, ep *Endpoint) (*masqueProxy, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", ep.address())
	if err != nil {
		return nil, err
	}
	udpConn, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, err
	}
	cleanup := func() {
		_ = udpConn.Close()
	}
	quicTr := &quic.Transport{Conn: udpConn}
	tlsConfig := &tls.Config{
		ServerName:         ep.SNI,
		InsecureSkipVerify: ep.Insecure, //nolint:gosec
		NextProtos:         []string{http3.NextProtoH3},
		MinVersion:         tls.VersionTLS12,
	}
	quicConfig := &quic.Config{
		EnableDatagrams:    true,
		MaxIncomingStreams: -1,
		InitialPacketSize:  1350,
		KeepAlivePeriod:    15 * time.Second,
		MaxIdleTimeout:     30 * time.Second,
	}
	quicConn, err := quicTr.Dial(ctx, udpAddr, tlsConfig, quicConfig)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("masque QUIC dial: %w", err)
	}
	h3Transport := &http3.Transport{EnableDatagrams: true, DisableCompression: true}
	h3Conn := h3Transport.NewClientConn(quicConn)
	client := connectip.NewClientConn(h3Conn)
	template, err := uritemplate.New("https://" + ep.Authority + ep.Path)
	if err != nil {
		_ = h3Transport.Close()
		_ = quicConn.CloseWithError(0, "")
		cleanup()
		return nil, fmt.Errorf("masque URL template: %w", err)
	}
	request, err := connectip.NewRequest(ctx, template)
	if err != nil {
		_ = h3Transport.Close()
		_ = quicConn.CloseWithError(0, "")
		cleanup()
		return nil, err
	}
	request.Header().Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(ep.Username+":"+ep.Password)))
	ipConn, _, err := client.Dial(request)
	if err != nil {
		_ = h3Transport.Close()
		_ = quicConn.CloseWithError(0, "")
		cleanup()
		return nil, fmt.Errorf("masque CONNECT-IP: %w", err)
	}
	if _, err := ipConn.RequestAddresses([]netip.Prefix{
		netip.PrefixFrom(netip.IPv4Unspecified(), 32),
		netip.PrefixFrom(netip.IPv6Unspecified(), 128),
	}); err != nil {
		_ = ipConn.Close()
		_ = h3Transport.Close()
		_ = quicConn.CloseWithError(0, "")
		cleanup()
		return nil, fmt.Errorf("masque address request: %w", err)
	}
	var local []netip.Addr
	for len(local) == 0 {
		assigned, err := ipConn.ReceiveAddressAssignment(ctx)
		if err != nil {
			_ = ipConn.Close()
			_ = h3Transport.Close()
			_ = quicConn.CloseWithError(0, "")
			cleanup()
			return nil, fmt.Errorf("masque address assignment: %w", err)
		}
		local = localMasqueAddrs(assigned)
	}
	dnsAddrs := make([]netip.Addr, 0, len(ep.RemoteDNS))
	for _, raw := range ep.RemoteDNS {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			continue
		}
		dnsAddrs = append(dnsAddrs, addr)
	}
	if len(dnsAddrs) == 0 {
		for _, raw := range defaultMasqueDNS {
			if addr, err := netip.ParseAddr(raw); err == nil {
				dnsAddrs = append(dnsAddrs, addr)
			}
		}
	}
	mtu := ep.MTU
	if mtu == 0 {
		mtu = 1280
	}
	tunDev, tunNet, err := netstack.CreateNetTUN(local, dnsAddrs, mtu)
	if err != nil {
		_ = ipConn.Close()
		_ = h3Transport.Close()
		_ = quicConn.CloseWithError(0, "")
		cleanup()
		return nil, fmt.Errorf("masque netstack: %w", err)
	}
	proxy := &masqueProxy{
		netstack: tunNet,
		ipConn:   ipConn,
		tunDev:   tunDev,
		h3:       h3Transport,
		quicConn: quicConn,
		quicTr:   quicTr,
		udpConn:  udpConn,
	}
	go proxy.pump()
	return proxy, nil
}

func localMasqueAddrs(assigned []connectip.AssignedAddress) []netip.Addr {
	var local []netip.Addr
	var has4, has6 bool
	for _, item := range assigned {
		if item.Rejected() {
			continue
		}
		addr := item.IPPrefix.Addr()
		if item.IPPrefix.Bits() != addr.BitLen() {
			addr = item.IPPrefix.Masked().Addr().Next()
		}
		if addr.Is4() && !has4 {
			has4 = true
			local = append(local, addr)
		} else if addr.Is6() && !has6 {
			has6 = true
			local = append(local, addr)
		}
	}
	return local
}

func (p *masqueProxy) pump() {
	go func() {
		bufs := [][]byte{make([]byte, 65535)}
		sizes := []int{0}
		for {
			if _, err := p.tunDev.Read(bufs, sizes, 0); err != nil {
				return
			}
			if sizes[0] <= 0 {
				continue
			}
			if _, err := p.ipConn.WritePacket(bufs[0][:sizes[0]]); err != nil {
				return
			}
		}
	}()
	buf := make([]byte, 65535)
	for {
		n, err := p.ipConn.ReadPacket(buf)
		if err != nil {
			return
		}
		if n <= 0 {
			continue
		}
		if _, err := p.tunDev.Write([][]byte{buf[:n]}, 0); err != nil {
			return
		}
	}
}

func (p *masqueProxy) DialContext(ctx context.Context, _, addr string) (net.Conn, error) {
	return p.netstack.DialContext(ctx, "tcp", addr)
}

func (p *masqueProxy) Close() error {
	p.closeOnce.Do(func() {
		_ = p.ipConn.Close()
		_ = p.tunDev.Close()
		_ = p.h3.Close()
		_ = p.quicConn.CloseWithError(0, "")
		p.quicTr.Close()
		p.closeErr = p.udpConn.Close()
	})
	return p.closeErr
}
