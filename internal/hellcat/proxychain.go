package hellcat

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// ProxySpec is a TCP upstream proxy: SOCKS5, SOCKS4/4a, HTTP or HTTPS.
type ProxySpec struct {
	Scheme   string // socks5, socks4, socks4a, http, https
	Host     string
	Port     int
	User     string
	Pass     string
	Insecure bool
}

func (p ProxySpec) address() string {
	return net.JoinHostPort(p.Host, strconv.Itoa(p.Port))
}

func parseProxySpec(raw string, insecure bool) (ProxySpec, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ProxySpec{}, fmt.Errorf("empty proxy address")
	}
	if !strings.Contains(raw, "://") {
		raw = "socks5://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ProxySpec{}, fmt.Errorf("invalid proxy URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "socks", "socks5", "socks5h":
		scheme = "socks5"
	case "socks4", "socks4a":
	case "http", "https":
	default:
		return ProxySpec{}, fmt.Errorf("unsupported proxy scheme %q", u.Scheme)
	}
	host := u.Hostname()
	if err := validateHost(host); err != nil {
		return ProxySpec{}, err
	}
	defaultPort := 1080
	if scheme == "http" {
		defaultPort = 8080
	}
	if scheme == "https" {
		defaultPort = 443
	}
	port, err := parsePort(u.Port(), defaultPort)
	if err != nil {
		return ProxySpec{}, err
	}
	var user, pass string
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	if scheme == "socks4" || scheme == "socks4a" {
		pass = ""
	}
	return ProxySpec{Scheme: scheme, Host: host, Port: port, User: user, Pass: pass, Insecure: insecure}, nil
}

type directProxy struct {
	ep *Endpoint
}

func (p *directProxy) DialContext(ctx context.Context, _, addr string) (net.Conn, error) {
	ups := p.ep.upstreamChain()
	chain := make([]ProxySpec, 0, len(ups)+1)
	chain = append(chain, ups...)
	chain = append(chain, *p.ep.Proxy)
	return dialProxyChain(ctx, chain, addr)
}

// upstreamChain returns the upstream hops for one new connection. In chain mode
// all entries are used; in rotation mode one entry is selected per connection
// (round-robin).
func (e *Endpoint) upstreamChain() []ProxySpec {
	if !e.ProxyRotate || len(e.Upstreams) <= 1 {
		return e.Upstreams
	}
	i := (e.upstreamNext.Add(1) - 1) % uint64(len(e.Upstreams))
	return e.Upstreams[i : i+1]
}

func (p *directProxy) Close() error { return nil }

// dialProxyChain connects to target through a chain of TCP proxies. The first
// hop is dialed directly; each subsequent hop is reached through the previous
// proxy with CONNECT / SOCKS CONNECT.
func dialProxyChain(ctx context.Context, chain []ProxySpec, target string) (net.Conn, error) {
	if len(chain) == 0 {
		return (&net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}).DialContext(ctx, "tcp", target)
	}
	var conn net.Conn
	var err error
	for i, spec := range chain {
		if i == 0 {
			conn, err = (&net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}).DialContext(ctx, "tcp", spec.address())
		} else {
			// The previous iteration already opened a tunnel to this proxy.
		}
		if err != nil {
			return nil, err
		}
		if spec.Scheme == "https" {
			tlsConn := tls.Client(conn, &tls.Config{
				ServerName:         spec.Host,
				InsecureSkipVerify: spec.Insecure, //nolint:gosec
				NextProtos:         []string{"http/1.1"},
				MinVersion:         tls.VersionTLS12,
			})
			hctx, cancel := context.WithTimeout(ctx, dialTimeout)
			err = tlsConn.HandshakeContext(hctx)
			cancel()
			if err != nil {
				_ = conn.Close()
				return nil, fmt.Errorf("proxy TLS handshake: %w", err)
			}
			conn = tlsConn
		}
		next := target
		if i+1 < len(chain) {
			next = chain[i+1].address()
		}
		switch spec.Scheme {
		case "socks5":
			conn, err = socks5Connect(conn, next, spec)
		case "socks4", "socks4a":
			conn, err = socks4Connect(conn, next, spec, spec.Scheme == "socks4a")
		case "http", "https":
			conn, err = httpConnect(conn, next, spec)
		default:
			err = fmt.Errorf("unsupported proxy scheme %q", spec.Scheme)
		}
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	return conn, nil
}

func socks5Connect(conn net.Conn, target string, spec ProxySpec) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return conn, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return conn, fmt.Errorf("invalid SOCKS5 target port %q", portStr)
	}
	methods := []byte{0x00}
	if spec.User != "" || spec.Pass != "" {
		methods = append(methods, 0x02)
	}
	greeting := append([]byte{0x05, byte(len(methods))}, methods...)
	if _, err := conn.Write(greeting); err != nil {
		return conn, err
	}
	var reply [2]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return conn, err
	}
	if reply[0] != 0x05 {
		return conn, fmt.Errorf("invalid SOCKS5 greeting reply")
	}
	switch reply[1] {
	case 0x00:
	case 0x02:
		if spec.User == "" && spec.Pass == "" {
			return conn, fmt.Errorf("SOCKS5 proxy requires authentication")
		}
		if len(spec.User) > 255 || len(spec.Pass) > 255 {
			return conn, fmt.Errorf("SOCKS5 credentials are too long")
		}
		auth := []byte{0x01, byte(len(spec.User))}
		auth = append(auth, spec.User...)
		auth = append(auth, byte(len(spec.Pass)))
		auth = append(auth, spec.Pass...)
		if _, err := conn.Write(auth); err != nil {
			return conn, err
		}
		var authReply [2]byte
		if _, err := io.ReadFull(conn, authReply[:]); err != nil {
			return conn, err
		}
		if authReply[1] != 0x00 {
			return conn, fmt.Errorf("SOCKS5 authentication failed")
		}
	default:
		return conn, fmt.Errorf("SOCKS5 proxy selected unsupported method %d", reply[1])
	}
	request := []byte{0x05, 0x01, 0x00}
	ip := net.ParseIP(host)
	if ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			request = append(request, 0x01)
			request = append(request, ip4...)
		} else {
			request = append(request, 0x04)
			request = append(request, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return conn, fmt.Errorf("SOCKS5 target domain is too long")
		}
		request = append(request, 0x03, byte(len(host)))
		request = append(request, host...)
	}
	portBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(portBytes, uint16(port))
	request = append(request, portBytes...)
	if _, err := conn.Write(request); err != nil {
		return conn, err
	}
	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return conn, err
	}
	if head[0] != 0x05 || head[1] != 0x00 {
		return conn, fmt.Errorf("SOCKS5 CONNECT failed with code %d", head[1])
	}
	var skip int
	switch head[3] {
	case 0x01:
		skip = 4
	case 0x04:
		skip = 16
	case 0x03:
		var length [1]byte
		if _, err := io.ReadFull(conn, length[:]); err != nil {
			return conn, err
		}
		skip = int(length[0])
	default:
		return conn, fmt.Errorf("SOCKS5 proxy returned unknown address type %d", head[3])
	}
	if _, err := io.CopyN(io.Discard, conn, int64(skip+2)); err != nil {
		return conn, err
	}
	return conn, nil
}

func socks4Connect(conn net.Conn, target string, spec ProxySpec, allowDomain bool) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return conn, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return conn, fmt.Errorf("invalid SOCKS4 target port %q", portStr)
	}
	ip := net.ParseIP(host)
	if ip != nil && ip.To4() == nil {
		return conn, fmt.Errorf("SOCKS4 does not support IPv6 targets")
	}
	if ip == nil && !allowDomain {
		addrs, err := net.DefaultResolver.LookupIP(context.Background(), "ip4", host)
		if err != nil || len(addrs) == 0 {
			return conn, fmt.Errorf("resolve SOCKS4 target %q: %w", host, err)
		}
		ip = addrs[0]
	}
	request := []byte{0x04, 0x01}
	portBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(portBytes, uint16(port))
	request = append(request, portBytes...)
	if ip4 := ip.To4(); ip4 != nil && ip != nil {
		request = append(request, ip4...)
	} else {
		request = append(request, 0, 0, 0, 1) // SOCKS4a: let the proxy resolve
	}
	request = append(request, spec.User...)
	request = append(request, 0)
	if ip == nil {
		request = append(request, host...)
		request = append(request, 0)
	}
	if _, err := conn.Write(request); err != nil {
		return conn, err
	}
	var reply [8]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return conn, err
	}
	if reply[1] != 0x5A {
		return conn, fmt.Errorf("SOCKS4 CONNECT failed with code %d", reply[1])
	}
	return conn, nil
}

func httpConnect(conn net.Conn, target string, spec ProxySpec) (net.Conn, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
	if spec.User != "" || spec.Pass != "" {
		token := base64.StdEncoding.EncodeToString([]byte(spec.User + ":" + spec.Pass))
		fmt.Fprintf(&b, "Proxy-Authorization: Basic %s\r\n", token)
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(conn, b.String()); err != nil {
		return conn, err
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return conn, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return conn, fmt.Errorf("HTTP proxy CONNECT failed: %s", resp.Status)
	}
	return &bufferedConn{Conn: conn, reader: reader}, nil
}

func parseProxyLink(raw string) (*Endpoint, error) {
	insecure := false
	if u, err := url.Parse(raw); err == nil {
		insecure = boolValue(u.Query(), "insecure", "allowInsecure")
	}
	spec, err := parseProxySpec(raw, insecure)
	if err != nil {
		return nil, err
	}
	return &Endpoint{
		Proto:    spec.Scheme,
		Server:   spec.Host,
		Port:     spec.Port,
		TLS:      spec.Scheme == "https",
		Insecure: insecure,
		Username: spec.User,
		Password: spec.Pass,
		Mode:     "tcp",
		Proxy:    &spec,
	}, nil
}

// stringList collects repeatable command-line values such as -proxy.
type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(value string) error {
	*s = append(*s, value)
	return nil
}

func loadProxySpecs(flags []string, file string, insecure bool) ([]ProxySpec, error) {
	specs, err := parseProxyFlags(flags, insecure)
	if err != nil {
		return nil, err
	}
	fileSpecs, err := loadProxyFile(file, insecure)
	if err != nil {
		return nil, err
	}
	return append(specs, fileSpecs...), nil
}

func parseProxyFlags(flags []string, insecure bool) ([]ProxySpec, error) {
	specs := make([]ProxySpec, 0, len(flags))
	for _, item := range flags {
		spec, err := parseProxySpec(item, insecure)
		if err != nil {
			return nil, err
		}
		specs = append(specs, spec)
	}
	return specs, nil
}

func loadProxyFile(file string, insecure bool) ([]ProxySpec, error) {
	if file == "" {
		return nil, nil
	}
	var data []byte
	var err error
	if file == "-" {
		data, err = io.ReadAll(os.Stdin)
	} else {
		data, err = os.ReadFile(file)
	}
	if err != nil {
		return nil, fmt.Errorf("read proxy file: %w", err)
	}
	var specs []ProxySpec
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		spec, err := parseProxySpec(line, insecure)
		if err != nil {
			return nil, err
		}
		specs = append(specs, spec)
	}
	return specs, nil
}
