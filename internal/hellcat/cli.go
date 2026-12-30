package hellcat

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/kitten443/hellcat-raw/internal/vlessenc"
)

// Main is the command-line entry point used by cmd/hellcat-raw.
func Main(version string) {
	log.SetFlags(0)

	link := flag.String("url", "", "single proxy link (vless://, vmess://, trojan://, ss://, hysteria2://, masque://, socks5://, socks4://, http://, https://)")
	list := flag.String("list", "", "file with one proxy link per line ('-' reads stdin)")
	var proxyFlags stringList
	flag.Var(&proxyFlags, "proxy", "upstream TCP proxy URL (socks5://, socks4://, http://, https://); repeat for a chain")
	proxyFile := flag.String("proxy-file", "", "file with upstream proxy URLs; used as a rotation pool by default")
	proxyRotate := flag.Bool("proxy-rotate", false, "pick one upstream proxy per connection from repeated -proxy flags")
	proxyChainFile := flag.Bool("proxy-chain-file", false, "treat all entries from -proxy-file as one chain (old behavior)")
	verbose := flag.Bool("verbose", false, "log the first 100 request errors")
	proto := flag.String("proto", "vless", "legacy mode protocol: vless, vmess, trojan, ss, hysteria2, masque")
	server := flag.String("server", "127.0.0.1", "legacy mode server address")
	port := flag.Int("port", 443, "legacy mode server port")
	uuidFlag := flag.String("uuid", "", "legacy mode VLESS/VMess UUID")
	encryption := flag.String("encryption", "", "legacy mode VLESS encryption (none or mlkem768x25519plus...)")
	username := flag.String("username", "", "legacy mode MASQUE username")
	password := flag.String("password", "", "legacy mode Trojan/SS/Hysteria2/MASQUE password")
	method := flag.String("method", "aes-256-gcm", "legacy mode Shadowsocks cipher")
	mode := flag.String("mode", "tcp", "legacy mode transport: tcp, ws, httpupgrade, grpc or xhttp")
	service := flag.String("service", "GunService", "legacy mode gRPC service name")
	wsPath := flag.String("wspath", "/", "legacy mode WebSocket path")
	useTLS := flag.Bool("tls", true, "legacy mode TLS/WSS")
	sni := flag.String("sni", "", "TLS server name (default: server address)")
	scy := flag.String("scy", "auto", "legacy mode VMess cipher")
	aid := flag.Int("aid", 0, "legacy mode VMess alterId")
	clients := flag.Int("clients", 50, "number of concurrent workers")
	duration := durationFlag{d: 30 * time.Second}
	flag.Var(&duration, "duration", "test duration: 30s, bare seconds like 1000, or 0 = until signal")
	rate := flag.Int("rate", 0, "global request limit per second (0 = unlimited)")
	target := flag.String("target", "https://www.google.com/", "HTTP(S) target URL")
	insecure := flag.Bool("insecure", true, "skip TLS certificate verification (proxy and target)")
	timeout := durationFlag{d: 30 * time.Second}
	flag.Var(&timeout, "timeout", "per-request timeout: 30s or bare seconds")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("hellcat-raw", version)
		return
	}
	if *clients < 1 {
		logf("clients must be at least 1")
		os.Exit(2)
	}
	if *rate < 0 {
		logf("rate cannot be negative")
		os.Exit(2)
	}
	if duration.d < 0 {
		logf("duration cannot be negative")
		os.Exit(2)
	}
	if timeout.d <= 0 {
		logf("timeout must be positive")
		os.Exit(2)
	}
	targetURL, err := normalizeTarget(*target)
	if err != nil {
		logf("%v", err)
		os.Exit(2)
	}

	tlsSet := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "tls" {
			tlsSet = true
		}
	})

	var endpoints []*Endpoint
	if *link != "" || *list != "" {
		if *link != "" {
			ep, err := parseLink(*link)
			if err != nil {
				logf("invalid link: %v", err)
				os.Exit(2)
			}
			ep.Insecure = ep.Insecure || *insecure
			endpoints = append(endpoints, ep)
		}
		if *list != "" {
			listed, err := loadLinks(*list)
			if err != nil {
				logf("%v", err)
				os.Exit(2)
			}
			for _, ep := range listed {
				ep.Insecure = ep.Insecure || *insecure
				endpoints = append(endpoints, ep)
			}
		}
	} else {
		ep, err := endpointFromFlags(*proto, *server, *port, *uuidFlag, *encryption, *username, *password, *method, *mode, *wsPath, *sni, *scy, *service, *aid, *useTLS, *insecure, tlsSet)
		if err != nil {
			logf("%v", err)
			os.Exit(2)
		}
		endpoints = append(endpoints, ep)
	}
	if len(endpoints) == 0 {
		logf("no proxy links found")
		os.Exit(2)
	}
	if *proxyChainFile && *proxyRotate {
		logf("-proxy-chain-file and -proxy-rotate cannot be combined")
		os.Exit(2)
	}
	if *proxyChainFile && *proxyFile == "" {
		logf("-proxy-chain-file requires -proxy-file")
		os.Exit(2)
	}
	flagSpecs, err := parseProxyFlags(proxyFlags, *insecure)
	if err != nil {
		logf("%v", err)
		os.Exit(2)
	}
	fileSpecs, err := loadProxyFile(*proxyFile, *insecure)
	if err != nil {
		logf("%v", err)
		os.Exit(2)
	}
	upstreams := append(append([]ProxySpec(nil), flagSpecs...), fileSpecs...)
	rotate := *proxyRotate
	if len(fileSpecs) > 0 && len(flagSpecs) == 0 {
		rotate = !*proxyChainFile
	}
	if len(upstreams) > 0 {
		if rotate {
			logf("upstream pool: %d proxies, one per connection", len(upstreams))
		} else {
			logf("upstream chain: %d proxies", len(upstreams))
		}
	}
	for _, ep := range endpoints {
		if len(upstreams) > 0 {
			ep.Upstreams = upstreams
			ep.ProxyRotate = rotate
		}
		if ep.Proxy != nil {
			ep.Proxy.Insecure = ep.Insecure
		}
	}

	baseCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx := baseCtx
	var cancel context.CancelFunc
	if duration.d > 0 {
		ctx, cancel = context.WithTimeout(baseCtx, duration.d)
		defer cancel()
	}

	if err := run(ctx, endpoints, RunOptions{
		Clients:  *clients,
		Rate:     *rate,
		Target:   targetURL,
		Insecure: *insecure,
		Timeout:  timeout.d,
		Verbose:  *verbose,
	}); err != nil {
		logf("%v", err)
		os.Exit(1)
	}
}

func endpointFromFlags(proto, server string, port int, uuidFlag, encryption, username, password, method, mode, wsPath, sni, scy, service string, aid int, useTLS, insecure, tlsSet bool) (*Endpoint, error) {
	proto = strings.ToLower(strings.TrimSpace(proto))
	switch proto {
	case "vless", "vmess", "trojan", "ss", "hysteria2", "masque":
	default:
		return nil, fmt.Errorf("protocol %q is not implemented yet (use vless, vmess, trojan, ss, hysteria2 or masque)", proto)
	}
	if err := validateHost(server); err != nil {
		return nil, err
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid port %d", port)
	}
	mode = normalizeMode(mode)
	if mode != "tcp" && mode != "ws" && mode != "httpupgrade" && mode != "grpc" && mode != "xhttp" {
		return nil, fmt.Errorf("transport %q is not supported (use tcp, ws, httpupgrade, grpc or xhttp)", mode)
	}
	if wsPath == "" {
		wsPath = "/"
	}
	if sni == "" {
		sni = server
	}
	ep := &Endpoint{
		Proto:       proto,
		Server:      server,
		Port:        port,
		TLS:         useTLS,
		Insecure:    insecure,
		SNI:         sni,
		Mode:        mode,
		WSPath:      wsPath,
		UUID:        strings.TrimSpace(uuidFlag),
		Username:    strings.TrimSpace(username),
		Password:    password,
		Method:      strings.TrimSpace(method),
		Security:    strings.TrimSpace(scy),
		AlterID:     aid,
		ServiceName: strings.TrimSpace(service),
	}
	if proto == "ss" && !tlsSet {
		ep.TLS = false
	}
	if proto == "hysteria2" || proto == "masque" {
		ep.TLS = true
	}
	if ep.Security == "" {
		ep.Security = "auto"
	}
	if ep.Method == "" {
		ep.Method = "aes-256-gcm"
	}
	if ep.ServiceName == "" {
		ep.ServiceName = "GunService"
	}
	if strings.TrimSpace(encryption) != "" {
		if proto != "vless" {
			return nil, fmt.Errorf("-encryption is only supported for VLESS")
		}
		enc, err := vlessenc.FromString(encryption)
		if err != nil {
			return nil, fmt.Errorf("vless: %w", err)
		}
		ep.Encryption = enc
	}
	if ep.Mode == "xhttp" && ep.XHTTPMode == "" {
		ep.XHTTPMode = "auto"
	}
	if proto == "masque" {
		ep.Authority = func() string {
			if port != 443 {
				return net.JoinHostPort(sni, strconv.Itoa(port))
			}
			return sni
		}()
		ep.Path = defaultMasquePath
		ep.RemoteDNS = append([]string(nil), defaultMasqueDNS...)
		ep.MTU = 1280
	}
	switch proto {
	case "vless", "vmess":
		if ep.UUID == "" {
			return nil, fmt.Errorf("%s: -uuid is required for a valid handshake", proto)
		}
		if proto == "vless" {
			if _, err := parseUUID(ep.UUID); err != nil {
				return nil, fmt.Errorf("vless: %w", err)
			}
		}
	case "trojan", "ss", "hysteria2":
		if ep.Password == "" {
			return nil, fmt.Errorf("%s: -password is required for a valid handshake", proto)
		}
	case "masque":
		if ep.Username == "" || ep.Password == "" {
			return nil, fmt.Errorf("masque: -username and -password are required for a valid handshake")
		}
	}
	return ep, nil
}

func loadLinks(path string) ([]*Endpoint, error) {
	var reader *os.File
	var err error
	if path == "-" {
		reader = os.Stdin
	} else {
		reader, err = os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("open link list: %w", err)
		}
		defer reader.Close()
	}
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	var endpoints []*Endpoint
	for line := 1; scanner.Scan(); line++ {
		raw := strings.TrimSpace(strings.TrimPrefix(scanner.Text(), "\ufeff"))
		if raw == "" || strings.HasPrefix(raw, "#") {
			continue
		}
		ep, err := parseLink(raw)
		if err != nil {
			logf("line %d: %v", line, err)
			continue
		}
		endpoints = append(endpoints, ep)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read link list: %w", err)
	}
	return endpoints, nil
}

func normalizeTarget(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("target URL is empty")
	}
	if !strings.Contains(raw, "://") {
		if _, port, err := net.SplitHostPort(raw); err == nil && port == "443" {
			raw = "https://" + raw
		} else {
			raw = "http://" + raw
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid target URL: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("target must be an http(s) URL with a host")
	}
	return raw, nil
}

// durationFlag accepts both Go durations ("30s", "16m40s") and bare seconds
// ("1000"), matching the HellCat v3 CLI convention.
type durationFlag struct {
	d time.Duration
}

func (f *durationFlag) String() string {
	if f == nil {
		return "0s"
	}
	return f.d.String()
}

func (f *durationFlag) Set(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fmt.Errorf("empty duration")
	}
	if d, err := time.ParseDuration(raw); err == nil {
		if d < 0 {
			return fmt.Errorf("duration cannot be negative")
		}
		f.d = d
		return nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return fmt.Errorf("invalid duration %q: use 30s, 16m40s or bare seconds", raw)
	}
	if n < 0 {
		return fmt.Errorf("duration cannot be negative")
	}
	f.d = time.Duration(n) * time.Second
	return nil
}
