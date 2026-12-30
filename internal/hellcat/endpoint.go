package hellcat

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"sync/atomic"

	"github.com/kitten443/hellcat-raw/internal/vlessenc"
)

// Endpoint is a parsed client-side proxy endpoint. It is deliberately small:
// it describes only what the raw handshake needs and does not build an Xray
// config.
type Endpoint struct {
	Proto             string // vless, vmess, trojan, ss
	Name              string
	Server            string
	Port              int
	TLS               bool
	Insecure          bool
	SNI               string
	Mode              string // tcp or ws
	WSPath            string
	WSHost            string
	UUID              string
	Password          string
	Method            string // shadowsocks cipher
	Security          string // vmess cipher: auto, aes-128-gcm, chacha20-poly1305, none
	AlterID           int
	Flow              string
	Obfs              string // hysteria2 obfuscation (salamander)
	ObfsPassword      string
	Username          string // masque Basic auth user
	Authority         string // masque :authority / HTTP Host
	Path              string // masque CONNECT-IP path
	RemoteDNS         []string
	MTU               int
	Proxy             *ProxySpec  // direct SOCKS/HTTP outbound (no VLESS/Trojan/etc.)
	Upstreams         []ProxySpec // optional TCP proxy chain to reach this endpoint
	ProxyRotate       bool        // pick one upstream per connection instead of chaining
	upstreamNext      atomic.Uint64
	ServiceName       string // gRPC service name
	Encryption        *vlessenc.ClientInstance
	XHTTPMode         string
	XHTTP             *XHTTPConfig
	xhttpUploadPool   *xhttpPool
	xhttpDownloadPool *xhttpPool
	Reality           *RealityConfig
	grpc              *grpcTransport
}

func (e *Endpoint) address() string {
	return net.JoinHostPort(e.Server, strconv.Itoa(e.Port))
}

func parseLink(raw string) (*Endpoint, error) {
	raw = strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
	if raw == "" {
		return nil, fmt.Errorf("empty link")
	}
	lower := strings.ToLower(raw)
	switch {
	case strings.HasPrefix(lower, "vless://"):
		return parseVLESSLink(raw)
	case strings.HasPrefix(lower, "vmess://"):
		return parseVMessLink(raw)
	case strings.HasPrefix(lower, "trojan://"):
		return parseTrojanLink(raw)
	case strings.HasPrefix(lower, "ss://"):
		return parseShadowsocksLink(raw)
	case strings.HasPrefix(lower, "hysteria2://"), strings.HasPrefix(lower, "hy2://"):
		return parseHysteria2Link(raw)
	case strings.HasPrefix(lower, "masque://"):
		return parseMasqueLink(raw)
	case strings.HasPrefix(lower, "socks5://"), strings.HasPrefix(lower, "socks5h://"),
		strings.HasPrefix(lower, "socks4://"), strings.HasPrefix(lower, "socks4a://"),
		strings.HasPrefix(lower, "socks://"), strings.HasPrefix(lower, "http://"),
		strings.HasPrefix(lower, "https://"):
		return parseProxyLink(raw)
	case strings.HasPrefix(lower, "tuic://"):
		return nil, fmt.Errorf("tuic is not supported by xray-core either")
	}
	return nil, fmt.Errorf("unsupported scheme (expected vless, vmess, trojan, ss, hysteria2, masque, socks5, socks4, http or https)")
}

func parseVLESSLink(raw string) (*Endpoint, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid vless URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "vless") {
		return nil, fmt.Errorf("not a vless:// link")
	}
	if u.User == nil {
		return nil, fmt.Errorf("vless: UUID is missing")
	}
	uuid := strings.TrimSpace(u.User.Username())
	if uuid == "" {
		return nil, fmt.Errorf("vless: UUID is missing")
	}
	host := u.Hostname()
	if err := validateHost(host); err != nil {
		return nil, fmt.Errorf("vless: %w", err)
	}
	port, err := parsePort(u.Port(), 443)
	if err != nil {
		return nil, fmt.Errorf("vless: %w", err)
	}
	q := u.Query()
	mode := normalizeMode(queryValue(q, "type", "network", "method"))
	if mode == "" {
		mode = "tcp"
	}
	if mode != "tcp" && mode != "ws" && mode != "httpupgrade" && mode != "grpc" && mode != "xhttp" {
		return nil, fmt.Errorf("vless: transport %q is not implemented yet", mode)
	}
	security := strings.ToLower(queryValue(q, "security"))
	if security == "" {
		security = "none"
	}
	var useTLS bool
	var reality *RealityConfig
	switch security {
	case "none":
	case "tls":
		useTLS = true
	case "reality":
		realityCfg, err := parseRealityConfig(q)
		if err != nil {
			return nil, fmt.Errorf("vless: %w", err)
		}
		if mode != "tcp" && mode != "grpc" && mode != "xhttp" {
			return nil, fmt.Errorf("vless: REALITY supports only tcp, grpc and xhttp transports")
		}
		reality = realityCfg
	default:
		return nil, fmt.Errorf("vless: unsupported security %q", security)
	}
	flow := strings.TrimSpace(q.Get("flow"))
	encryption, err := vlessenc.FromString(q.Get("encryption"))
	if err != nil {
		return nil, fmt.Errorf("vless: %w", err)
	}
	if flow != "" {
		if flow != "xtls-rprx-vision" {
			return nil, fmt.Errorf("vless: flow %q is not implemented yet", flow)
		}
		if mode != "tcp" {
			return nil, fmt.Errorf("vless: flow %q requires the tcp transport", flow)
		}
		if !useTLS && reality == nil && encryption == nil {
			return nil, fmt.Errorf("vless: flow %q requires TLS, REALITY or VLESS Encryption", flow)
		}
	}
	sni := queryValue(q, "sni")
	if sni == "" {
		sni = host
	}
	path := queryValue(q, "path")
	if path == "" {
		path = "/"
	}
	serviceName := ""
	authority := ""
	if mode == "grpc" {
		serviceName = queryValue(q, "serviceName", "service")
		if serviceName == "" {
			serviceName = "GunService"
		}
		authority = queryValue(q, "authority", "host")
	}
	xhttpMode := ""
	var xhttpCfg *XHTTPConfig
	if mode == "xhttp" {
		xhttpCfg, err = parseXHTTPConfig(q, sni, path, useTLS, reality != nil)
		if err != nil {
			return nil, fmt.Errorf("vless: %w", err)
		}
		xhttpMode = xhttpCfg.Mode
	}
	return &Endpoint{
		Proto:       "vless",
		Server:      host,
		Port:        port,
		TLS:         useTLS,
		Insecure:    boolValue(q, "allowInsecure", "insecure"),
		SNI:         sni,
		Mode:        mode,
		WSPath:      path,
		WSHost:      queryValue(q, "host"),
		UUID:        uuid,
		Flow:        flow,
		ServiceName: serviceName,
		Authority:   authority,
		XHTTPMode:   xhttpMode,
		XHTTP:       xhttpCfg,
		Reality:     reality,
		Encryption:  encryption,
	}, nil
}

func parseTrojanLink(raw string) (*Endpoint, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid trojan URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "trojan") {
		return nil, fmt.Errorf("not a trojan:// link")
	}
	if u.User == nil {
		return nil, fmt.Errorf("trojan: password is missing")
	}
	password := u.User.Username()
	if extra, ok := u.User.Password(); ok {
		password += ":" + extra
	}
	if password == "" {
		return nil, fmt.Errorf("trojan: password is missing")
	}
	host := u.Hostname()
	if err := validateHost(host); err != nil {
		return nil, fmt.Errorf("trojan: %w", err)
	}
	port, err := parsePort(u.Port(), 443)
	if err != nil {
		return nil, fmt.Errorf("trojan: %w", err)
	}
	q := u.Query()
	mode := normalizeMode(queryValue(q, "type", "network", "method"))
	if mode == "" {
		mode = "tcp"
	}
	if mode != "tcp" && mode != "ws" && mode != "httpupgrade" && mode != "grpc" && mode != "xhttp" {
		return nil, fmt.Errorf("trojan: transport %q is not implemented yet", mode)
	}
	security := strings.ToLower(queryValue(q, "security"))
	if security == "" {
		security = "tls"
	}
	var useTLS bool
	var reality *RealityConfig
	switch security {
	case "none":
	case "tls":
		useTLS = true
	case "reality":
		realityCfg, err := parseRealityConfig(q)
		if err != nil {
			return nil, fmt.Errorf("trojan: %w", err)
		}
		if mode != "tcp" && mode != "grpc" && mode != "xhttp" {
			return nil, fmt.Errorf("trojan: REALITY supports only tcp, grpc and xhttp transports")
		}
		reality = realityCfg
	default:
		return nil, fmt.Errorf("trojan: unsupported security %q", security)
	}
	if flow := strings.TrimSpace(q.Get("flow")); flow != "" {
		return nil, fmt.Errorf("trojan: flow %q is not implemented yet", flow)
	}
	sni := queryValue(q, "sni")
	if sni == "" {
		sni = host
	}
	path := queryValue(q, "path")
	if path == "" {
		path = "/"
	}
	serviceName := ""
	authority := ""
	if mode == "grpc" {
		serviceName = queryValue(q, "serviceName", "service")
		if serviceName == "" {
			serviceName = "GunService"
		}
		authority = queryValue(q, "authority", "host")
	}
	xhttpMode := ""
	var xhttpCfg *XHTTPConfig
	if mode == "xhttp" {
		xhttpCfg, err = parseXHTTPConfig(q, sni, path, useTLS, reality != nil)
		if err != nil {
			return nil, fmt.Errorf("trojan: %w", err)
		}
		xhttpMode = xhttpCfg.Mode
	}
	return &Endpoint{
		Proto:       "trojan",
		Server:      host,
		Port:        port,
		TLS:         useTLS,
		Insecure:    boolValue(q, "allowInsecure", "insecure"),
		SNI:         sni,
		Mode:        mode,
		WSPath:      path,
		WSHost:      queryValue(q, "host"),
		Password:    password,
		ServiceName: serviceName,
		Authority:   authority,
		XHTTPMode:   xhttpMode,
		XHTTP:       xhttpCfg,
		Reality:     reality,
	}, nil
}

type vmessJSON struct {
	Add   string          `json:"add"`
	Port  jsonInt         `json:"port"`
	ID    string          `json:"id"`
	Aid   jsonInt         `json:"aid"`
	Scy   string          `json:"scy"`
	Net   string          `json:"net"`
	Type  string          `json:"type"`
	Host  string          `json:"host"`
	Path  string          `json:"path"`
	TLS   string          `json:"tls"`
	Sni   string          `json:"sni"`
	Ps    string          `json:"ps"`
	PBK   string          `json:"pbk"`
	SID   string          `json:"sid"`
	FP    string          `json:"fp"`
	SPX   string          `json:"spx"`
	Extra json.RawMessage `json:"extra"`
}

type jsonInt int

func (n *jsonInt) UnmarshalJSON(data []byte) error {
	raw := strings.TrimSpace(strings.Trim(strings.TrimSpace(string(data)), `"`))
	if raw == "" || raw == "null" {
		*n = 0
		return nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil {
		return fmt.Errorf("invalid number %q", raw)
	}
	*n = jsonInt(value)
	return nil
}

func parseVMessLink(raw string) (*Endpoint, error) {
	rest := raw[len("vmess://"):]
	detect := rest
	if idx := strings.Index(detect, "#"); idx >= 0 {
		detect = detect[:idx]
	}
	if strings.Contains(detect, "@") {
		return parseVMessURI(raw)
	}
	if idx := strings.Index(rest, "#"); idx >= 0 {
		rest = rest[:idx]
	}
	decoded, err := decodeBase64(rest)
	if err != nil {
		return nil, fmt.Errorf("vmess: %w", err)
	}
	var v vmessJSON
	if err := json.Unmarshal(decoded, &v); err != nil {
		return nil, fmt.Errorf("vmess: invalid JSON payload: %w", err)
	}
	if err := validateHost(strings.TrimSpace(v.Add)); err != nil {
		return nil, fmt.Errorf("vmess: %w", err)
	}
	port := int(v.Port)
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("vmess: invalid port %d", port)
	}
	if strings.TrimSpace(v.ID) == "" {
		return nil, fmt.Errorf("vmess: UUID is missing")
	}
	mode := normalizeMode(v.Net)
	if mode == "" {
		mode = "tcp"
	}
	if mode != "tcp" && mode != "ws" && mode != "httpupgrade" && mode != "grpc" && mode != "xhttp" {
		return nil, fmt.Errorf("vmess: transport %q is not implemented yet", mode)
	}
	var useTLS bool
	var reality *RealityConfig
	switch strings.ToLower(strings.TrimSpace(v.TLS)) {
	case "", "none":
	case "tls":
		useTLS = true
	case "reality":
		rq := url.Values{}
		rq.Set("pbk", v.PBK)
		rq.Set("sid", v.SID)
		rq.Set("fp", v.FP)
		rq.Set("spx", v.SPX)
		realityCfg, err := parseRealityConfig(rq)
		if err != nil {
			return nil, fmt.Errorf("vmess: %w", err)
		}
		if mode != "tcp" && mode != "grpc" && mode != "xhttp" {
			return nil, fmt.Errorf("vmess: REALITY supports only tcp, grpc and xhttp transports")
		}
		reality = realityCfg
	default:
		return nil, fmt.Errorf("vmess: unsupported TLS mode %q", v.TLS)
	}
	sni := strings.TrimSpace(v.Sni)
	if sni == "" {
		sni = strings.TrimSpace(v.Add)
	}
	path := strings.TrimSpace(v.Path)
	if path == "" {
		path = "/"
	}
	security := strings.TrimSpace(v.Scy)
	if security == "" {
		security = "auto"
	}
	serviceName := ""
	authority := ""
	if mode == "grpc" {
		serviceName = strings.TrimSpace(v.Path)
		if serviceName == "" {
			serviceName = "GunService"
		}
		authority = strings.TrimSpace(v.Host)
	}
	xhttpMode := ""
	var xhttpCfg *XHTTPConfig
	if mode == "xhttp" {
		xq := url.Values{}
		if v.Path != "" {
			xq.Set("path", v.Path)
		}
		if v.Host != "" {
			xq.Set("host", v.Host)
		}
		if v.Type != "" && !strings.EqualFold(v.Type, "none") {
			xq.Set("mode", v.Type)
		}
		if len(v.Extra) > 0 {
			rawExtra := strings.TrimSpace(string(v.Extra))
			if strings.HasPrefix(rawExtra, "\"") {
				var s string
				if err := json.Unmarshal(v.Extra, &s); err == nil {
					rawExtra = s
				}
			}
			xq.Set("extra", rawExtra)
		}
		xhttpCfg, err = parseXHTTPConfig(xq, sni, path, useTLS, reality != nil)
		if err != nil {
			return nil, fmt.Errorf("vmess: %w", err)
		}
		xhttpMode = xhttpCfg.Mode
	}
	return &Endpoint{
		Proto:       "vmess",
		Name:        v.Ps,
		Server:      strings.TrimSpace(v.Add),
		Port:        port,
		TLS:         useTLS,
		SNI:         sni,
		Mode:        mode,
		WSPath:      path,
		WSHost:      strings.TrimSpace(v.Host),
		UUID:        strings.TrimSpace(v.ID),
		Security:    security,
		AlterID:     int(v.Aid),
		ServiceName: serviceName,
		Authority:   authority,
		XHTTPMode:   xhttpMode,
		XHTTP:       xhttpCfg,
		Reality:     reality,
	}, nil
}

func parseVMessURI(raw string) (*Endpoint, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid vmess URL: %w", err)
	}
	if u.User == nil {
		return nil, fmt.Errorf("vmess: UUID is missing")
	}
	uuid := strings.TrimSpace(u.User.Username())
	if uuid == "" {
		return nil, fmt.Errorf("vmess: UUID is missing")
	}
	host := u.Hostname()
	if err := validateHost(host); err != nil {
		return nil, fmt.Errorf("vmess: %w", err)
	}
	port, err := parsePort(u.Port(), 443)
	if err != nil {
		return nil, fmt.Errorf("vmess: %w", err)
	}
	q := u.Query()
	mode := normalizeMode(queryValue(q, "type", "network", "method"))
	if mode == "" {
		mode = "tcp"
	}
	if mode != "tcp" && mode != "ws" && mode != "httpupgrade" && mode != "grpc" && mode != "xhttp" {
		return nil, fmt.Errorf("vmess: transport %q is not implemented yet", mode)
	}
	security := strings.ToLower(queryValue(q, "security"))
	var useTLS bool
	var reality *RealityConfig
	if security == "tls" {
		useTLS = true
	} else if security == "reality" {
		realityCfg, err := parseRealityConfig(q)
		if err != nil {
			return nil, fmt.Errorf("vmess: %w", err)
		}
		if mode != "tcp" && mode != "grpc" && mode != "xhttp" {
			return nil, fmt.Errorf("vmess: REALITY supports only tcp, grpc and xhttp transports")
		}
		reality = realityCfg
	} else if security != "" && security != "none" {
		return nil, fmt.Errorf("vmess: unsupported security %q", security)
	}
	sni := queryValue(q, "sni")
	if sni == "" {
		sni = host
	}
	path := queryValue(q, "path")
	if path == "" {
		path = "/"
	}
	scy := queryValue(q, "scy", "encryption")
	if scy == "" {
		scy = "auto"
	}
	aid, _ := strconv.Atoi(queryValue(q, "aid", "alterId"))
	serviceName := ""
	authority := ""
	if mode == "grpc" {
		serviceName = queryValue(q, "serviceName", "service")
		if serviceName == "" {
			serviceName = path
		}
		if serviceName == "" {
			serviceName = "GunService"
		}
		authority = queryValue(q, "authority", "host")
	}
	xhttpMode := ""
	var xhttpCfg *XHTTPConfig
	if mode == "xhttp" {
		xhttpCfg, err = parseXHTTPConfig(q, sni, path, useTLS, reality != nil)
		if err != nil {
			return nil, fmt.Errorf("vmess: %w", err)
		}
		xhttpMode = xhttpCfg.Mode
	}
	return &Endpoint{
		Proto:       "vmess",
		Server:      host,
		Port:        port,
		TLS:         useTLS,
		SNI:         sni,
		Mode:        mode,
		WSPath:      path,
		WSHost:      queryValue(q, "host"),
		UUID:        uuid,
		Security:    scy,
		AlterID:     aid,
		ServiceName: serviceName,
		Authority:   authority,
		XHTTPMode:   xhttpMode,
		XHTTP:       xhttpCfg,
		Reality:     reality,
	}, nil
}

func parseShadowsocksLink(raw string) (*Endpoint, error) {
	if !strings.HasPrefix(strings.ToLower(raw), "ss://") {
		return nil, fmt.Errorf("not an ss:// link")
	}
	rest := raw[len("ss://"):]
	if idx := strings.Index(rest, "#"); idx >= 0 {
		rest = rest[:idx]
	}
	mainPart := rest
	if idx := strings.Index(rest, "?"); idx >= 0 {
		mainPart = rest[:idx]
		if plugin := strings.TrimSpace(queryFromRaw(rest[idx+1:]).Get("plugin")); plugin != "" {
			return nil, fmt.Errorf("shadowsocks plugin %q is not supported", plugin)
		}
	}
	var method, password, host, portRaw string
	if at := strings.LastIndex(mainPart, "@"); at >= 0 {
		userinfo := mainPart[:at]
		hostport := mainPart[at+1:]
		decoded, err := decodeBase64(userinfo)
		if err == nil && strings.Contains(string(decoded), ":") {
			method, password, err = splitMethodPassword(string(decoded))
			if err != nil {
				return nil, fmt.Errorf("shadowsocks: %w", err)
			}
		} else {
			plain, err := url.PathUnescape(userinfo)
			if err != nil {
				plain = userinfo
			}
			method, password, err = splitMethodPassword(plain)
			if err != nil {
				return nil, fmt.Errorf("shadowsocks: %w", err)
			}
		}
		host, portRaw, err = net.SplitHostPort(hostport)
		if err != nil {
			return nil, fmt.Errorf("shadowsocks: invalid host:port %q: %w", hostport, err)
		}
	} else {
		decoded, err := decodeBase64(mainPart)
		if err != nil {
			return nil, fmt.Errorf("shadowsocks: %w", err)
		}
		legacy := string(decoded)
		at := strings.LastIndex(legacy, "@")
		if at <= 0 {
			return nil, fmt.Errorf("shadowsocks: invalid legacy link")
		}
		method, password, err = splitMethodPassword(legacy[:at])
		if err != nil {
			return nil, fmt.Errorf("shadowsocks: %w", err)
		}
		host, portRaw, err = net.SplitHostPort(legacy[at+1:])
		if err != nil {
			return nil, fmt.Errorf("shadowsocks: invalid host:port %q: %w", legacy[at+1:], err)
		}
	}
	if err := validateHost(host); err != nil {
		return nil, fmt.Errorf("shadowsocks: %w", err)
	}
	port, err := parsePort(portRaw, 0)
	if err != nil || port == 0 {
		return nil, fmt.Errorf("shadowsocks: invalid port %q", portRaw)
	}
	method, err = normalizeSSMethod(method)
	if err != nil {
		return nil, err
	}
	if password == "" {
		return nil, fmt.Errorf("shadowsocks: empty password")
	}
	return &Endpoint{
		Proto:    "ss",
		Server:   host,
		Port:     port,
		Method:   method,
		Password: password,
		Mode:     "tcp",
	}, nil
}

func splitMethodPassword(raw string) (method, password string, err error) {
	idx := strings.Index(raw, ":")
	if idx <= 0 {
		return "", "", fmt.Errorf("invalid credentials (expected method:password)")
	}
	return strings.TrimSpace(raw[:idx]), raw[idx+1:], nil
}

func normalizeSSMethod(raw string) (string, error) {
	method := strings.ToLower(strings.TrimSpace(raw))
	switch method {
	case "aes-128-gcm", "aead_aes_128_gcm":
		return "aes-128-gcm", nil
	case "aes-256-gcm", "aead_aes_256_gcm":
		return "aes-256-gcm", nil
	case "chacha20-poly1305", "chacha20-ietf-poly1305", "aead_chacha20_poly1305":
		return "chacha20-ietf-poly1305", nil
	case "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm":
		return method, nil
	default:
		return "", fmt.Errorf("shadowsocks: unsupported cipher %q", raw)
	}
}

func queryFromRaw(raw string) url.Values {
	values, err := url.ParseQuery(raw)
	if err != nil {
		return url.Values{}
	}
	return values
}

func queryValue(q url.Values, keys ...string) string {
	for _, key := range keys {
		if value := strings.TrimSpace(q.Get(key)); value != "" {
			return value
		}
	}
	return ""
}

func boolValue(q url.Values, keys ...string) bool {
	for _, key := range keys {
		switch strings.ToLower(strings.TrimSpace(q.Get(key))) {
		case "1", "true", "yes", "on":
			return true
		case "0", "false", "no", "off":
			return false
		}
	}
	return false
}

func parsePort(raw string, fallback int) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback, nil
	}
	port, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid port %q", raw)
	}
	if port < 1 || port > 65535 {
		return 0, fmt.Errorf("port %d is out of range 1-65535", port)
	}
	return port, nil
}

func validateHost(host string) error {
	host = strings.TrimSpace(host)
	if host == "" {
		return fmt.Errorf("missing server address")
	}
	if strings.ContainsAny(host, " \t\r\n") {
		return fmt.Errorf("invalid server address %q", host)
	}
	return nil
}

func normalizeMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "none", "tcp", "raw":
		return "tcp"
	case "ws", "websocket":
		return "ws"
	case "httpupgrade":
		return "httpupgrade"
	case "grpc":
		return "grpc"
	case "xhttp", "splithttp":
		return "xhttp"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func normalizeXHTTPMode(raw string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(raw))
	switch mode {
	case "", "auto":
		return "auto", nil
	case "packet-up", "packetup", "packet_up":
		return "packet-up", nil
	case "stream-up", "streamup", "stream_up":
		return "stream-up", nil
	case "stream-one", "streamone", "stream_one":
		return "stream-one", nil
	default:
		return "", fmt.Errorf("unsupported XHTTP mode %q", raw)
	}
}

func decodeBase64(raw string) ([]byte, error) {
	s := strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, strings.TrimSpace(raw))
	if s == "" {
		return nil, fmt.Errorf("empty base64 payload")
	}
	if strings.Contains(s, "%") {
		if unescaped, err := url.PathUnescape(s); err == nil {
			s = unescaped
		}
	}
	padded := s
	if rem := len(padded) % 4; rem != 0 {
		padded += strings.Repeat("=", 4-rem)
	}
	encodings := []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	}
	for _, enc := range encodings {
		if decoded, err := enc.DecodeString(padded); err == nil && len(decoded) > 0 {
			return decoded, nil
		}
		if decoded, err := enc.DecodeString(strings.TrimRight(padded, "=")); err == nil && len(decoded) > 0 {
			return decoded, nil
		}
	}
	return nil, fmt.Errorf("invalid base64 payload")
}
