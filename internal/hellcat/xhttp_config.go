// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// XHTTP option handling follows Xray-core (MPL-2.0).

package hellcat

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/http2/hpack"
)

type xhttpRange struct {
	From int
	To   int
}

func (r xhttpRange) rand() int {
	if r.To <= r.From {
		return r.From
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(r.To-r.From+1)))
	if err != nil {
		return r.From
	}
	return r.From + int(n.Int64())
}

func (r xhttpRange) isSet() bool { return r.From > 0 || r.To > 0 }

func (r *xhttpRange) UnmarshalJSON(data []byte) error {
	raw := strings.TrimSpace(string(data))
	if raw == "" || raw == "null" {
		*r = xhttpRange{}
		return nil
	}
	if strings.HasPrefix(raw, "\"") {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		parsed, err := parseXHTTPRange(s)
		if err != nil {
			return err
		}
		*r = parsed
		return nil
	}
	if strings.HasPrefix(raw, "{") {
		var obj struct {
			From *int `json:"from"`
			To   *int `json:"to"`
			Min  *int `json:"min"`
			Max  *int `json:"max"`
		}
		if err := json.Unmarshal(data, &obj); err != nil {
			return err
		}
		if obj.From != nil {
			r.From = *obj.From
		} else if obj.Min != nil {
			r.From = *obj.Min
		}
		if obj.To != nil {
			r.To = *obj.To
		} else if obj.Max != nil {
			r.To = *obj.Max
		}
		return nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return fmt.Errorf("invalid range %q", raw)
	}
	*r = xhttpRange{From: n, To: n}
	return nil
}

func parseXHTTPRange(raw string) (xhttpRange, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return xhttpRange{}, nil
	}
	if strings.Contains(raw, "-") {
		parts := strings.SplitN(raw, "-", 2)
		from, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		to, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err1 != nil || err2 != nil || from < 0 || to < from {
			return xhttpRange{}, fmt.Errorf("invalid range %q", raw)
		}
		return xhttpRange{From: from, To: to}, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return xhttpRange{}, fmt.Errorf("invalid range %q", raw)
	}
	return xhttpRange{From: n, To: n}, nil
}

type xhttpXmuxConfig struct {
	MaxConcurrency   xhttpRange `json:"maxConcurrency"`
	MaxConnections   xhttpRange `json:"maxConnections"`
	CMaxReuseTimes   xhttpRange `json:"cMaxReuseTimes"`
	HMaxRequestTimes xhttpRange `json:"hMaxRequestTimes"`
	HMaxReusableSecs xhttpRange `json:"hMaxReusableSecs"`
	HKeepAlivePeriod int64      `json:"hKeepAlivePeriod"`
}

type xhttpDownloadTLS struct {
	ServerName    string   `json:"serverName"`
	ALPN          []string `json:"alpn"`
	Fingerprint   string   `json:"fingerprint"`
	AllowInsecure bool     `json:"allowInsecure"`
	Insecure      bool     `json:"insecure"`
}

type xhttpDownloadXHTTP struct {
	Path string `json:"path"`
	Host string `json:"host"`
	Mode string `json:"mode"`
}

type xhttpDownloadSettings struct {
	Address       string            `json:"address"`
	Port          int               `json:"port"`
	Network       string            `json:"network"`
	Security      string            `json:"security"`
	TLSSettings   *xhttpDownloadTLS `json:"tlsSettings"`
	XHTTPSettings json.RawMessage   `json:"xhttpSettings"`
}

// XHTTPConfig is the full client-side XHTTP option set. Fields not used by the
// wire (server-only options) are accepted and ignored.
type XHTTPConfig struct {
	Mode    string
	Host    string
	Path    string
	H3      bool
	Headers map[string]string

	XPaddingBytes     xhttpRange
	XPaddingObfsMode  bool
	XPaddingKey       string
	XPaddingHeader    string
	XPaddingPlacement string
	XPaddingMethod    string

	NoGRPCHeader     bool
	UplinkHTTPMethod string

	SessionIDPlacement string
	SessionIDKey       string
	SessionIDTable     string
	SessionIDLength    xhttpRange
	SeqPlacement       string
	SeqKey             string

	UplinkDataPlacement string
	UplinkDataKey       string
	UplinkChunkSize     xhttpRange

	ScMaxEachPostBytes   xhttpRange
	ScMinPostsIntervalMs xhttpRange
	ScMaxBufferedPosts   int

	Xmux     *xhttpXmuxConfig
	Download *xhttpDownloadConfig
}

type xhttpDownloadConfig struct {
	Server   string
	Port     int
	UseTLS   bool
	SNI      string
	Insecure bool
	H3       bool
	Config   *XHTTPConfig
}

type xhttpExtraJSON struct {
	Host    string            `json:"host"`
	Path    string            `json:"path"`
	Mode    string            `json:"mode"`
	ALPN    []string          `json:"alpn"`
	Headers map[string]string `json:"headers"`

	XPaddingBytes     *xhttpRange `json:"xPaddingBytes"`
	XPaddingObfsMode  bool        `json:"xPaddingObfsMode"`
	XPaddingKey       string      `json:"xPaddingKey"`
	XPaddingHeader    string      `json:"xPaddingHeader"`
	XPaddingPlacement string      `json:"xPaddingPlacement"`
	XPaddingMethod    string      `json:"xPaddingMethod"`

	NoGRPCHeader       bool        `json:"noGRPCHeader"`
	NoSSEHeader        bool        `json:"noSSEHeader"`
	UplinkHTTPMethod   string      `json:"uplinkHTTPMethod"`
	SessionIDPlacement string      `json:"sessionIDPlacement"`
	SessionIDKey       string      `json:"sessionIDKey"`
	SessionIDTable     string      `json:"sessionIDTable"`
	SessionIDLength    *xhttpRange `json:"sessionIDLength"`
	SeqPlacement       string      `json:"seqPlacement"`
	SeqKey             string      `json:"seqKey"`

	UplinkDataPlacement  string          `json:"uplinkDataPlacement"`
	UplinkDataKey        string          `json:"uplinkDataKey"`
	UplinkChunkSize      *xhttpRange     `json:"uplinkChunkSize"`
	ScMaxEachPostBytes   *xhttpRange     `json:"scMaxEachPostBytes"`
	ScMinPostsIntervalMs *xhttpRange     `json:"scMinPostsIntervalMs"`
	ScMaxBufferedPosts   json.RawMessage `json:"scMaxBufferedPosts"`
	ScStreamUpServerSecs *xhttpRange     `json:"scStreamUpServerSecs"`

	Xmux             *xhttpXmuxConfig       `json:"xmux"`
	DownloadSettings *xhttpDownloadSettings `json:"downloadSettings"`
}

func parseXHTTPConfig(q url.Values, defaultHost, defaultPath string, isTLS, isReality bool) (*XHTTPConfig, error) {
	cfg := &XHTTPConfig{
		Mode:                 "auto",
		Host:                 defaultHost,
		Path:                 defaultPath,
		XPaddingBytes:        xhttpRange{100, 1000},
		XPaddingKey:          "x_padding",
		XPaddingHeader:       "X-Padding",
		XPaddingPlacement:    "queryInHeader",
		XPaddingMethod:       "repeat-x",
		UplinkHTTPMethod:     "POST",
		SessionIDPlacement:   "path",
		SeqPlacement:         "path",
		UplinkDataPlacement:  "body",
		ScMaxEachPostBytes:   xhttpRange{1000000, 1000000},
		ScMinPostsIntervalMs: xhttpRange{30, 30},
		Xmux: &xhttpXmuxConfig{
			MaxConnections:   xhttpRange{3, 3},
			HMaxRequestTimes: xhttpRange{600, 900},
			HMaxReusableSecs: xhttpRange{1800, 3000},
		},
	}
	if cfg.Path == "" {
		cfg.Path = "/"
	}
	extraRaw := q.Get("extra")
	var extra xhttpExtraJSON
	if extraRaw != "" {
		if err := json.Unmarshal([]byte(extraRaw), &extra); err != nil {
			return nil, fmt.Errorf("xhttp: invalid extra JSON: %w", err)
		}
	}
	// Top-level fields win when present, matching Xray's share-link convention.
	if q.Has("mode") {
		extra.Mode = q.Get("mode")
	}
	if q.Has("path") {
		extra.Path = q.Get("path")
	}
	if q.Has("host") {
		extra.Host = q.Get("host")
	}
	if extra.Path != "" {
		cfg.Path = extra.Path
	}
	if extra.Host != "" {
		cfg.Host = extra.Host
	}
	mode, err := normalizeXHTTPMode(extra.Mode)
	if err != nil {
		return nil, fmt.Errorf("xhttp: %w", err)
	}
	cfg.Mode = mode
	cfg.Headers = map[string]string{}
	for k, v := range extra.Headers {
		cfg.Headers[k] = v
	}
	if raw := q.Get("headers"); raw != "" {
		var headers map[string]string
		if err := json.Unmarshal([]byte(raw), &headers); err != nil {
			return nil, fmt.Errorf("xhttp: invalid headers JSON: %w", err)
		}
		for k, v := range headers {
			cfg.Headers[k] = v
		}
	}
	for k := range cfg.Headers {
		if strings.EqualFold(k, "host") {
			return nil, fmt.Errorf("xhttp: headers must not contain host")
		}
	}

	if raw := q.Get("xPaddingBytes"); raw != "" {
		parsed, err := parseXHTTPRange(raw)
		if err != nil {
			return nil, fmt.Errorf("xhttp: xPaddingBytes: %w", err)
		}
		cfg.XPaddingBytes = parsed
	} else if extra.XPaddingBytes != nil {
		cfg.XPaddingBytes = *extra.XPaddingBytes
	}
	if cfg.XPaddingBytes.To <= 0 || cfg.XPaddingBytes.From <= 0 {
		cfg.XPaddingBytes = xhttpRange{100, 1000}
	}
	cfg.XPaddingObfsMode = extra.XPaddingObfsMode
	if q.Has("xPaddingObfsMode") {
		cfg.XPaddingObfsMode = boolValue(q, "xPaddingObfsMode")
	}
	if extra.XPaddingKey != "" {
		cfg.XPaddingKey = extra.XPaddingKey
	}
	if extra.XPaddingHeader != "" {
		cfg.XPaddingHeader = extra.XPaddingHeader
	}
	if extra.XPaddingPlacement != "" {
		cfg.XPaddingPlacement = extra.XPaddingPlacement
	}
	if extra.XPaddingMethod != "" {
		cfg.XPaddingMethod = extra.XPaddingMethod
	}
	switch cfg.XPaddingPlacement {
	case "cookie", "header", "query", "queryInHeader":
	default:
		return nil, fmt.Errorf("xhttp: unsupported padding placement %q", cfg.XPaddingPlacement)
	}
	switch cfg.XPaddingMethod {
	case "repeat-x", "tokenish":
	default:
		return nil, fmt.Errorf("xhttp: unsupported padding method %q", cfg.XPaddingMethod)
	}

	cfg.NoGRPCHeader = extra.NoGRPCHeader
	if q.Has("noGRPCHeader") {
		cfg.NoGRPCHeader = boolValue(q, "noGRPCHeader")
	}
	if extra.UplinkHTTPMethod != "" {
		cfg.UplinkHTTPMethod = strings.ToUpper(extra.UplinkHTTPMethod)
	}
	if raw := q.Get("uplinkHTTPMethod"); raw != "" {
		cfg.UplinkHTTPMethod = strings.ToUpper(raw)
	}
	cfg.SessionIDPlacement = extra.SessionIDPlacement
	cfg.SeqPlacement = extra.SeqPlacement
	if q.Has("sessionIDPlacement") {
		cfg.SessionIDPlacement = q.Get("sessionIDPlacement")
	}
	if q.Has("seqPlacement") {
		cfg.SeqPlacement = q.Get("seqPlacement")
	}
	cfg.SessionIDKey = extra.SessionIDKey
	if q.Has("sessionIDKey") {
		cfg.SessionIDKey = q.Get("sessionIDKey")
	}
	cfg.SeqKey = extra.SeqKey
	if q.Has("seqKey") {
		cfg.SeqKey = q.Get("seqKey")
	}
	cfg.SessionIDTable = extra.SessionIDTable
	if extra.SessionIDLength != nil {
		cfg.SessionIDLength = *extra.SessionIDLength
	}
	if q.Has("sessionIDTable") {
		cfg.SessionIDTable = q.Get("sessionIDTable")
	}
	if raw := q.Get("sessionIDLength"); raw != "" {
		parsed, err := parseXHTTPRange(raw)
		if err != nil {
			return nil, fmt.Errorf("xhttp: sessionIDLength: %w", err)
		}
		cfg.SessionIDLength = parsed
	}
	switch cfg.SessionIDPlacement {
	case "", "path":
		cfg.SessionIDPlacement = "path"
	case "query", "header", "cookie":
	default:
		return nil, fmt.Errorf("xhttp: unsupported sessionIDPlacement %q", cfg.SessionIDPlacement)
	}
	switch cfg.SeqPlacement {
	case "", "path":
		cfg.SeqPlacement = "path"
	case "query", "header", "cookie":
	default:
		return nil, fmt.Errorf("xhttp: unsupported seqPlacement %q", cfg.SeqPlacement)
	}
	if cfg.SessionIDPlacement != "path" && cfg.SessionIDKey == "" {
		if cfg.SessionIDPlacement == "header" {
			cfg.SessionIDKey = "X-Session"
		} else {
			cfg.SessionIDKey = "x_session"
		}
	}
	if cfg.SeqPlacement != "path" && cfg.SeqKey == "" {
		if cfg.SeqPlacement == "header" {
			cfg.SeqKey = "X-Seq"
		} else {
			cfg.SeqKey = "x_seq"
		}
	}

	cfg.UplinkDataPlacement = extra.UplinkDataPlacement
	if q.Has("uplinkDataPlacement") {
		cfg.UplinkDataPlacement = q.Get("uplinkDataPlacement")
	}
	switch cfg.UplinkDataPlacement {
	case "", "auto":
		cfg.UplinkDataPlacement = "auto"
	case "body", "header", "cookie":
	default:
		return nil, fmt.Errorf("xhttp: unsupported uplinkDataPlacement %q", cfg.UplinkDataPlacement)
	}
	if cfg.Mode != xhttpModePacketUp && (cfg.UplinkDataPlacement == "header" || cfg.UplinkDataPlacement == "cookie") {
		return nil, fmt.Errorf("xhttp: uplinkDataPlacement %q requires packet-up mode", cfg.UplinkDataPlacement)
	}
	cfg.UplinkDataKey = extra.UplinkDataKey
	if q.Has("uplinkDataKey") {
		cfg.UplinkDataKey = q.Get("uplinkDataKey")
	}
	if cfg.UplinkDataKey == "" && cfg.UplinkDataPlacement != "body" && cfg.UplinkDataPlacement != "auto" {
		if cfg.UplinkDataPlacement == "cookie" {
			cfg.UplinkDataKey = "x_data"
		} else {
			cfg.UplinkDataKey = "X-Data"
		}
	}
	if extra.UplinkChunkSize != nil {
		cfg.UplinkChunkSize = *extra.UplinkChunkSize
	}
	if raw := q.Get("uplinkChunkSize"); raw != "" {
		parsed, err := parseXHTTPRange(raw)
		if err != nil {
			return nil, fmt.Errorf("xhttp: uplinkChunkSize: %w", err)
		}
		cfg.UplinkChunkSize = parsed
	}
	if extra.ScMaxEachPostBytes != nil {
		cfg.ScMaxEachPostBytes = *extra.ScMaxEachPostBytes
	}
	if raw := q.Get("scMaxEachPostBytes"); raw != "" {
		parsed, err := parseXHTTPRange(raw)
		if err != nil {
			return nil, fmt.Errorf("xhttp: scMaxEachPostBytes: %w", err)
		}
		cfg.ScMaxEachPostBytes = parsed
	}
	if !cfg.ScMaxEachPostBytes.isSet() {
		cfg.ScMaxEachPostBytes = xhttpRange{1000000, 1000000}
	}
	if extra.ScMinPostsIntervalMs != nil {
		cfg.ScMinPostsIntervalMs = *extra.ScMinPostsIntervalMs
	}
	if raw := q.Get("scMinPostsIntervalMs"); raw != "" {
		parsed, err := parseXHTTPRange(raw)
		if err != nil {
			return nil, fmt.Errorf("xhttp: scMinPostsIntervalMs: %w", err)
		}
		cfg.ScMinPostsIntervalMs = parsed
	}
	if !cfg.ScMinPostsIntervalMs.isSet() {
		cfg.ScMinPostsIntervalMs = xhttpRange{30, 30}
	}
	if len(extra.ScMaxBufferedPosts) > 0 {
		var n int
		if err := json.Unmarshal(extra.ScMaxBufferedPosts, &n); err == nil && n > 0 {
			cfg.ScMaxBufferedPosts = n
		}
	}
	if cfg.ScMaxBufferedPosts <= 0 {
		cfg.ScMaxBufferedPosts = 30
	}

	if extra.Xmux != nil {
		cfg.Xmux = extra.Xmux
	}
	if cfg.Xmux != nil && *cfg.Xmux == (xhttpXmuxConfig{}) {
		cfg.Xmux = &xhttpXmuxConfig{
			MaxConnections:   xhttpRange{3, 3},
			HMaxRequestTimes: xhttpRange{600, 900},
			HMaxReusableSecs: xhttpRange{1800, 3000},
		}
	}

	// ALPN: XHTTP over HTTP/3 only when TLS is used and h3 is offered. REALITY
	// itself always uses HTTP/2 in Xray.
	alpn := extra.ALPN
	if raw := q.Get("alpn"); raw != "" {
		alpn = lowerCSV(raw)
	}
	if cfg.UplinkHTTPMethod == "GET" && cfg.Mode != xhttpModePacketUp {
		return nil, fmt.Errorf("xhttp: uplinkHTTPMethod=GET requires packet-up mode")
	}
	for _, value := range alpn {
		if value == "h3" {
			if isReality {
				continue // Xray REALITY XHTTP always uses HTTP/2
			}
			if !isTLS {
				return nil, fmt.Errorf("xhttp: alpn=h3 requires TLS")
			}
			cfg.H3 = true
		}
	}

	if extra.DownloadSettings != nil {
		dl, err := parseXHTTPDownloadConfig(extra.DownloadSettings)
		if err != nil {
			return nil, err
		}
		if cfg.Mode == xhttpModeStreamOne {
			return nil, fmt.Errorf("xhttp: downloadSettings cannot be used with stream-one")
		}
		cfg.Download = dl
	}
	return cfg, nil
}

func parseXHTTPDownloadConfig(in *xhttpDownloadSettings) (*xhttpDownloadConfig, error) {
	if in.Address == "" || in.Port < 1 || in.Port > 65535 {
		return nil, fmt.Errorf("xhttp: downloadSettings requires address and port")
	}
	network := strings.ToLower(strings.TrimSpace(in.Network))
	if network != "" && network != "xhttp" && network != "splithttp" {
		return nil, fmt.Errorf("xhttp: downloadSettings network %q is not supported", in.Network)
	}
	security := strings.ToLower(strings.TrimSpace(in.Security))
	if security == "" {
		security = "none"
	}
	if security != "tls" && security != "none" {
		return nil, fmt.Errorf("xhttp: downloadSettings security %q is not supported", in.Security)
	}
	out := &xhttpDownloadConfig{
		Server: in.Address,
		Port:   in.Port,
		UseTLS: security == "tls",
		SNI:    in.Address,
	}
	if in.TLSSettings != nil {
		if in.TLSSettings.ServerName != "" {
			out.SNI = in.TLSSettings.ServerName
		}
		for _, v := range in.TLSSettings.ALPN {
			if strings.EqualFold(v, "h3") {
				out.H3 = true
			}
		}
		out.Insecure = in.TLSSettings.AllowInsecure || in.TLSSettings.Insecure
	}
	if out.UseTLS && out.H3 {
		// H3 needs TLS; validated below by the client.
	}
	defaultHost := out.SNI
	if defaultHost == "" {
		defaultHost = in.Address
	}
	q := url.Values{}
	if len(in.XHTTPSettings) > 0 && string(in.XHTTPSettings) != "null" {
		q.Set("extra", string(in.XHTTPSettings))
	}
	cfg, err := parseXHTTPConfig(q, defaultHost, "/", out.UseTLS, false)
	if err != nil {
		return nil, err
	}
	if out.H3 {
		cfg.H3 = true
	}
	cfg.Download = nil
	out.Config = cfg
	return out, nil
}

func normalizeXHTTPPath(path, sessionPlacement, seqPlacement string) string {
	if path == "" {
		path = "/"
	}
	if idx := strings.Index(path, "?"); idx >= 0 {
		path = path[:idx]
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if sessionPlacement == "path" || seqPlacement == "path" {
		if !strings.HasSuffix(path, "/") {
			path += "/"
		}
	}
	return path
}

func buildXHTTPConfigDefaults(ep *Endpoint) *XHTTPConfig {
	host := ep.WSHost
	if host == "" {
		if ep.TLS || ep.Reality != nil {
			host = ep.SNI
		} else {
			host = ep.Server
		}
	}
	path := ep.WSPath
	if path == "" {
		path = "/"
	}
	cfg := &XHTTPConfig{
		Mode:                 ep.XHTTPMode,
		Host:                 host,
		Path:                 path,
		XPaddingBytes:        xhttpRange{100, 1000},
		XPaddingKey:          "x_padding",
		XPaddingHeader:       "X-Padding",
		XPaddingPlacement:    "queryInHeader",
		XPaddingMethod:       "repeat-x",
		UplinkHTTPMethod:     "POST",
		SessionIDPlacement:   "path",
		SeqPlacement:         "path",
		UplinkDataPlacement:  "body",
		ScMaxEachPostBytes:   xhttpRange{1000000, 1000000},
		ScMinPostsIntervalMs: xhttpRange{30, 30},
	}
	if cfg.Mode == "" {
		cfg.Mode = "auto"
	}
	if cfg.Host == "" {
		cfg.Host = ep.Server
	}
	return cfg
}

func (c *XHTTPConfig) basePath() (string, string) {
	path := c.Path
	if path == "" {
		path = "/"
	}
	query := ""
	if idx := strings.Index(path, "?"); idx >= 0 {
		path, query = path[:idx], path[idx+1:]
	}
	path = normalizeXHTTPPath(path, c.SessionIDPlacement, c.SeqPlacement)
	return path, query
}

func (c *XHTTPConfig) newSessionID() string {
	if c.SessionIDTable != "" && c.SessionIDLength.isSet() {
		length := c.SessionIDLength.rand()
		if length > 0 {
			table := c.SessionIDTable
			if predefined, ok := xhttpPredefinedTables[table]; ok {
				table = predefined
			}
			id := make([]byte, length)
			for i := range id {
				n, err := rand.Int(rand.Reader, big.NewInt(int64(len(table))))
				if err != nil {
					break
				}
				id[i] = table[n.Int64()]
			}
			return string(id)
		}
	}
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err == nil {
		return hex.EncodeToString(buf[:])
	}
	return strconv.FormatInt(0, 16)
}

var xhttpPredefinedTables = map[string]string{
	"ALPHABET": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
	"Alphabet": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
	"BASE36":   "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
	"Base62":   "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
	"HEX":      "0123456789ABCDEF",
	"alphabet": "abcdefghijklmnopqrstuvwxyz",
	"base36":   "0123456789abcdefghijklmnopqrstuvwxyz",
	"hex":      "0123456789abcdef",
	"number":   "0123456789",
}

func xhttpEncodeHeaderPayload(data []byte, cfg *XHTTPConfig) map[string]string {
	encoded := base64.RawURLEncoding.EncodeToString(data)
	out := map[string]string{}
	if cfg.UplinkDataKey == "" {
		cfg.UplinkDataKey = "X-Data"
	}
	chunkRange := cfg.UplinkChunkSize
	if !chunkRange.isSet() {
		chunkRange = xhttpRange{3000, 4000}
	}
	for i := 0; len(encoded) > 0; i++ {
		size := chunkRange.rand()
		if size > len(encoded) {
			size = len(encoded)
		}
		out[fmt.Sprintf("%s-%d", cfg.UplinkDataKey, i)] = encoded[:size]
		encoded = encoded[size:]
	}
	return out
}

func xhttpEncodeCookiePayload(data []byte, cfg *XHTTPConfig, reqURL *url.URL) []string {
	encoded := base64.RawURLEncoding.EncodeToString(data)
	if cfg.UplinkDataKey == "" {
		cfg.UplinkDataKey = "x_data"
	}
	chunkRange := cfg.UplinkChunkSize
	if !chunkRange.isSet() {
		chunkRange = xhttpRange{2048, 3072}
	}
	var cookies []string
	for i := 0; len(encoded) > 0; i++ {
		size := chunkRange.rand()
		if size > len(encoded) {
			size = len(encoded)
		}
		cookies = append(cookies, fmt.Sprintf("%s_%d=%s", cfg.UplinkDataKey, i, encoded[:size]))
		encoded = encoded[size:]
	}
	return cookies
}

func xhttpGeneratePadding(method string, length int) string {
	if length <= 0 {
		return ""
	}
	if method == "tokenish" {
		if s := xhttpTokenishPadding(length); s != "" {
			return s
		}
	}
	return strings.Repeat("X", length)
}

func xhttpTokenishPadding(target int) string {
	const charset = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	n := (target*10 + 7) / 8
	if n < 1 {
		n = 1
	}
	buf := make([]byte, n)
	for i := range buf {
		idx, err := rand.Int(rand.Reader, big.NewInt(int64(len(charset))))
		if err != nil {
			return ""
		}
		buf[i] = charset[idx.Int64()]
	}
	value := string(buf)
	const tolerance = 2
	for iter := 0; iter < 150; iter++ {
		cur := int(hpack.HuffmanEncodeLength(value))
		diff := cur - target
		if diff >= -tolerance && diff <= tolerance {
			return value
		}
		if diff < 0 {
			if iter%2 == 0 {
				value += "X"
			} else {
				value += "Z"
			}
		} else {
			if len(value) <= 1 {
				return value
			}
			value = value[:len(value)-1]
		}
	}
	return value
}
