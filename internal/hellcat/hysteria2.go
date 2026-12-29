package hellcat

import (
	"fmt"
	"net/url"
	"strings"
)

func parseHysteria2Link(raw string) (*Endpoint, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid hysteria2 URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "hysteria2") && !strings.EqualFold(u.Scheme, "hy2") {
		return nil, fmt.Errorf("not a hysteria2:// link")
	}
	host := u.Hostname()
	if err := validateHost(host); err != nil {
		return nil, fmt.Errorf("hysteria2: %w", err)
	}
	q := u.Query()
	portRaw := u.Port()
	if portRaw == "" {
		portRaw = firstCSV(q.Get("mport"))
	}
	port, err := parsePort(portRaw, 443)
	if err != nil {
		return nil, fmt.Errorf("hysteria2: %w", err)
	}
	security := strings.ToLower(queryValue(q, "security"))
	if security != "" && security != "tls" {
		return nil, fmt.Errorf("hysteria2: only TLS security is supported")
	}
	auth := ""
	if u.User != nil {
		auth = u.User.Username()
		if extra, ok := u.User.Password(); ok {
			auth += ":" + extra
		}
	}
	sni := queryValue(q, "sni", "peer")
	if sni == "" {
		sni = host
	}
	obfs := strings.ToLower(strings.TrimSpace(q.Get("obfs")))
	switch obfs {
	case "", "none":
		obfs = ""
	case "salamander":
		if q.Get("obfs-password") == "" && q.Get("obfsPassword") == "" {
			return nil, fmt.Errorf("hysteria2: obfs=salamander requires obfs-password")
		}
	default:
		return nil, fmt.Errorf("hysteria2: unsupported obfs %q", obfs)
	}
	return &Endpoint{
		Proto:        "hysteria2",
		Server:       host,
		Port:         port,
		TLS:          true,
		Insecure:     boolValue(q, "insecure", "allowInsecure"),
		SNI:          sni,
		Password:     auth,
		Obfs:         obfs,
		ObfsPassword: queryValue(q, "obfs-password", "obfsPassword"),
	}, nil
}

func firstCSV(raw string) string {
	for _, part := range strings.Split(raw, ",") {
		if part = strings.TrimSpace(part); part != "" {
			return part
		}
	}
	return ""
}
