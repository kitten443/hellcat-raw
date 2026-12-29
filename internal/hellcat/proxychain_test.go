package hellcat

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseProxySpec(t *testing.T) {
	cases := []struct {
		raw     string
		scheme  string
		host    string
		port    int
		user    string
		pass    string
		wantErr bool
	}{
		{"socks5://u:p@example.com:1080", "socks5", "example.com", 1080, "u", "p", false},
		{"socks5h://example.com", "socks5", "example.com", 1080, "", "", false},
		{"socks4://u@example.com:1081", "socks4", "example.com", 1081, "u", "", false},
		{"socks4a://example.com:1081", "socks4a", "example.com", 1081, "", "", false},
		{"http://u:p@example.com:8080", "http", "example.com", 8080, "u", "p", false},
		{"https://example.com", "https", "example.com", 443, "", "", false},
		{"ftp://example.com:21", "", "", 0, "", "", true},
	}
	for _, tc := range cases {
		got, err := parseProxySpec(tc.raw, false)
		if tc.wantErr {
			if err == nil {
				t.Errorf("parseProxySpec(%q) expected error", tc.raw)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseProxySpec(%q): %v", tc.raw, err)
			continue
		}
		if got.Scheme != tc.scheme || got.Host != tc.host || got.Port != tc.port || got.User != tc.user || got.Pass != tc.pass {
			t.Errorf("parseProxySpec(%q) = %+v", tc.raw, got)
		}
	}
}

func TestParseDirectProxyLink(t *testing.T) {
	ep, err := parseLink("socks5://u:p@example.com:1080")
	if err != nil {
		t.Fatal(err)
	}
	if ep.Proto != "socks5" || ep.Server != "example.com" || ep.Port != 1080 || ep.Proxy == nil || ep.Proxy.User != "u" || ep.Proxy.Pass != "p" {
		t.Fatalf("unexpected endpoint: %+v", ep)
	}
	ep, err = parseLink("https://example.com:8443?insecure=1")
	if err != nil {
		t.Fatal(err)
	}
	if ep.Proto != "https" || !ep.TLS || !ep.Insecure || ep.Proxy == nil || ep.Proxy.Port != 8443 || !ep.Proxy.Insecure {
		t.Fatalf("unexpected endpoint: %+v", ep)
	}
}

func TestLoadProxySpecs(t *testing.T) {
	file := filepath.Join(t.TempDir(), "proxies.txt")
	if err := os.WriteFile(file, []byte("# comment\nsocks5://127.0.0.1:1080\n\nhttp://u:p@127.0.0.1:8080\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	specs, err := loadProxySpecs([]string{"socks4a://127.0.0.1:1081"}, file, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(specs) != 3 || specs[0].Scheme != "socks4a" || specs[1].Scheme != "socks5" || specs[2].Scheme != "http" || !specs[1].Insecure {
		t.Fatalf("unexpected specs: %+v", specs)
	}
}
