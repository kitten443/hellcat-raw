package main

import (
	"net/url"
	"strings"
	"testing"
)

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestParseVLESSXHTTPLink(t *testing.T) {
	ep, err := parseLink("vless://" + testUUID + "@example.com:443?type=xhttp&security=tls&sni=example.com&path=%2Fx&mode=stream-up#x")
	if err != nil {
		t.Fatal(err)
	}
	if ep.Mode != "xhttp" || ep.XHTTPMode != "stream-up" || ep.WSPath != "/x" || !ep.TLS {
		t.Fatalf("unexpected endpoint: %+v", ep)
	}
	ep, err = parseLink("vless://" + testUUID + "@example.com:443?type=xhttp&security=reality&pbk=MOmu7g6uQcV0QrxWw39EwgJTICokeOCxh4Ya9t-sCGg&path=%2Fx#x")
	if err != nil {
		t.Fatal(err)
	}
	if ep.Mode != "xhttp" || ep.Reality == nil || ep.XHTTPMode != "auto" {
		t.Fatalf("unexpected endpoint: %+v", ep)
	}
	if _, err := parseLink("vless://" + testUUID + "@example.com:443?type=xhttp&mode=nope"); err == nil {
		t.Fatal("expected invalid XHTTP mode error")
	}
}

func TestSplitXHTTPPath(t *testing.T) {
	path, query := splitXHTTPPath("/x")
	if path != "/x/" || query != "" {
		t.Fatalf("got path=%q query=%q", path, query)
	}
	path, query = splitXHTTPPath("x?ed=1")
	if path != "/x/" || query != "ed=1" {
		t.Fatalf("got path=%q query=%q", path, query)
	}
	path, _ = splitXHTTPPath("/x/")
	if path != "/x/" {
		t.Fatalf("got path=%q", path)
	}
}

func TestAppendXHTTPPath(t *testing.T) {
	base := mustParseURL(t, "https://example.com/x/")
	got := appendXHTTPPath(base, "sess", "0").String()
	if got != "https://example.com/x/sess/0" {
		t.Fatalf("got %q", got)
	}
}

func TestXHTTPRequestURLPadding(t *testing.T) {
	base := mustParseURL(t, "https://example.com/x/")
	got := xhttpRequestURL(base)
	if strings.Count(got, "x_padding=") != 1 || !strings.Contains(got, "XXX") {
		t.Fatalf("got %q", got)
	}
}
