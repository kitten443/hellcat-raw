package hellcat

import (
	"context"
	"net/url"
	"strings"
	"testing"
)

func TestParseVLESSXHTTPLink(t *testing.T) {
	ep, err := parseLink("vless://" + testUUID + "@example.com:443?type=xhttp&security=tls&sni=example.com&path=%2Fx&mode=stream-up#x")
	if err != nil {
		t.Fatal(err)
	}
	if ep.Mode != "xhttp" || ep.XHTTPMode != "stream-up" || ep.WSPath != "/x" || !ep.TLS || ep.XHTTP == nil || ep.XHTTP.Mode != "stream-up" {
		t.Fatalf("unexpected endpoint: %+v", ep)
	}
	ep, err = parseLink("vless://" + testUUID + "@example.com:443?type=xhttp&security=reality&pbk=MOmu7g6uQcV0QrxWw39EwgJTICokeOCxh4Ya9t-sCGg&path=%2Fx#x")
	if err != nil {
		t.Fatal(err)
	}
	if ep.Mode != "xhttp" || ep.Reality == nil || ep.XHTTP == nil || ep.XHTTP.Mode != "auto" {
		t.Fatalf("unexpected endpoint: %+v", ep)
	}
	if _, err := parseLink("vless://" + testUUID + "@example.com:443?type=xhttp&mode=nope"); err == nil {
		t.Fatal("expected invalid XHTTP mode error")
	}
}

func TestParseXHTTPExtra(t *testing.T) {
	extra := url.QueryEscape(`{"headers":{"X-Client":"hellcat"},"xPaddingBytes":"150-250","sessionIDPlacement":"query","sessionIDKey":"sid","seqPlacement":"header","seqKey":"X-Seq","uplinkDataPlacement":"header","uplinkDataKey":"X-Data","xPaddingObfsMode":true,"xPaddingPlacement":"header","xPaddingHeader":"X-Pad","xPaddingKey":"pad","xPaddingMethod":"repeat-x","scMaxEachPostBytes":"200000-300000"}`)
	ep, err := parseLink("vless://" + testUUID + "@example.com:443?type=xhttp&security=tls&sni=example.com&path=%2Fx&mode=packet-up&extra=" + extra)
	if err != nil {
		t.Fatal(err)
	}
	cfg := ep.XHTTP
	if cfg == nil || cfg.Headers["X-Client"] != "hellcat" || cfg.XPaddingBytes.From != 150 || cfg.XPaddingBytes.To != 250 || cfg.SessionIDPlacement != "query" || cfg.SessionIDKey != "sid" || cfg.SeqPlacement != "header" || cfg.SeqKey != "X-Seq" || cfg.UplinkDataPlacement != "header" || cfg.UplinkDataKey != "X-Data" || !cfg.XPaddingObfsMode || cfg.XPaddingPlacement != "header" || cfg.XPaddingHeader != "X-Pad" || cfg.XPaddingKey != "pad" || cfg.ScMaxEachPostBytes.From != 200000 {
		t.Fatalf("unexpected config: %+v", cfg)
	}
}

func TestNormalizeXHTTPPath(t *testing.T) {
	if got := normalizeXHTTPPath("/x", "path", "path"); got != "/x/" {
		t.Fatalf("got %q", got)
	}
	if got := normalizeXHTTPPath("/x", "query", "header"); got != "/x" {
		t.Fatalf("got %q", got)
	}
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestXHTTPPaddingRequest(t *testing.T) {
	base := mustParseURL(t, "https://example.com/x/")
	cfg := &XHTTPConfig{
		Headers:           map[string]string{},
		XPaddingBytes:     xhttpRange{100, 100},
		XPaddingPlacement: "queryInHeader",
		XPaddingMethod:    "repeat-x",
		UplinkHTTPMethod:  "POST",
	}
	req, err := xhttpNewRequest(context.Background(), "GET", base, cfg, "", "", nil, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	ref := req.Header.Get("Referer")
	if !strings.Contains(ref, "x_padding=") || len(ref) < 100 {
		t.Fatalf("unexpected referer %q", ref)
	}
}

func TestXHTTPCustomHeadersAndMeta(t *testing.T) {
	base := mustParseURL(t, "https://example.com/x/")
	cfg := &XHTTPConfig{
		Headers:             map[string]string{"X-Client": "hellcat"},
		XPaddingBytes:       xhttpRange{200, 200},
		XPaddingObfsMode:    true,
		XPaddingPlacement:   "header",
		XPaddingHeader:      "X-Pad",
		XPaddingKey:         "pad",
		XPaddingMethod:      "repeat-x",
		SessionIDPlacement:  "query",
		SessionIDKey:        "sid",
		SeqPlacement:        "header",
		SeqKey:              "X-Seq",
		UplinkDataPlacement: "header",
		UplinkDataKey:       "X-Data",
		UplinkHTTPMethod:    "POST",
	}
	req, err := xhttpNewRequest(context.Background(), "POST", base, cfg, "session-1", "7", nil, false, []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	if req.Header.Get("X-Client") != "hellcat" || req.Header.Get("X-Pad") == "" || req.Header.Get("X-Seq") != "7" {
		t.Fatalf("missing custom headers: %v", req.Header)
	}
	if req.URL.Query().Get("sid") != "session-1" {
		t.Fatalf("missing session query: %v", req.URL.RawQuery)
	}
	if req.Header.Get("X-Data-0") == "" {
		t.Fatalf("missing header payload: %v", req.Header)
	}
}

func TestParseXHTTPDownloadAndH3(t *testing.T) {
	extra := url.QueryEscape(`{"downloadSettings":{"address":"127.0.0.1","port":19480,"network":"xhttp","security":"none","xhttpSettings":{"path":"/down","host":"cdn2.example"}}}`)
	ep, err := parseLink("vless://" + testUUID + "@example.com:443?type=xhttp&security=tls&sni=example.com&path=%2Fx&extra=" + extra)
	if err != nil {
		t.Fatal(err)
	}
	if ep.XHTTP == nil || ep.XHTTP.Download == nil || ep.XHTTP.Download.Server != "127.0.0.1" || ep.XHTTP.Download.Config == nil || ep.XHTTP.Download.Config.Path != "/down" || ep.XHTTP.Download.Config.Host != "cdn2.example" {
		t.Fatalf("unexpected download config: %+v", ep.XHTTP)
	}
	ep, err = parseLink("vless://" + testUUID + "@example.com:443?type=xhttp&security=tls&sni=example.com&path=%2Fx&alpn=h3")
	if err != nil {
		t.Fatal(err)
	}
	if ep.XHTTP == nil || !ep.XHTTP.H3 {
		t.Fatalf("expected H3 config: %+v", ep.XHTTP)
	}
}
