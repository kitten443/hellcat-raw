package hellcat

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"strings"
	"testing"
)

const testUUID = "27848739-7e62-4138-9fd3-098a63964b6b"

func TestParseVLESSLink(t *testing.T) {
	ep, err := parseLink("vless://" + testUUID + "@example.com:443?type=ws&security=tls&sni=edge.example.com&path=%2Fws&host=cdn.example.com#node")
	if err != nil {
		t.Fatal(err)
	}
	if ep.Proto != "vless" || ep.Server != "example.com" || ep.Port != 443 || !ep.TLS || ep.Mode != "ws" || ep.WSPath != "/ws" || ep.WSHost != "cdn.example.com" || ep.SNI != "edge.example.com" {
		t.Fatalf("unexpected endpoint: %+v", ep)
	}
}

func TestParseVMessJSONLink(t *testing.T) {
	ep, err := parseLink("vmess://eyJ2IjoiMiIsImFkZCI6ImV4YW1wbGUuY29tIiwicG9ydCI6IjQ0MyIsImlkIjoiMjc4NDg3MzktN2U2Mi00MTM4LTlmZDMtMDk4YTYzOTY0YjZiIiwibmV0Ijoid3MiLCJwYXRoIjoiL3dzIiwidGxzIjoidGxzIiwic25pIjoiZXhhbXBsZS5jb20ifQ==")
	if err != nil {
		t.Fatal(err)
	}
	if ep.Proto != "vmess" || ep.Server != "example.com" || ep.Port != 443 || ep.Mode != "ws" || !ep.TLS {
		t.Fatalf("unexpected endpoint: %+v", ep)
	}
}

func TestParseShadowsocksLink(t *testing.T) {
	ep, err := parseLink("ss://YWVzLTI1Ni1nY206c2VjcmV0@example.com:8388#ss")
	if err != nil {
		t.Fatal(err)
	}
	if ep.Proto != "ss" || ep.Server != "example.com" || ep.Port != 8388 || ep.Method != "aes-256-gcm" || ep.Password != "secret" {
		t.Fatalf("unexpected endpoint: %+v", ep)
	}
}

func TestParseUUID(t *testing.T) {
	got, err := parseUUID(strings.ToUpper(testUUID))
	if err != nil {
		t.Fatal(err)
	}
	want, _ := hex.DecodeString(strings.ReplaceAll(testUUID, "-", ""))
	if !bytes.Equal(got[:], want) {
		t.Fatalf("uuid mismatch: %x != %x", got, want)
	}
	if _, err := parseUUID("not-a-uuid"); err == nil {
		t.Fatal("expected an error")
	}
}

func TestBuildVLESSRequest(t *testing.T) {
	uuid, _ := parseUUID(testUUID)
	request, err := buildVLESSRequest(uuid, "1.2.3.4", 443, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(request) != 1+16+1+1+2+1+4 {
		t.Fatalf("unexpected length %d", len(request))
	}
	if request[0] != 0 || request[17] != 0 || request[18] != 1 || request[19] != 0x01 || request[20] != 0xbb {
		t.Fatalf("unexpected header: %x", request[:21])
	}
}

func TestBuildTrojanRequest(t *testing.T) {
	request, err := buildTrojanRequest("secret", "1.2.3.4", 443)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum224([]byte("secret"))
	wantPrefix := hex.EncodeToString(sum[:]) + "\r\n\x01\x01\x01\x02\x03\x04\x01\xbb\r\n"
	if string(request) != wantPrefix {
		t.Fatalf("unexpected request:\n got %q\nwant %q", request, wantPrefix)
	}
}

func TestParseVLESSHTTPUpgradeLink(t *testing.T) {
	ep, err := parseLink("vless://" + testUUID + "@example.com:443?type=httpupgrade&security=tls&path=%2Fup&sni=example.com#up")
	if err != nil {
		t.Fatal(err)
	}
	if ep.Mode != "httpupgrade" || ep.WSPath != "/up" || !ep.TLS {
		t.Fatalf("unexpected endpoint: %+v", ep)
	}
}

func TestParseVLESSGRPCLink(t *testing.T) {
	ep, err := parseLink("vless://" + testUUID + "@example.com:443?type=grpc&security=tls&serviceName=mygrpc&authority=grpc.example.com&sni=example.com#g")
	if err != nil {
		t.Fatal(err)
	}
	if ep.Mode != "grpc" || ep.ServiceName != "mygrpc" || ep.Authority != "grpc.example.com" || !ep.TLS {
		t.Fatalf("unexpected endpoint: %+v", ep)
	}
	ep, err = parseLink("vless://" + testUUID + "@example.com:443?type=grpc&security=none#g")
	if err != nil {
		t.Fatal(err)
	}
	if ep.ServiceName != "GunService" {
		t.Fatalf("unexpected default service name: %q", ep.ServiceName)
	}
}

func TestParseVLESSEncryptionLink(t *testing.T) {
	key := "eciS-w3z3fI_3FZUg4LBFQbdrH-ah3QFt_I4QPtdt1E"
	ep, err := parseLink("vless://" + testUUID + "@example.com:443?security=none&encryption=mlkem768x25519plus.native.0rtt." + key + "#enc")
	if err != nil {
		t.Fatal(err)
	}
	if ep.Encryption == nil || ep.Encryption.Seconds != 1 || len(ep.Encryption.NfsPKeysBytes) != 1 {
		t.Fatalf("unexpected encryption: %+v", ep.Encryption)
	}
	ep, err = parseLink("vless://" + testUUID + "@example.com:443?security=none&encryption=none#enc")
	if err != nil {
		t.Fatal(err)
	}
	if ep.Encryption != nil {
		t.Fatalf("encryption=none should be nil")
	}
	ep, err = parseLink("vless://" + testUUID + "@example.com:443?security=none&flow=xtls-rprx-vision&encryption=mlkem768x25519plus.native.0rtt." + key + "#enc")
	if err != nil || ep.Flow != "xtls-rprx-vision" || ep.Encryption == nil {
		t.Fatalf("encryption+vision parse failed: %v %+v", err, ep)
	}
	if _, err := parseLink("vless://" + testUUID + "@example.com:443?security=none&encryption=bad"); err == nil {
		t.Fatal("expected invalid encryption error")
	}
}

func TestParseVLESSRealityLink(t *testing.T) {
	ep, err := parseLink("vless://" + testUUID + "@example.com:443?security=reality&pbk=MOmu7g6uQcV0QrxWw39EwgJTICokeOCxh4Ya9t-sCGg&sid=abcd&fp=chrome&sni=example.com&flow=xtls-rprx-vision&type=tcp#r")
	if err != nil {
		t.Fatal(err)
	}
	if ep.Reality == nil || len(ep.Reality.PublicKey) != 32 || string(ep.Reality.ShortID) != "\xab\xcd" || ep.Reality.Fingerprint != "chrome" || ep.Flow != "xtls-rprx-vision" || ep.TLS {
		t.Fatalf("unexpected endpoint: %+v reality=%+v", ep, ep.Reality)
	}
	if _, err := parseLink("vless://" + testUUID + "@example.com:443?security=reality&pbk=MOmu7g6uQcV0QrxWw39EwgJTICokeOCxh4Ya9t-sCGg&type=ws"); err == nil {
		t.Fatal("expected REALITY+ws to be rejected")
	}
}

func TestBuildVLESSVisionAddons(t *testing.T) {
	uuid, _ := parseUUID(testUUID)
	request, err := buildVLESSRequest(uuid, "1.2.3.4", 443, "xtls-rprx-vision")
	if err != nil {
		t.Fatal(err)
	}
	if request[17] != 18 || request[18] != 0x0a || request[19] != 16 || string(request[20:36]) != "xtls-rprx-vision" {
		t.Fatalf("unexpected addons: %x", request[17:36])
	}
}

func TestVisionConnDirectCopySwitch(t *testing.T) {
	uuid, _ := parseUUID(testUUID)
	// Command 2 (direct copy): block content "ab" is still in the outer TLS
	// stream; bytes after it and future reads come from the raw TCP socket.
	padded := append([]byte{}, uuid[:]...)
	padded = append(padded, 2, 0, 2, 0, 0, 'a', 'b')
	padded = append(padded, 'c', 'd')
	raw := &bytesConn{data: []byte("ef")}
	conn := newVisionConn(&bytesConn{data: padded}, uuid, raw)
	var got []byte
	for len(got) < 6 {
		buf := make([]byte, 6-len(got))
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, buf[:n]...)
	}
	if string(got) != "abcdef" {
		t.Fatalf("got %q", got)
	}
}

func TestVisionConnUnpadding(t *testing.T) {
	uuid, _ := parseUUID(testUUID)
	// One padded block with UUID + command 1 (end) + content "ok" + padding 3,
	// followed by raw data.
	padded := append([]byte{}, uuid[:]...)
	padded = append(padded, 1, 0, 2, 0, 3, 'o', 'k', 0, 0, 0, 'r', 'a', 'w')
	conn := newVisionConn(&bytesConn{data: padded}, uuid, nil)
	out := make([]byte, 7)
	n, err := conn.Read(out)
	if err != nil {
		t.Fatal(err)
	}
	if string(out[:n]) != "okraw" {
		t.Fatalf("got %q", out[:n])
	}
}

// bytesConn is a minimal net.Conn reader used by the vision unit test.
type bytesConn struct {
	data []byte
	net.Conn
}

func (c *bytesConn) Read(p []byte) (int, error) {
	if len(c.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, c.data)
	c.data = c.data[n:]
	return n, nil
}

func TestParseHysteria2Link(t *testing.T) {
	ep, err := parseLink("hysteria2://secret@example.com:8443?security=tls&sni=edge.example.com&obfs=salamander&obfs-password=psk&insecure=1#hy2")
	if err != nil {
		t.Fatal(err)
	}
	if ep.Proto != "hysteria2" || ep.Server != "example.com" || ep.Port != 8443 || ep.Password != "secret" || ep.SNI != "edge.example.com" || ep.Obfs != "salamander" || ep.ObfsPassword != "psk" || !ep.Insecure {
		t.Fatalf("unexpected endpoint: %+v", ep)
	}
}

func TestParseMasqueLink(t *testing.T) {
	ep, err := parseLink("masque://user:pass@example.com:443?alpn=h3&sni=edge.example.com&remoteDNS=1.1.1.1,2606:4700:4700::1111&mtu=1400#m")
	if err != nil {
		t.Fatal(err)
	}
	if ep.Proto != "masque" || ep.Server != "example.com" || ep.Port != 443 || ep.Username != "user" || ep.Password != "pass" || ep.SNI != "edge.example.com" || ep.Authority != "edge.example.com" || ep.Path != defaultMasquePath || ep.MTU != 1400 {
		t.Fatalf("unexpected endpoint: %+v", ep)
	}
	if len(ep.RemoteDNS) != 2 || ep.RemoteDNS[0] != "1.1.1.1" || ep.RemoteDNS[1] != "2606:4700:4700::1111" {
		t.Fatalf("unexpected remoteDNS: %+v", ep.RemoteDNS)
	}
	if _, err := parseLink("masque://example.com:443"); err == nil {
		t.Fatal("expected an auth error")
	}
}

func TestNormalizeTarget(t *testing.T) {
	cases := map[string]string{
		"example.com:443":       "https://example.com:443",
		"example.com:8080/a":    "http://example.com:8080/a",
		"https://example.com/":  "https://example.com/",
		"http://127.0.0.1:8080": "http://127.0.0.1:8080",
	}
	for input, want := range cases {
		got, err := normalizeTarget(input)
		if err != nil || got != want {
			t.Errorf("normalizeTarget(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
}
