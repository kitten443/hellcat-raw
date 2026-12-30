// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// REALITY/Vision wire behavior follows Xray-core (MPL-2.0).

package hellcat

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
)

// RealityConfig holds the client half of an Xray REALITY handshake.
type RealityConfig struct {
	PublicKey   []byte
	ShortID     []byte
	SpiderX     string
	Fingerprint string
}

func parseRealityConfig(q url.Values) (*RealityConfig, error) {
	rawPublicKey := queryValue(q, "pbk", "publicKey")
	if rawPublicKey == "" {
		return nil, fmt.Errorf("REALITY: pbk (public key) is missing")
	}
	publicKey, err := decodeBase64URL(rawPublicKey)
	if err != nil || len(publicKey) != 32 {
		return nil, fmt.Errorf("REALITY: invalid pbk")
	}
	var shortID []byte
	if raw := queryValue(q, "sid", "shortId"); raw != "" {
		shortID, err = hex.DecodeString(raw)
		if err != nil {
			return nil, fmt.Errorf("REALITY: invalid sid: %w", err)
		}
		if len(shortID) > 8 {
			return nil, fmt.Errorf("REALITY: sid is longer than 8 bytes")
		}
	}
	if queryValue(q, "pqv", "mldsa65Verify") != "" {
		return nil, fmt.Errorf("REALITY: ML-DSA-65 verification (pqv) is not implemented yet")
	}
	fingerprint := queryValue(q, "fp", "fingerprint")
	if fingerprint == "" {
		fingerprint = "chrome"
	}
	if _, err := realityFingerprint(fingerprint); err != nil {
		return nil, err
	}
	spiderX := queryValue(q, "spx", "spiderX")
	if spiderX == "" {
		spiderX = "/"
	}
	return &RealityConfig{
		PublicKey:   publicKey,
		ShortID:     shortID,
		SpiderX:     spiderX,
		Fingerprint: fingerprint,
	}, nil
}

func decodeBase64URL(raw string) ([]byte, error) {
	raw = strings.TrimRight(raw, "=")
	if data, err := base64.RawURLEncoding.DecodeString(raw); err == nil {
		return data, nil
	}
	if data, err := base64.RawStdEncoding.DecodeString(raw); err == nil {
		return data, nil
	}
	return base64.StdEncoding.DecodeString(raw)
}

func realityFingerprint(name string) (*utls.ClientHelloID, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "chrome", "hellochrome_auto":
		return &utls.HelloChrome_Auto, nil
	case "firefox", "hellofirefox_auto":
		return &utls.HelloFirefox_Auto, nil
	case "safari", "hellosafari_auto":
		return &utls.HelloSafari_Auto, nil
	case "ios", "helloios_auto":
		return &utls.HelloIOS_Auto, nil
	case "android", "helloandroid_11_okhttp":
		return &utls.HelloAndroid_11_OkHttp, nil
	case "edge", "helloedge_auto":
		return &utls.HelloEdge_Auto, nil
	case "360", "hello360_auto":
		return &utls.Hello360_Auto, nil
	case "qq", "helloqq_auto":
		return &utls.HelloQQ_Auto, nil
	case "random", "hellochrome_133":
		return &utls.HelloChrome_133, nil
	case "hellochrome_131":
		return &utls.HelloChrome_131, nil
	case "hellochrome_120":
		return &utls.HelloChrome_120, nil
	case "hellochrome_115_pq":
		return &utls.HelloChrome_115_PQ, nil
	case "hellochrome_100":
		return &utls.HelloChrome_100, nil
	case "hellofirefox_120":
		return &utls.HelloFirefox_120, nil
	case "hellosafari_16_0":
		return &utls.HelloSafari_16_0, nil
	case "helloios_14":
		return &utls.HelloIOS_14, nil
	case "randomized", "hellorandomizedalpn":
		return &utls.HelloRandomizedALPN, nil
	case "randomizednoalpn":
		return &utls.HelloRandomizedNoALPN, nil
	case "unsafe", "hellogolang":
		return &utls.HelloGolang, nil
	default:
		return nil, fmt.Errorf("REALITY: unknown fingerprint %q", name)
	}
}

// dialREALITY connects to the server (directly or through the -proxy chain) and
// performs the REALITY/uTLS handshake. nextProtos is non-nil for gRPC (h2).
func dialREALITY(ctx context.Context, ep *Endpoint, nextProtos []string) (net.Conn, error) {
	if ep.Reality == nil {
		return nil, fmt.Errorf("REALITY config is missing")
	}
	raw, err := dialServerTCP(ctx, ep)
	if err != nil {
		return nil, err
	}
	conn, err := realityHandshake(ctx, raw, ep, nextProtos)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	return &rawConnHolder{Conn: conn, raw: raw}, nil
}

func realityHandshake(ctx context.Context, conn net.Conn, ep *Endpoint, nextProtos []string) (net.Conn, error) {
	cfg := ep.Reality
	if cfg == nil {
		return nil, fmt.Errorf("REALITY config is missing")
	}
	fingerprint, err := realityFingerprint(cfg.Fingerprint)
	if err != nil {
		return nil, err
	}
	serverName := ep.SNI
	if serverName == "" {
		serverName = ep.Server
	}
	var authKey []byte
	var verified atomic.Bool
	utlsConfig := &utls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true, // REALITY authenticates the server with a custom certificate signature
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return fmt.Errorf("REALITY: server sent no certificate")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("REALITY: invalid server certificate: %w", err)
			}
			pub, ok := cert.PublicKey.(ed25519.PublicKey)
			if !ok {
				return fmt.Errorf("REALITY: server certificate is not REALITY-authenticated")
			}
			mac := hmac.New(sha512.New, authKey)
			mac.Write(pub)
			if !hmac.Equal(mac.Sum(nil), cert.Signature) {
				return fmt.Errorf("REALITY: server certificate signature mismatch")
			}
			verified.Store(true)
			return nil
		},
		SessionTicketsDisabled:      true,
		DynamicRecordSizingDisabled: true,
	}
	if len(nextProtos) > 0 {
		utlsConfig.NextProtos = nextProtos
	}
	uconn := utls.UClient(conn, utlsConfig, *fingerprint)
	if err := uconn.BuildHandshakeState(); err != nil {
		return nil, fmt.Errorf("REALITY: build ClientHello: %w", err)
	}
	hello := uconn.HandshakeState.Hello
	if len(hello.Raw) < 39+32 {
		return nil, fmt.Errorf("REALITY: ClientHello is too short")
	}
	hello.SessionId = make([]byte, 32)
	copy(hello.Raw[39:], hello.SessionId) // AAD uses the zeroed session ID
	hello.SessionId[0] = 26
	hello.SessionId[1] = 12
	hello.SessionId[2] = 22
	hello.SessionId[3] = 0
	binary.BigEndian.PutUint32(hello.SessionId[4:], uint32(time.Now().Unix()))
	copy(hello.SessionId[8:], cfg.ShortID)
	publicKey, err := ecdh.X25519().NewPublicKey(cfg.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("REALITY: invalid public key: %w", err)
	}
	ecdhe := uconn.HandshakeState.State13.KeyShareKeys.Ecdhe
	if ecdhe == nil {
		ecdhe = uconn.HandshakeState.State13.KeyShareKeys.MlkemEcdhe
	}
	if ecdhe == nil {
		return nil, fmt.Errorf("REALITY: fingerprint %q does not provide a TLS 1.3 key share", cfg.Fingerprint)
	}
	authKey, err = ecdhe.ECDH(publicKey)
	if err != nil {
		return nil, fmt.Errorf("REALITY: ECDH: %w", err)
	}
	authKey, err = hkdf.Key(sha256.New, authKey, hello.Random[:20], "REALITY", 32)
	if err != nil {
		return nil, fmt.Errorf("REALITY: HKDF: %w", err)
	}
	block, err := aes.NewCipher(authKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain := append([]byte(nil), hello.SessionId[:16]...)
	sealed := aead.Seal(nil, hello.Random[20:], plain, hello.Raw)
	copy(hello.SessionId, sealed)
	copy(hello.Raw[39:], hello.SessionId)
	if err := uconn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("REALITY handshake: %w", err)
	}
	if !verified.Load() {
		return nil, fmt.Errorf("REALITY: server was not authenticated")
	}
	return uconn, nil
}
