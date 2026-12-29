# hellcat-raw

A raw Go proxy load client. It speaks proxy protocols directly and **does not
run or depend on Xray-core**. Every request uses a valid protocol handshake
(VLESS, VMess, Trojan or Shadowsocks) and then a real HTTP request through the
proxy.

Use it only on infrastructure you own or are explicitly allowed to test.

## What is implemented

| Protocol | Transports | Notes |
|---|---|---|
| VLESS | TCP, WebSocket, HTTPUpgrade, TLS | No REALITY, Vision flow or VLESS Encryption yet |
| VMess | TCP, WebSocket, HTTPUpgrade, TLS | AEAD, `alterId` optional, ciphers `auto` / `aes-128-gcm` / `chacha20-poly1305` / `none` |
| Trojan | TCP, WebSocket, HTTPUpgrade, TLS | SHA-224 password hash + command + address/port + CRLF |
| Shadowsocks | TCP | AEAD and Shadowsocks 2022 ciphers; SIP003 plugins are not supported |
| Hysteria2 | QUIC/UDP | TLS, auth, optional `obfs=salamander`; `mport` uses its first port |
| MASQUE | HTTP/3 CONNECT-IP | TLS, HTTP Basic auth, `remoteDNS`; HTTP/3 only, no WARP/HTTP2 |

Not implemented yet: REALITY, XHTTP, XDRIVE, gRPC, mKCP, TUIC, WireGuard, UDP and
MASQUE over HTTP/2 or WARP. Those need Xray-specific
transports or more networking stack work; they are the next stages of this
project.

The `syn` / `ack` / `flood` modes from the old Hellcat-v2 sketch are intentionally
not reproduced: they were invalid protocol traffic. This tool only sends valid
handshakes. "Intensity" comes from concurrency and rate, not from junk packets.

## Build

Go 1.26+ is required by the current QUIC/gVisor dependencies.

```bash
go install github.com/kitten443/hellcat-raw@latest
# or
git clone https://github.com/kitten443/hellcat-raw.git
cd hellcat-raw
go build -o hellcat-raw .
```

## Usage

### Share links (recommended)

```bash
# VLESS over TLS
./hellcat-raw -url 'vless://UUID@example.com:443?security=tls&sni=example.com#node' \
  -clients 100 -duration 30s -target https://example.com/

# VLESS over WebSocket + TLS
./hellcat-raw -url 'vless://UUID@example.com:443?type=ws&security=tls&path=%2Fws&sni=example.com#node' \
  -clients 100 -duration 30s

# VMess (classic vmess://<base64(JSON)> or vmess://uuid@host:port?...)
./hellcat-raw -url 'vmess://BASE64_PAYLOAD' -clients 100 -duration 30s

# Trojan
./hellcat-raw -url 'trojan://PASSWORD@example.com:443?sni=example.com#node' \
  -clients 100 -duration 30s

# Shadowsocks (SIP002 or legacy base64)
./hellcat-raw -url 'ss://BASE64_METHOD_PASSWORD@example.com:8388' \
  -clients 100 -duration 30s

# Hysteria2 (QUIC)
./hellcat-raw -url 'hysteria2://AUTH@example.com:443?sni=example.com&insecure=1#hy2' \
  -clients 100 -duration 30s

# MASQUE CONNECT-IP over HTTP/3
./hellcat-raw -url 'masque://USER:PASS@example.com:443?alpn=h3&sni=example.com&insecure=1' \
  -clients 100 -duration 30s -target https://example.com/
```

For MASQUE, use a target address that is reachable from the **server** side of
the tunnel. A target on `127.0.0.1` is local to the client machine and will not
appear in the tunnel; use a public address or the server's LAN address.

### Multiple links

```bash
./hellcat-raw -list links.txt -clients 200 -duration 60s \
  -target https://example.com/ -rate 1000
```

`links.txt` contains one link per line; blank lines and `#` comments are ignored.
`-list -` reads stdin.

### Legacy flags (compatible with the old Hellcat-v2 style)

```bash
./hellcat-raw -proto vless -server 127.0.0.1 -port 443 \
  -uuid UUID -tls -mode tcp -clients 100 -duration 30s

./hellcat-raw -proto trojan -server example.com -port 443 \
  -password PASSWORD -tls -sni example.com -clients 100 -duration 30s

./hellcat-raw -proto vmess -server example.com -port 443 \
  -uuid UUID -tls -scy auto -clients 100 -duration 30s

./hellcat-raw -proto ss -server example.com -port 8388 \
  -method aes-256-gcm -password PASSWORD -clients 100 -duration 30s

./hellcat-raw -proto hysteria2 -server example.com -port 443 \
  -password AUTH -sni example.com -clients 100 -duration 30s

./hellcat-raw -proto masque -server example.com -port 443 \
  -username USER -password PASS -sni example.com -clients 100 -duration 30s
```

For VLESS/VMess a matching UUID is required. For Trojan/Shadowsocks a matching
password is required. Random credentials do not produce a valid handshake and
are not generated.

## Flags

| Flag | Default | Description |
|---|---|---|
| `-url` | — | One proxy share link. |
| `-list` | — | File with links (`-` = stdin). |
| `-proto` | `vless` | Legacy mode: `vless`, `vmess`, `trojan`, `ss`, `hysteria2`, `masque`. |
| `-server` | `127.0.0.1` | Legacy mode server. |
| `-port` | `443` | Legacy mode server port. |
| `-uuid` | — | Legacy mode VLESS/VMess UUID. |
| `-username` | — | Legacy mode MASQUE username. |
| `-password` | — | Legacy mode Trojan/Shadowsocks/Hysteria2/MASQUE password. |
| `-method` | `aes-256-gcm` | Legacy mode Shadowsocks cipher. |
| `-mode` | `tcp` | Transport: `tcp`, `ws` or `httpupgrade`. |
| `-wspath` | `/` | WebSocket path. |
| `-tls` | `true` | Use TLS/WSS in legacy mode. |
| `-sni` | server | TLS SNI. |
| `-scy` | `auto` | VMess cipher. |
| `-aid` | `0` | VMess alterId. |
| `-clients` | `50` | Number of concurrent workers. |
| `-duration` | `30s` | Run time; `0` runs until `Ctrl+C`. |
| `-rate` | `0` | Global requests per second; `0` = unlimited. |
| `-target` | `https://www.google.com/` | HTTP(S) URL requested through each proxy. |
| `-insecure` | `true` | Skip TLS verification for proxy and target. |
| `-timeout` | `30s` | Per-request timeout. |
| `-version` | — | Print version. |

## How it works

1. A link or legacy flag set is parsed into a small `Endpoint`.
2. A transport connection is opened to the proxy server: plain TCP, TLS, WS/WSS or HTTPUpgrade. WebSocket and HTTPUpgrade use the
   exact configured path (no random suffix).
3. The protocol handshake is written for the requested target. VLESS/Trojan use
   the raw protocol framing; VMess uses the AEAD client from
   [`metacubex`-compatible yuhaiin VMess](https://github.com/Asutorufa/yuhaiin)
   and Shadowsocks uses [`go-shadowsocks2`](https://github.com/go-gost/go-shadowsocks2).
4. An `http.Client` with a custom `DialContext` sends HTTP(S) GETs through the
   proxy connection. TLS to the target, redirects, timeouts and keep-alive are
   handled by Go's standard library.
5. Hysteria2 is handled by the independent Hysteria client core; MASQUE is
   handled by `quic-go`, `connect-ip-go` and a WireGuard netstack. MASQUE shares
   one CONNECT-IP tunnel per link, like a normal outbound.
6. Workers share a global rate limiter (when `-rate > 0`) and print success,
   failure, byte and request-rate statistics.

This is a real client stream, not a packet-spoofing or SYN/ACK flood tool.

## Tests

```bash
go test ./...
```

Unit tests cover link parsing, UUID parsing and VLESS/Trojan handshake bytes.
The repository does not start an Xray server in tests; integration checks were
run manually against local Xray 26.12.22 VLESS/Trojan/VMess/Shadowsocks/
Hysteria2/MASQUE servers for TCP, WebSocket, TLS, QUIC and HTTP/3, including an
HTTPS target.

## License

MIT. See [LICENSE](LICENSE).
