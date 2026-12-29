# hellcat-raw

A raw Go proxy load client. It speaks proxy protocols directly and **does not
run or depend on Xray-core**. Every request uses a valid protocol handshake
(VLESS, VMess, Trojan or Shadowsocks) and then a real HTTP request through the
proxy.

Use it only on infrastructure you own or are explicitly allowed to test.

## What is implemented

| Protocol | Transports | Notes |
|---|---|---|
| VLESS | TCP, WebSocket, TLS | No REALITY, Vision flow or VLESS Encryption yet |
| VMess | TCP, WebSocket, TLS | AEAD, `alterId` optional, ciphers `auto` / `aes-128-gcm` / `chacha20-poly1305` / `none` |
| Trojan | TCP, WebSocket, TLS | SHA-224 password hash + command + address/port + CRLF |
| Shadowsocks | TCP | AEAD and Shadowsocks 2022 ciphers; SIP003 plugins are not supported |

Not implemented yet: Hysteria2, MASQUE, REALITY, XHTTP, XDRIVE, gRPC,
HTTPUpgrade, mKCP, UDP and TUIC. Those need a QUIC/HTTP3/user-space networking
stack or Xray-specific transports; they are the next stages of this project.

The `syn` / `ack` / `flood` modes from the old Hellcat-v2 sketch are intentionally
not reproduced: they were invalid protocol traffic. This tool only sends valid
handshakes. "Intensity" comes from concurrency and rate, not from junk packets.

## Build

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
```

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
```

For VLESS/VMess a matching UUID is required. For Trojan/Shadowsocks a matching
password is required. Random credentials do not produce a valid handshake and
are not generated.

## Flags

| Flag | Default | Description |
|---|---|---|
| `-url` | — | One proxy share link. |
| `-list` | — | File with links (`-` = stdin). |
| `-proto` | `vless` | Legacy mode: `vless`, `vmess`, `trojan`, `ss`. |
| `-server` | `127.0.0.1` | Legacy mode server. |
| `-port` | `443` | Legacy mode server port. |
| `-uuid` | — | Legacy mode VLESS/VMess UUID. |
| `-password` | — | Legacy mode Trojan/Shadowsocks password. |
| `-method` | `aes-256-gcm` | Legacy mode Shadowsocks cipher. |
| `-mode` | `tcp` | Transport: `tcp` or `ws`. |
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
2. A transport connection is opened to the proxy server: plain TCP, TLS, WS or
   WSS. WebSocket uses the exact configured path (no random suffix).
3. The protocol handshake is written for the requested target. VLESS/Trojan use
   the raw protocol framing; VMess uses the AEAD client from
   [`metacubex`-compatible yuhaiin VMess](https://github.com/Asutorufa/yuhaiin)
   and Shadowsocks uses [`go-shadowsocks2`](https://github.com/go-gost/go-shadowsocks2).
4. An `http.Client` with a custom `DialContext` sends HTTP(S) GETs through the
   proxy connection. TLS to the target, redirects, timeouts and keep-alive are
   handled by Go's standard library.
5. Workers share a global rate limiter (when `-rate > 0`) and print success,
   failure, byte and request-rate statistics.

This is a real client stream, not a packet-spoofing or SYN/ACK flood tool.

## Tests

```bash
go test ./...
```

Unit tests cover link parsing, UUID parsing and VLESS/Trojan handshake bytes.
The repository does not start an Xray server in tests; integration checks were
run manually against local Xray 26.12.22 VLESS/Trojan/VMess/Shadowsocks servers
for TCP, WebSocket and TLS, including an HTTPS target.

## License

MIT. See [LICENSE](LICENSE).
