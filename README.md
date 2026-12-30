# hellcat-raw

A raw Go proxy load client. It speaks proxy protocols directly and **does not
run or depend on Xray-core**. Every request uses a valid protocol handshake
(VLESS, VMess, Trojan, Shadowsocks, Hysteria2, MASQUE, or a direct
SOCKS/HTTP proxy) and then a real HTTP request through the proxy.

Use it only on infrastructure you own or are explicitly allowed to test.

## What is implemented

| Protocol | Transports | Notes |
|---|---|---|
| VLESS | TCP, WebSocket, HTTPUpgrade, gRPC, XHTTP, TLS, REALITY | REALITY raw/gRPC/XHTTP; XHTTP H1/H2/H3; `flow=xtls-rprx-vision` incl. direct-copy (splice) downlink; VLESS Encryption (X25519/ML-KEM-768, native/xorpub/random, 0-RTT) |
| VMess | TCP, WebSocket, HTTPUpgrade, gRPC, XHTTP, TLS, REALITY | AEAD, `alterId` optional, ciphers `auto` / `aes-128-gcm` / `chacha20-poly1305` / `none`; REALITY raw/gRPC/XHTTP; XHTTP H1/H2/H3 |
| Trojan | TCP, WebSocket, HTTPUpgrade, gRPC, XHTTP, TLS, REALITY | SHA-224 password hash + command + address/port + CRLF; REALITY raw/gRPC/XHTTP; XHTTP H1/H2/H3 |
| Shadowsocks | TCP | AEAD and Shadowsocks 2022 ciphers; SIP003 plugins are not supported |
| Hysteria2 | QUIC/UDP | TLS, auth, optional `obfs=salamander`; `mport` uses its first port |
| MASQUE | HTTP/3 CONNECT-IP | TLS, HTTP Basic auth, `remoteDNS`; HTTP/3 only, no WARP/HTTP2 |
| Direct proxy outbounds | TCP | SOCKS5/5h, SOCKS4/4a, HTTP and HTTPS proxies as the endpoint; user/password auth |
| Upstream proxy chain / pool | TCP | `-proxy` repeated = chain; `-proxy-file` = rotation pool (one proxy per connection), `-proxy-chain-file` = chain from file; SOCKS5/4/HTTP/HTTPS |

Not implemented yet: XDRIVE, mKCP, TUIC, WireGuard, UDP and MASQUE over
HTTP/2 or WARP. Those need Xray-specific transports or more networking
stack work; they are the next stages of this project.

The `syn` / `ack` / `flood` modes from the old Hellcat-v2 sketch are intentionally
not reproduced: they were invalid protocol traffic. This tool only sends valid
handshakes. "Intensity" comes from concurrency and rate, not from junk packets.

## Install

`install.sh` builds the checkout with Go 1.26+ **or** downloads a prebuilt
release binary. It does **not** install or require Xray.

```bash
# from a git checkout: build and install system-wide
sudo ./install.sh

# user-local build
./install.sh --user

# prebuilt release (no Go needed; Linux amd64/arm64)
curl -fsSL https://raw.githubusercontent.com/kitten443/hellcat-raw/main/install.sh | sudo bash
curl -fsSL https://raw.githubusercontent.com/kitten443/hellcat-raw/main/install.sh | bash -s -- --user

# prebuilt from the checkout
sudo ./install.sh --prebuilt --version v0.8.5

# custom prefix / skip installing tools/Go
sudo ./install.sh --prefix /opt
sudo ./install.sh --no-deps
```

Options: `--user`, `--prefix DIR`, `--prebuilt`, `--version TAG`,
`--no-deps`. A curl-piped script has no checkout, so it selects prebuilt mode
automatically. Prebuilt binaries are ready for Linux `amd64`/`arm64`; other
architectures need the source build.

## Build

Go 1.26+ is required by the current QUIC/gVisor dependencies.

```bash
go install github.com/kitten443/hellcat-raw/cmd/hellcat-raw@latest
# or
git clone https://github.com/kitten443/hellcat-raw.git
cd hellcat-raw
go build -o hellcat-raw ./cmd/hellcat-raw
```

Project layout:

```
cmd/hellcat-raw/     CLI entry point
internal/hellcat/    link parsing, transports, protocols, engine, CLI
internal/vlessenc/   VLESS Encryption client (X25519/ML-KEM-768, 0-RTT)
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and [`examples/`](examples/) for a file map and sample links.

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

# VLESS over gRPC (TLS)
./hellcat-raw -url 'vless://UUID@example.com:443?type=grpc&security=tls&serviceName=mygrpc&sni=example.com#grpc' \
  -clients 100 -duration 30s

# VMess gRPC uses the classic JSON path field as the service name.
```

For MASQUE, use a target address that is reachable from the **server** side of
the tunnel. A target on `127.0.0.1` is local to the client machine and will not
appear in the tunnel; use a public address or the server's LAN address.

### XHTTP

VLESS/VMess/Trojan over XHTTP:

```bash
# TLS, HTTP/2, auto (packet-up)
./hellcat-raw -url 'vless://UUID@example.com:443?type=xhttp&security=tls&sni=example.com&path=%2Fx#xhttp' \
  -clients 100 -duration 30s -target https://example.com/

# HTTP/3
./hellcat-raw -url 'vless://UUID@example.com:443?type=xhttp&security=tls&sni=example.com&alpn=h3&path=%2Fx#xhttp-h3' \
  -clients 100 -duration 30s

# REALITY, auto (stream-one over HTTP/2)
./hellcat-raw -url 'vless://UUID@example.com:443?type=xhttp&security=reality&pbk=PUBLIC_KEY&sid=&fp=chrome&sni=example.com&path=%2Fx#xhttp-reality' \
  -clients 100 -duration 30s

# full XHTTP extra options
./hellcat-raw -url 'vless://UUID@example.com:443?type=xhttp&security=tls&sni=example.com&path=%2Fx&mode=packet-up&extra=%7B%22headers%22%3A%7B%22X-Client%22%3A%22hellcat%22%7D%7D#xhttp' ...
```

Modes: `auto`, `packet-up`, `stream-up`, `stream-one`. With `auto`, REALITY
uses `stream-one` and other configurations use `packet-up`, matching Xray.
HTTP/1.1 is used without TLS; TLS/REALITY use HTTP/2; TLS with `alpn=h3` uses
HTTP/3. `stream-up` and `stream-one` require TLS, REALITY or HTTP/3.

`extra` JSON and flat query options are supported: custom `headers`,
`xPaddingBytes`, `xPaddingObfsMode`/`xPaddingKey`/`xPaddingHeader`/
`xPaddingPlacement`/`xPaddingMethod` (`repeat-x` and `tokenish`),
`sessionIDPlacement`/`sessionIDKey`, `seqPlacement`/`seqKey`,
`uplinkDataPlacement`/`uplinkDataKey`/`uplinkChunkSize`, `uplinkHTTPMethod`,
`noGRPCHeader`, `scMaxEachPostBytes`, `scMinPostsIntervalMs`,
`scMaxBufferedPosts`, `sessionIDTable`/`sessionIDLength`, `xmux`, and
`downloadSettings` (separate GET endpoint with its own TLS/HTTP2/HTTP3 and
XHTTP path/host/options).

`xmux` limits are applied through an HTTP-client carrier pool: `maxConnections`,
`maxConcurrency`, `cMaxReuseTimes`, `hMaxRequestTimes` and `hMaxReusableSecs`.
`hKeepAlivePeriod` is accepted but not used for keepalive. Server-only options
(`noSSEHeader`, `scStreamUpServerSecs`) are accepted and ignored.

HTTP/3 cannot be combined with `-proxy` TCP chains; use direct or H1/H2 for
chained traffic. REALITY XHTTP always uses HTTP/2, as in Xray.

### VLESS Encryption

`encryption=` is supported for VLESS. Take the `encryption` value from
`xray vlessenc` (the server uses the matching `decryption` value):

```bash
./hellcat-raw -url 'vless://UUID@example.com:443?security=none&encryption=mlkem768x25519plus.native.0rtt.KEY#enc' \
  -clients 100 -duration 30s -target https://example.com/

# legacy flags
./hellcat-raw -proto vless -server example.com -port 443 -uuid UUID \
  -encryption 'mlkem768x25519plus.native.0rtt.KEY' -tls=false ...
```

Format: `mlkem768x25519plus.<mode>.<rtt>.<padding>.<key>...`

- modes: `native`, `xorpub`, `random`;
- RTT: `1rtt` or `0rtt` (0-RTT tickets are cached per link);
- padding blocks such as `100-111-1111.75-0-111.50-0-3333`;
- server public keys: X25519 (32 bytes) or ML-KEM-768 (1184 bytes), base64url.

Supported with all VLESS transports, REALITY and `flow=xtls-rprx-vision`.
`encryption=none` or an absent field means standard VLESS without encryption.
Invalid or unsupported values fail during link parsing; there is no silent
downgrade.

### REALITY

REALITY is supported for VLESS/VMess/Trojan over raw TCP and gRPC:

```bash
./hellcat-raw -url 'vless://UUID@example.com:443?security=reality&pbk=PUBLIC_KEY&sid=SHORT_ID&fp=chrome&sni=example.com&flow=xtls-rprx-vision&type=tcp#reality' \
  -clients 100 -duration 30s -target https://example.com/

# REALITY + gRPC
./hellcat-raw -url 'vless://UUID@example.com:443?security=reality&pbk=PUBLIC_KEY&sid=&fp=chrome&sni=example.com&type=grpc&serviceName=mygrpc#reality-grpc' \
  -clients 100 -duration 30s
```

Fields: `pbk` (server public key), `sid` (hex short id, up to 8 bytes), `fp`
(uTLS fingerprint: `chrome`, `firefox`, `safari`, `ios`, `android`, `edge`,
`random`, etc.), `sni`, optional `spx` and `flow=xtls-rprx-vision`. REALITY is
allowed only with `tcp` and `grpc`, matching Xray.

Limitations: `pqv`/ML-DSA-65 verification is not implemented; on auth failure the
client returns an error and does not simulate the `spx` spider/fallback crawler.
`flow=xtls-rprx-vision` works for HTTP and HTTPS targets: the padded server
downlink is decoded, and the XTLS direct-copy/splice switch (raw downlink after
`CommandPaddingDirect`) is handled. Client-side Vision upload padding is not
implemented; the server accepts the raw upload.

### Direct SOCKS5/SOCKS4/HTTP/HTTPS proxies

These links make the endpoint itself a plain TCP proxy, with no VLESS/Trojan
handshake:

```bash
./hellcat-raw -url 'socks5://user:pass@proxy.example.com:1080' \
  -clients 100 -duration 30s -target https://example.com/
./hellcat-raw -url 'socks5h://proxy.example.com:1080' ...
./hellcat-raw -url 'socks4a://proxy.example.com:1080' ...
./hellcat-raw -url 'http://user:pass@proxy.example.com:8080' ...
./hellcat-raw -url 'https://user:pass@proxy.example.com:443' ...
```

A list can mix them; workers rotate through endpoints:

```bash
cat > proxies.txt <<'L'
socks5://127.0.0.1:1080
socks4a://127.0.0.1:1081
http://u:p@127.0.0.1:8080
https://u:p@127.0.0.1:8443
L
./hellcat-raw -list proxies.txt -clients 100 -duration 30s
```

### Chaining through SOCKS5/4/HTTP/HTTPS proxies

`-proxy` is repeatable. The flags form a chain in the given order: your IP is
seen by the first proxy only, the next proxy connects to the next hop, and the
last hop connects to the hellcat-raw endpoint.

```bash
# VLESS through one SOCKS5 proxy
./hellcat-raw -url 'vless://UUID@node.example.com:443?security=tls&sni=node.example.com#node' \
  -proxy 'socks5://user:pass@proxy.example.com:1080' \
  -clients 100 -duration 30s

# VLESS through SOCKS5 -> HTTP -> HTTPS chain
./hellcat-raw -url 'vless://UUID@node.example.com:443#node' \
  -proxy 'socks5://user:pass@proxy1.example.com:1080' \
  -proxy 'http://user:pass@proxy2.example.com:8080' \
  -proxy 'https://proxy3.example.com:443' \
  -clients 100 -duration 30s

# Rotation pool from a file: one proxy per new connection
# (proxy.txt can be a downloaded proxy list, one URL per line)
./hellcat-raw -url 'vless://UUID@node.example.com:443#node' \
  -proxy-file proxy.txt -clients 100 -duration 30s

# Explicit chain from a file (all entries are hops in order)
./hellcat-raw -url 'vless://UUID@node.example.com:443#node' \
  -proxy-file chain.txt -proxy-chain-file -clients 100 -duration 30s

# Rotate repeated -proxy flags instead of chaining them
./hellcat-raw -url 'vless://UUID@node.example.com:443#node' \
  -proxy 'socks5://p1:1080' -proxy 'socks5://p2:1080' -proxy-rotate \
  -clients 100 -duration 30s
```

Proxy schemes: `socks5://`, `socks5h://`, `socks://` (SOCKS5), `socks4://`,
`socks4a://`, `http://`, `https://`. Credentials use `user:pass@`. HTTPS
proxies use TLS and the global `-insecure` setting.

Important: `-proxy-file` is a **rotation pool by default** — each new
connection picks one proxy (round-robin). It is not a chain unless you pass
`-proxy-chain-file`. This matters for downloaded lists: a 1000-entry free-proxy
list used as a chain will fail almost always; used as a pool, each connection
gets one candidate. Free lists are mostly dead: test with `-verbose` and keep
only live proxies before running 1000 workers.

`-proxy` only works for TCP-based protocols/transports (VLESS, VMess, Trojan,
Shadowsocks, direct proxies). Hysteria2 and MASQUE use UDP/QUIC and are rejected
with `-proxy`. A chain is not anonymity against the first proxy: it still sees
your IP. Use proxies you own or are authorized to use, and do not use this to
bypass access controls you are not allowed to test.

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

./hellcat-raw -proto vless -server example.com -port 443 -uuid UUID \
  -mode grpc -service mygrpc -clients 100 -duration 30s
```

For an endpoint reached through an upstream proxy:

```bash
./hellcat-raw -proto vless -server node.example.com -port 443 -uuid UUID \
  -proxy 'socks5://user:pass@proxy.example.com:1080' \
  -clients 100 -duration 30s
```

For VLESS/VMess a matching UUID is required. For Trojan/Shadowsocks a matching
password is required. Random credentials do not produce a valid handshake and
are not generated.

## Performance tuning

- **Keep only live proxies.** Free lists contain dead/handshake-breaking
  entries. A 1000-worker run is only as good as the number of proxies that
  actually support REALITY; filter with a proxy checker or `-verbose` first.
- **Use enough fds.** For 1000 workers: `ulimit -n 65535`. Each worker may hold
  a TCP connection plus a TLS/REALITY socket.
- **Use `-proxy-file` as a pool**, not a chain. Chaining 1000 free proxies fails
  by design.
- **Xray server logging:** `"loglevel": "warning"` (no access log) avoids
  writing several lines per request; INFO logging can dominate CPU at 300+ rps.
- **Use a local/fast target** when measuring RPS (e.g. a tiny static HTTP
  server); use a large file when measuring throughput. Avoid `www.google.com`
  for stable numbers.
- **Don't over-subscribe workers.** 100–300 workers through 100 stable proxies
  often beats 1000 through 1100 flaky ones; effective throughput is
  `success_rate × RPS`.
- **Server CPU:** at ~400 rps, VLESS+REALITY+Vision used ~0.6–1.0 vCPU on our
  test server in INFO logging mode. Profile the server separately; NIC and RAM
  were not the bottleneck.
- **Keep-alive:** since v0.8.5 the client's idle pool scales with `-clients`
  (1000 workers → 1000 idle connections per host), instead of closing and
  redialing after every wave.

## Flags

| Flag | Default | Description |
|---|---|---|
| `-url` | — | One proxy link, including direct `socks5://`, `socks4://`, `http://` or `https://` proxies. |
| `-list` | — | File with links (`-` = stdin). |
| `-proxy` | — | Upstream TCP proxy URL; repeatable, chained in order. |
| `-proxy-file` | — | File with upstream proxy URLs; **rotation pool** (one per new connection) by default (`-` = stdin). |
| `-proxy-chain-file` | false | Treat every `-proxy-file` entry as one chain hop instead of a rotation pool. |
| `-proxy-rotate` | false | Rotate repeated `-proxy` flags (one per connection) instead of chaining them. |
| `-verbose` | false | Log the first 100 request errors (the first 5 are always logged). |
| `-proto` | `vless` | Legacy mode: `vless`, `vmess`, `trojan`, `ss`, `hysteria2`, `masque`. |
| `-server` | `127.0.0.1` | Legacy mode server. |
| `-port` | `443` | Legacy mode server port. |
| `-uuid` | — | Legacy mode VLESS/VMess UUID. |
| `-username` | — | Legacy mode MASQUE username. |
| `-password` | — | Legacy mode Trojan/Shadowsocks/Hysteria2/MASQUE password. |
| `-encryption` | — | Legacy mode VLESS Encryption value (`none` or `mlkem768x25519plus...`). |
| `-method` | `aes-256-gcm` | Legacy mode Shadowsocks cipher. |
| `-mode` | `tcp` | Transport: `tcp`, `ws`, `httpupgrade`, `grpc` or `xhttp`. |
| `-service` | `GunService` | Legacy mode gRPC service name. |
| `-wspath` | `/` | WebSocket path. |
| `-tls` | `true` | Use TLS/WSS in legacy mode. |
| `-sni` | server | TLS SNI. |
| `-scy` | `auto` | VMess cipher. |
| `-aid` | `0` | VMess alterId. |
| `-clients` | `50` | Number of concurrent workers. |
| `-duration` | `30s` | Run time. Accepts `30s`, `16m40s`, or bare seconds like `1000`; `0` runs until `Ctrl+C`. |
| `-rate` | `0` | Global requests per second; `0` = unlimited. |
| `-target` | `https://www.google.com/` | HTTP(S) URL requested through each proxy. |
| `-insecure` | `true` | Skip TLS verification for proxy and target. |
| `-timeout` | `30s` | Per-request timeout. Accepts `30s` or bare seconds. |
| `-version` | — | Print version. |

## How it works

1. A link or legacy flag set is parsed into a small `Endpoint`.
2. A transport connection is opened to the proxy server: plain TCP, TLS,
   REALITY/uTLS, WS/WSS, HTTPUpgrade, gRPC or XHTTP, optionally through the
   `-proxy` chain. WebSocket and HTTPUpgrade use the exact configured path (no
   random suffix). gRPC opens a `/serviceName/Tun` HTTP/2 stream (TLS/h2 or
   h2c). XHTTP uses packet-up/stream-up/stream-one requests over HTTP/1.1,
   HTTP/2 or HTTP/3 with configurable metadata placement, padding, headers and
   an xmux carrier pool.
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
6. Direct `socks5://`, `socks4://`, `http://` and `https://` endpoints skip the
   VLESS/Trojan handshake and simply tunnel the target through that proxy.
7. Workers share a global rate limiter (when `-rate > 0`) and print success,
   failure, byte and request-rate statistics.

This is a real client stream, not a packet-spoofing or SYN/ACK flood tool.

## Tests

```bash
go test ./...
```

Unit tests cover link parsing, UUID parsing and VLESS/Trojan handshake bytes.
The repository does not start an Xray server in tests; integration checks were
run manually against local Xray 26.12.22 VLESS/Trojan/VMess/Shadowsocks/
Hysteria2/MASQUE servers for TCP, WebSocket, HTTPUpgrade, gRPC, XHTTP, TLS,
REALITY, QUIC and HTTP/3, including an HTTPS target. REALITY was checked for
VLESS, Trojan and VMess (raw, gRPC and XHTTP), short IDs,
`flow=xtls-rprx-vision` (including HTTPS targets, which exercise XTLS direct
copy) and through the proxy chain. XHTTP was checked in all
four modes with no TLS, TLS, REALITY and HTTP/3, with custom
`extra`/placements/padding/header payloads, `downloadSettings`, `xmux`, and
through proxy chains (H1/H2). VLESS Encryption was checked with X25519 and
ML-KEM-768 keys, all three modes, 0-RTT, padding, Vision and REALITY.

## License

Project code is MIT (see [LICENSE](LICENSE)). `internal/hellcat/reality.go`, `vision.go`, `grpc.go`, `xhttp.go`,
`xhttp_config.go`, `xhttp_pool.go` and `internal/vlessenc/vlessenc.go` implement
Xray-compatible REALITY/Vision/gRPC/XHTTP/VLESS-Encryption wire behavior and are
licensed under MPL-2.0; see [LICENSE-MPL-2.0](LICENSE-MPL-2.0).
