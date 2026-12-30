# Changelog

## [0.8.5] — 2026-12-30

- HTTP keep-alive pool now scales with `-clients`: 1000 workers keep up to
  1000 idle connections per host (was fixed at 128), reducing REALITY/TLS
  redials after each wave.
- `idlePoolSizes` unit test.
- README performance-tuning section (EN/RU), including live-proxy filtering,
  fd limits, server logging and realistic target choices.

## [0.8.4] — 2026-12-30

- Vision: implement XTLS direct-copy (splice) downlink. When the server sends
  `CommandPaddingDirect`, the client now switches reads to the raw TCP socket
  while keeping writes through the outer TLS/REALITY layer. This fixes
  `tls: bad record MAC` on HTTPS targets with `flow=xtls-rprx-vision`
  (about 23% success before; ~99.5% after).
- Keep the underlying TCP connection for TLS/REALITY wrappers so direct-copy
  mode can reach it.
- Direct-copy unit test.
- Retested ProxyScrape rotation pool: ~95% success with the first 20 proxies,
  ~88% with the full 1262-proxy list on an HTTPS target (100 clients, 8s).

## [0.8.3] — 2026-12-30

- `-proxy-file` is now a **rotation pool** by default: each new connection
  picks one upstream proxy (round-robin). This matches ProxyScrape-style lists;
  previously all entries were chained, so a 1262-proxy list became a
  1262-hop chain and failed.
- `-proxy-chain-file` restores the old chain-from-file behavior.
- `-proxy-rotate` rotates repeated `-proxy` flags.
- Request errors: first 5 are logged by default, `-verbose` logs the first 100.
- Rotation unit test and documentation.

## [0.8.2] — 2026-12-30

- `-duration` and `-timeout` now accept bare seconds (`-duration 1000` =
  1000 seconds), matching the HellCat v3 CLI convention, as well as Go
  durations (`1000s`, `16m40s`). Previously `-duration 1000` failed with
  `invalid value "1000" for flag -duration`.
- Unit test for the duration parser.

## [0.8.1] — 2026-12-30

- Added `install.sh`: builds the checkout with Go 1.26+ or installs a prebuilt
  release binary (Linux amd64/arm64), supports `--user`, `--prefix`,
  `--prebuilt`, `--version`, `--no-deps`, checksum verification and piped
  `curl | bash` installation.
- README install documentation.

## [0.8.0] — 2026-12-29

- VLESS Encryption support: `mlkem768x25519plus` client with X25519 or
  ML-KEM-768 server keys, `native`/`xorpub`/`random` modes, `1rtt`/`0rtt`
  tickets, padding profiles, REALITY/Vision/transport combinations and
  invalid-link rejection.
- New `-encryption` legacy flag.
- Repository layout: `cmd/hellcat-raw`, `internal/hellcat`,
  `internal/vlessenc`.
- Documentation, tests and updated build instructions.

## [0.7.0] — 2026-12-29

- XHTTP HTTP/3 (`alpn=h3`), including H3 `downloadSettings` and stream modes.
- `extra` JSON and flat XHTTP options: custom headers, `xPaddingBytes` with
  `repeat-x`/`tokenish` and header/cookie/query/queryInHeader placements,
  session/sequence placement in path/query/header/cookie, uplink data placement
  in body/header/cookie, custom keys, uplink method, chunking and intervals,
  session ID tables/lengths, `noGRPCHeader`.
- `downloadSettings` with a separate XHTTP client and path/host/HTTP2/HTTP3.
- `xmux` carrier pool (maxConnections, maxConcurrency, reuse/request/time limits).
- Tests and documentation for all of the above.

## [0.6.0] — 2026-12-29

- XHTTP transport for VLESS/VMess/Trojan: `auto`, `packet-up`, `stream-up` and
  `stream-one`; HTTP/1.1 and HTTP/2; TLS and REALITY; default path metadata and
  `x_padding`; `-proxy` chains.
- Tests for XHTTP link parsing, path metadata and padding.
- XHTTP/REALITY documentation.

## [0.5.0] — 2026-12-29

- REALITY client for VLESS/VMess/Trojan over raw TCP and gRPC, with uTLS
  fingerprints, `pbk`/`sid`/`spx` links, server-certificate HMAC verification and
  `-proxy` chain support.
- `flow=xtls-rprx-vision` compatibility for VLESS (padded Vision downlink
  decoding; tested with HTTP and HTTPS targets).
- Tests for REALITY parsing, VLESS Vision addons and Vision unpadding.

## [0.4.0] — 2026-12-29

- gRPC transport for VLESS/VMess/Trojan (`type=grpc`, `serviceName`,
  `authority`); h2c and TLS/h2, legacy `-mode grpc -service`.
- Works through `-proxy` chains.
- Parser tests and docs.

## [0.3.0] — 2026-12-29

- Direct SOCKS5/SOCKS5h, SOCKS4/4a, HTTP and HTTPS proxy endpoints
  (`socks5://...`, `socks4://...`, `http://...`, `https://...`).
- Repeatable `-proxy` / `-proxy-file` upstream chains for TCP-based protocols and
  transports (CONNECT/SOCKS5/SOCKS4).
- Proxy authentication (user:pass), HTTPS proxy TLS and SOCKS4a domain targets.
- Clearly rejects proxy chaining for UDP/QUIC protocols (Hysteria2, MASQUE).
- Tests and documentation for direct proxies and chains.

## [0.2.0] — 2026-12-29

- Hysteria2 (QUIC/UDP) with TLS, auth and optional Salamander obfuscation.
- MASQUE CONNECT-IP over HTTP/3 with TLS, HTTP Basic auth, `remoteDNS` and
  configurable path; one shared tunnel per link.
- HTTPUpgrade transport for VLESS/VMess/Trojan.
- Legacy flags for Hysteria2 and MASQUE (`-proto hysteria2`, `-proto masque`).
- More link-parser and handshake tests; README updates.

## [0.1.0] — 2026-12-29

- Initial raw client: VLESS, VMess, Trojan, Shadowsocks over TCP, WebSocket and
  TLS, with share-link parsing, global rate limiting, duration and live stats.
