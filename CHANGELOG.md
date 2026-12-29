# Changelog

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
