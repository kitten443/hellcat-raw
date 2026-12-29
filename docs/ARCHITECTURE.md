# Architecture

```
cmd/hellcat-raw/      tiny CLI entry point; all flags live in internal/hellcat/cli.go
internal/hellcat/     raw proxy engine
  endpoint.go         share-link parsing and Endpoint model
  main transport      transport.go, proxychain.go
  protocols           handshake.go, vision.go, reality.go, vlessenc integration
  extra transports    grpc.go, xhttp*.go, hysteria2.go, masque.go
  engine.go           worker pool, HTTP client, rate limiter, statistics
  cli.go              flags, target validation, signal handling
internal/vlessenc/    VLESS Encryption client (ML-KEM-768 + X25519, BLAKE3, AEAD)
```

- `cmd/hellcat-raw` only calls `hellcat.Main(version)`.
- `internal/hellcat` is a single package so link parsing, transport dialers and
  protocol handshakes can share the small `Endpoint` model without an
  import-cycle maze.
- `internal/vlessenc` is independent and implements the VLESS Encryption wire
  format used by Xray. It is MPL-2.0; the rest of the project is MIT.
- Each protocol handshake is written only after the transport (TCP/TLS/REALITY/
  WS/HTTPUpgrade/gRPC/XHTTP) is established. VLESS Encryption wraps the VLESS
  stream, and Vision padding is decoded above it.

See `README.md` / `README.ru.md` for supported protocols and limitations.
