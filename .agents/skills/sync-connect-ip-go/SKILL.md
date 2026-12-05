---
name: sync-connect-ip-go
description: Sync, rebase, or update the vendored third_party/connect-ip-go git subtree from upstream quic-go/connect-ip-go while preserving Cloudflare WARP extensions. Use when updating connect-ip-go, bumping quic-go, or resolving conflicts in third_party/connect-ip-go/.
---

# Sync `third_party/connect-ip-go`

`third_party/connect-ip-go/` is a `git subtree` of `https://github.com/quic-go/connect-ip-go.git` wired into the root module via `go.mod` `replace`.

## Invariants
- **Keep upstream files unmodified:** Never edit upstream files (`client.go`, `conn.go`, `transport.go`, `capsule.go`, `request.go`, `icmp.go`, etc.) unless strictly necessary.
- **Isolate Cloudflare extensions:** All custom code lives in:
  - `third_party/connect-ip-go/cf_dial.go` — `Dial(...)` with configurable `requestProtocol` (`"cf-connect-ip"`), extra headers, and `ignoreExtendedConnect`
  - `third_party/connect-ip-go/cf_h2.go` — `DialH2(...)` and `h2DatagramStream` implementing upstream's `http3Stream` interface
  - `third_party/connect-ip-go/cf_zerocopy.go` — `ReadPacketZeroCopy` and `WritePacketBuffer`

## Sync Procedure

1. **Ensure a clean working tree:**
   ```sh
   git status --short
   ```
   Commit or stash pending changes before running `git subtree`.

2. **Pull upstream `quic-go/connect-ip-go`:**
   ```sh
   git subtree pull --prefix=third_party/connect-ip-go https://github.com/quic-go/connect-ip-go.git master --squash
   ```
   *(To target a specific tag instead of `master`, replace `master` with the tag name.)*

3. **Check `cf_*.go` compatibility against upstream changes:**
   - Verify `h2DatagramStream` in `cf_h2.go` still satisfies `http3Stream` in `conn.go`.
   - Verify `cf_dial.go` and `cf_zerocopy.go` still match `newProxiedConn`, `composeDatagram`, `handleIncomingProxiedPacket`, `contextIDZero`, and `qlog` helpers in `conn.go` / `request.go`.
   - Do **not** redeclare package-level symbols already defined upstream (e.g. `capsuleProtocolHeaderValue` in `request.go`, `parseCapsule` in `capsule.go`).

4. **Sync dependencies:**
   ```sh
   (cd third_party/connect-ip-go && go mod tidy)
   go mod tidy
   ```
   If `third_party/connect-ip-go/go.mod` bumped `github.com/quic-go/quic-go`, check whether `go.mod` at the repo root also needs `go get github.com/quic-go/quic-go@<version>` and `go mod tidy`.

5. **Verify both modules:**
   ```sh
   (cd third_party/connect-ip-go && go test ./...)
   go build ./...
   go vet ./...
   go test ./...
   ```
