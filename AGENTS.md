# AGENTS.md

## Objective
`masqray` is an unofficial Cloudflare WARP / Zero Trust client using MASQUE (`CONNECT-IP` and `HTTP/3 CONNECT`).
Architectural direction: keep Zero Trust / tunnel logic agnostic of proxy frontend details (DIP), minimize custom proxy boilerplate, and isolate any third-party proxy framework behind internal adapters.

## Architecture & Dependency Direction
- `core/` — Dependency-free ports (`StreamDialer`, `InboundListener`, `DNSResolver`, `ProxyServer`). Proxy frontends and resolvers depend on these interfaces rather than concrete stacks.
- `internal/api/` — Cloudflare WARP / MASQUE transport & lifecycle (`cloudflare.go`, `masque.go`, `tunnel.go`, `l4proxy.go`, `hooks.go`). Maintains two distinct backends:
  1. **L3 `CONNECT-IP` + gVisor `netstack`** (`masque.go` + `tunnel.go`): supports TCP + UDP, `--http2`, in-tunnel DNS, and inbound listening (`portfw -R`). Uses `third_party/connect-ip-go/` (a `git subtree` of `quic-go/connect-ip-go` wired via `go.mod` `replace`, with Cloudflare extensions isolated in `cf_dial.go`, `cf_h2.go`, and `cf_zerocopy.go` so upstream files stay untouched).
  2. **L4 `HTTP/3 CONNECT`** (`l4proxy.go`): TCP-only fast path without userspace TCP/IP overhead; no UDP, no `--http2`, no inbound listening.
- `internal/proxy/` — Isolated GOST adapter (`gost_chain.go`, `gost_service.go`) and dialer/listener bridges (`NewL4Dialer`, `NetstackInboundListener`) implementing `core.ProxyServer` (`auto` HTTP+SOCKS5, `socks/v5`, `http`, `forward/local`, `redirect/tcp`, `redirect/udp`, true direct-dial split-tunnel `bypass`).
  - **Integration boundary:** Confine all `go-gost/*` imports to `internal/proxy/`. Adapt `core.StreamDialer` via `go-gost/core/chain.Chainer`/`Route`; do not leak `go-gost` types into `cmd/` or `internal/api/`.
  - **UDP memory bounds:** `udpPacketConn` in `gost_chain.go` preserves pooled 64 KiB read buffers, bounded flow concurrency (`maxConcurrentUDPRelays`), and per-flow idle `udpTimeout` deadlines under DHT/uTP.
- `internal/dns.go` — `TunnelDNSResolver` and `GetProxyResolver`, decoupled from `netstack` via `core.StreamDialer`.
- `cmd/` — Thin Cobra CLI wiring only:
  - `tunnel_helpers.go` / `l4_helpers.go`: shared flag & tunnel setup.
  - `redirect.go`: Linux transparent proxy (`REDIRECT` / `TPROXY`, backed by `*netstack.Net`).
  - `nativetun*.go`: L3 OS TUN (Linux/Windows); keep separate from L4 `ProxyServer`s.

## Key Invariants & Pitfalls
- **Do not conflate `api.L4Proxy` and `*netstack.Net`:** UDP modes (`socks` UDP ASSOCIATE, transparent `redirect/udp`) and `portfw -R` require `*netstack.Net`.
- **Port forwarding (`portfw`):** `-R` requires `InboundListener.ListenTCPAddrPort` plus the warmup `GET https://cloudflareok.com/test` so the server routes inbound packets. Keep `net.JoinHostPort` and `splitPortMapping` in `internal/utils.go` for IPv6 address safety.
- **Linux `redirect` / `TPROXY`:** UDP `TPROXY` requires Linux policy routing (`ip rule` / `ip route local`) and `netstack` UDP support. Use `--mark` (`SO_MARK`) or UID/IP exclusions in firewall rules to prevent `masqray`'s own outbound QUIC/HTTP3 and local DNS sockets from looping back.

## Checks
```sh
go build ./...
go vet ./...
go test ./...
```
