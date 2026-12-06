# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

```bash
make build          # CGO_ENABLED=0 go build → ./l2tpproxy
make build-linux    # cross-compile linux/amd64
make test           # go test -v -race ./...
make lint           # go vet ./...
make run            # build + run with -debug flag
go test -v -race ./internal/ike/...   # single package
```

Run: `./l2tpproxy -config l2tpproxy.conf [-debug]`  
Validate config: `./l2tpproxy -configtest -config l2tpproxy.conf`

## Architecture

```
App → SOCKS5/HTTP proxy → netstack (gVisor) → PPP → L2TP → ESP → UDP → VPN Server
```

**Packet flow layers (bottom-up):**
1. **UDP socket** — raw `net.UDPConn` to VPN server port 500/4500
2. **IKE** (`internal/ike/`) — IKEv1 Main Mode (Phase 1) then Quick Mode (Phase 2); derives ESP keys; handles NAT-T, DPD, XAuth, SA rekeying
3. **ESP** (`internal/ike/esp.go`) — encrypts/decrypts UDP-encapsulated ESP packets using negotiated cipher suite
4. **L2TP** (`internal/l2tp/`) — L2TP v2 control plane (SCCRQ/SCCRP/…/CDN) and data plane tunnel; keepalive via ZLB
5. **PPP** (`internal/ppp/`) — LCP, CHAP/PAP auth, IPCP negotiation to get tunnel IP
6. **netstack** (`internal/netstack/`) — gVisor userspace TCP/IP stack; `VPNStack` wraps the endpoint; `Dialer` creates connections through the tunnel
7. **Proxy** (`internal/proxy/`) — SOCKS5 (RFC 1928) and HTTP CONNECT servers that use the netstack dialer
8. **Manager** (`internal/manager/`) — orchestrates full lifecycle: IKE→L2TP→PPP→netstack→proxy; handles reconnect with exponential backoff (`reconnect.go`)
9. **Health** (`internal/health/`) — HTTP health endpoint

**Key wiring in `manager.Manager`:** holds all subsystem references; after PPP IPCP completes it sets up the gVisor stack and starts proxy servers. On disconnect/error, `ReconnectState` tears everything down and restarts from IKE Phase 1.

## Config

INI format via `gopkg.in/ini.v1`. See `l2tpproxy.conf.example`. Loaded by `internal/config/config.go`.

## Key dependencies

- `gvisor.dev/gvisor` — userspace network stack (no CGO, no root)
- `gopkg.in/ini.v1` — config parsing
- No CGO; builds to a single static binary
