# l2tp-to-socks5

**Turn any L2TP/IPsec VPN into a local SOCKS5 + HTTP proxy. Pure Go, userspace, zero root, single binary.**

[![Go](https://img.shields.io/badge/Go-1.21%2B-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)](#build)
[![CGO](https://img.shields.io/badge/CGO-disabled-blueviolet)](#how-it-works)

Most OS VPN clients hijack your **entire** machine's routing table. `l2tp-to-socks5` does the opposite: it speaks the full L2TP/IPsec protocol stack itself — IKEv1, ESP, L2TP, PPP, MS-CHAPv2 — entirely in userspace, and exposes the tunnel as ordinary local proxies. Point only the apps you want (browser, Telegram, curl, a single container) at the proxy; everything else stays on your normal connection.

```
┌─────────┐   SOCKS5 :1080    ┌──────────────────────────────────────────────┐    UDP 500/4500   ┌────────────┐
│ Your    │ ────────────────▶ │                l2tp-to-socks5                │ ────────────────▶ │ L2TP/IPsec │
│ apps    │   HTTP   :8080    │  gVisor netstack → PPP → L2TP → ESP (IKEv1)  │     (NAT-T)       │ VPN server │
└─────────┘                   └──────────────────────────────────────────────┘                   └────────────┘
```

---

## Why this exists

| | OS VPN client | `l2tp-to-socks5` |
|---|---|---|
| Routing | All traffic, whole machine | Only apps you point at the proxy |
| Privileges | Admin / root, kernel drivers | **None** — plain user process |
| Install | System service, TAP/TUN drivers | **One static binary** |
| Multiple tunnels | Painful | Run several instances on different ports |
| Headless servers / containers | Awkward | Natural fit |

## Features

- **Complete userspace protocol stack** — IKEv1 Main Mode + Quick Mode, ESP (AES-128/3DES + HMAC-SHA1/MD5), NAT-T (RFC 3947/3948), L2TPv2, PPP (LCP, CHAP-MD5, **MS-CHAPv2**, PAP, IPCP)
- **SOCKS5 proxy** (RFC 1928) — no-auth and username/password, works with Telegram Desktop, browsers, curl
- **HTTP proxy** — both `CONNECT` tunneling (HTTPS) and plain absolute-form HTTP forwarding
- **gVisor netstack** — real TCP/IP stack in userspace, no TUN/TAP device, no root
- **Robust keepalive** — answers server LCP Echo-Requests, L2TP HELLO/ZLB, IKE DPD (traffic-aware, no false positives)
- **Auto-reconnect** with exponential backoff; graceful CDN + StopCCN on shutdown so the server frees your session instantly
- **IKE & IPsec SA rekeying**, health endpoint, optional pcap capture of tunnel traffic for debugging
- **No CGO** — cross-compiles to a single static binary for any Go platform

## Quick start

```bash
git clone https://github.com/safra36/l2tp-to-socks5.git
cd l2tp-to-socks5
make build

cp l2tpproxy.conf.example l2tpproxy.conf
# edit l2tpproxy.conf: server, PSK, username, password

./l2tpproxy -config l2tpproxy.conf
```

Then use it:

```bash
curl --socks5-hostname 127.0.0.1:1080 https://api.ipify.org   # via SOCKS5
curl -x http://127.0.0.1:8080 https://api.ipify.org           # via HTTP proxy
```

Both should print your **VPN exit IP**, not your real one.

## Configuration

INI format — see [`l2tpproxy.conf.example`](l2tpproxy.conf.example) for the full annotated file.

```ini
[VPN]
Server   = vpn.example.com      # L2TP/IPsec server (IP or hostname)
PSK      = your_preshared_key   # IPsec pre-shared key
Username = your_username        # PPP credentials
Password = "p@ss#word"          # quotes allowed; '#' inside values is safe

[Socks5]
BindAddress = 127.0.0.1:1080    # optional Username/Password for proxy auth

[HTTP]
BindAddress = 127.0.0.1:8080    # optional Basic auth

[Health]
BindAddress = 127.0.0.1:9080    # liveness endpoint + tunnel ping check
```

Useful extras: `IKEProposals` / `ESPProposals` (cipher preference), `MTU`, `AutoReconnect`, `ReconnectDelay`, `DNS` override, `PcapPath` (write decrypted tunnel traffic to a pcap for Wireshark).

Validate without connecting:

```bash
./l2tpproxy -configtest -config l2tpproxy.conf
```

## Platform notes

**Windows** — the built-in IPsec service owns UDP 500/4500. Free it before starting (admin shell):

```powershell
Stop-Service IKEEXT, PolicyAgent
```

(Re-enable with `Start-Service` when you want the native Windows VPN client back. `IKEEXT` is set to start automatically, so a reboot restores the default.)

**Linux/macOS** — nothing to do, as long as no other IKE daemon (strongSwan, Libreswan) is bound to UDP 500.

**Stopping** — prefer Ctrl+C over force-kill: the client then sends L2TP CDN + StopCCN so the server releases your session immediately. After a hard kill, servers with per-account session limits may refuse reconnects for a minute or two until the stale session times out.

## How it works

Every layer below the proxy is implemented in this repo — there is no kernel IPsec, no `xl2tpd`, no `pppd`:

```
 ┌──────────────────────────────────────────────────┐
 │  SOCKS5 / HTTP proxy          internal/proxy     │   your apps connect here
 ├──────────────────────────────────────────────────┤
 │  gVisor netstack (TCP/IP)     internal/netstack  │   userspace sockets, no TUN
 ├──────────────────────────────────────────────────┤
 │  PPP: LCP · auth · IPCP       internal/ppp       │   MS-CHAPv2 / CHAP / PAP, gets tunnel IP
 ├──────────────────────────────────────────────────┤
 │  L2TPv2 control + data        internal/l2tp      │   SCCRQ…ICCN handshake, HELLO keepalive
 ├──────────────────────────────────────────────────┤
 │  ESP encryption               internal/ike       │   AES/3DES-CBC + HMAC, replay window
 ├──────────────────────────────────────────────────┤
 │  IKEv1 key exchange           internal/ike       │   Main Mode, Quick Mode, NAT-T, DPD, rekey
 ├──────────────────────────────────────────────────┤
 │  UDP socket :500 / :4500                         │   the only OS networking used
 └──────────────────────────────────────────────────┘
```

Orchestrated by `internal/manager`, which owns the lifecycle: connect → monitor (DPD, LCP echo, HELLO) → reconnect on failure → graceful teardown. The MS-CHAPv2 implementation (including inline MD4) is tested against the RFC 2759 reference vectors.

## Development

```bash
make build          # CGO_ENABLED=0 go build → ./l2tpproxy
make build-linux    # cross-compile linux/amd64
make test           # go test -race ./...
make lint           # go vet ./...
./l2tpproxy -config l2tpproxy.conf -debug   # verbose per-packet logging
```

Tests cover the crypto vectors (MS-CHAPv2 / MD4 per RFC 2759 §D, RFC 1320), IKE payload marshalling, L2TP AVPs and data framing, PPP frame codecs, and config parsing.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| `bind: address already in use` on start | Another IKE daemon owns UDP 500 — see [Platform notes](#platform-notes) |
| IKE Phase 1 timeout | Server unreachable / wrong address, or UDP 500/4500 filtered |
| `CHAP authentication failed` (691) | Wrong username/password, or account not allowed on this server |
| Tunnel up but a proxy app stalls | Run with `-debug` and watch `[SOCKS5]`/`[HTTP]` lines for the failing CONNECT |
| Reconnect refused right after a crash | Server still holds your previous session — wait ~2 minutes |

## Limitations

- IKEv1 + PSK only (no IKEv2, no certificates/XAuth) — the common denominator of L2TP/IPsec servers
- TCP through the proxies; no UDP ASSOCIATE yet
- One tunnel per process (run multiple instances for multiple VPNs)

## License

[MIT](LICENSE)
