# l2tpproxy

A pure-Go, no-root, userspace L2TP/IPsec PSK → SOCKS5/HTTP proxy.

Single binary. No kernel modules. No root required. No external daemons.

## Features

- Full IKEv1 + L2TP v2 + PPP handshake in userspace
- SOCKS5 proxy (RFC 1928)
- HTTP CONNECT proxy
- NAT-T support (RFC 3947/3948)
- Auto-reconnect with exponential backoff
- IKE SA rekeying
- Health endpoint

## Build

```bash
make build
```

## Usage

```bash
./l2tpproxy -config l2tpproxy.conf
```

## Config

See `l2tpproxy.conf.example` for all options.

## Architecture

```
App → SOCKS5/HTTP → netstack (gVisor) → PPP → L2TP → ESP → UDP → VPN Server
```

## License

MIT
