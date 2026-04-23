package netstack

import (
	"context"
	"fmt"
	"net"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

// Dialer creates network connections through the VPN netstack.
type Dialer struct {
	vpnStack *VPNStack
}

// NewDialer creates a new dialer that routes connections through the VPN.
func NewDialer(vs *VPNStack) *Dialer {
	return &Dialer{vpnStack: vs}
}

// DialContext dials a TCP connection through the VPN tunnel.
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("splitting host:port: %w", err)
	}

	port, err := net.LookupPort(network, portStr)
	if err != nil {
		return nil, fmt.Errorf("looking up port: %w", err)
	}

	ip := net.ParseIP(host)
	if ip == nil {
		ips, err := d.resolveHost(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("resolving %q: %w", host, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no addresses for %q", host)
		}
		ip = ips[0]
	}

	ip4 := ip.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("invalid IPv4 address: %s", ip)
	}

	fullAddr := tcpip.FullAddress{
		NIC:  1,
		Addr: tcpip.AddrFrom4Slice(ip4),
		Port: uint16(port),
	}

	switch network {
	case "tcp", "tcp4":
		return gonet.DialTCP(d.vpnStack.stack, fullAddr, ipv4.ProtocolNumber)
	case "udp", "udp4":
		return gonet.DialUDP(d.vpnStack.stack, nil, &fullAddr, ipv4.ProtocolNumber)
	default:
		return nil, fmt.Errorf("unsupported network: %s", network)
	}
}

func (d *Dialer) resolveHost(ctx context.Context, host string) ([]net.IP, error) {
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return d.DialContext(ctx, network, address)
		},
	}
	ips, err := resolver.LookupIP(ctx, "ip4", host)
	if err != nil {
		return nil, err
	}
	return ips, nil
}

// DialTCP is a convenience method for dialing TCP.
func (d *Dialer) DialTCP(addr string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return d.DialContext(ctx, "tcp", addr)
}

// DialUDP is a convenience method for dialing UDP.
func (d *Dialer) DialUDP(addr string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return d.DialContext(ctx, "udp", addr)
}
