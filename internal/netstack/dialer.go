package netstack

import (
	"context"
	"fmt"
	"net"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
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

	// Resolve the host IP
	ip := net.ParseIP(host)
	if ip == nil {
		// Try to resolve via DNS through the VPN
		ips, err := d.resolveHost(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("resolving %q: %w", host, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no addresses for %q", host)
		}
		ip = ips[0]
	}

	addrBytes := tcpip.Address(ip.To4())
	if len(addrBytes) != 4 {
		return nil, fmt.Errorf("invalid IPv4 address: %s", ip)
	}

	fullAddr := tcpip.FullAddress{
		NIC:  1,
		Addr: addrBytes,
		Port: uint16(port),
	}

	switch network {
	case "tcp", "tcp4":
		return d.dialTCP(ctx, fullAddr)
	case "udp", "udp4":
		return d.dialUDP(ctx, fullAddr)
	default:
		return nil, fmt.Errorf("unsupported network: %s", network)
	}
}

func (d *Dialer) dialTCP(ctx context.Context, addr tcpip.FullAddress) (net.Conn, error) {
	s := d.vpnStack.stack

	ep, err := s.NewEndpoint(tcp.NewProtocolNumber, ipv4.ProtocolNumber, nil)
	if err != nil {
		return nil, fmt.Errorf("creating TCP endpoint: %v", err)
	}

	conn := gonet.NewTCPConn(s, ep)

	// Set deadline from context
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}

	if err := ep.Connect(addr); err != nil {
		ep.Close()
		return nil, fmt.Errorf("connecting to %v: %v", addr, err)
	}

	return conn, nil
}

func (d *Dialer) dialUDP(ctx context.Context, addr tcpip.FullAddress) (net.Conn, error) {
	s := d.vpnStack.stack

	ep, err := s.NewEndpoint(udp.NewProtocolNumber, ipv4.ProtocolNumber, nil)
	if err != nil {
		return nil, fmt.Errorf("creating UDP endpoint: %v", err)
	}

	if err := ep.Connect(addr); err != nil {
		ep.Close()
		return nil, fmt.Errorf("connecting UDP to %v: %v", addr, err)
	}

	conn := gonet.NewUDPConn(s, ep)

	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}

	return conn, nil
}

// resolveHost resolves a hostname using DNS through the VPN.
func (d *Dialer) resolveHost(ctx context.Context, host string) ([]net.IP, error) {
	// Use standard net resolver — but we need to route DNS through the VPN.
	// For now, use a simple DNS query through the netstack.
	// TODO: implement proper DNS resolution through the VPN tunnel

	// Fallback: try system resolver
	resolver := &net.Resolver{
		PreferGo: true,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			// Route DNS through the VPN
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
