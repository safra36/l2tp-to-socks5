package netstack

import (
	"fmt"
	"log"
	"net"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// VPNStack wraps a gVisor netstack for VPN tunnel operation.
type VPNStack struct {
	stack    *stack.Stack
	endpoint *PPPEndpoint
	nicID    tcpip.NICID
	innerIP  net.IP
	mtu      uint32
}

// StackConfig holds configuration for the VPN netstack.
type StackConfig struct {
	InnerIP  net.IP
	MTU      uint32
	SendFunc func([]byte) // sends IP packet to PPP/L2TP/ESP pipeline
	Debug    bool

	// VPNServerIP is the VPN server's IP address. It is intentionally NOT added to
	// the netstack route table. Traffic to the VPN server always leaves via the host
	// OS UDP socket (direct, outside gVisor), so there is no kernel routing loop.
	// Callers must ensure the underlying UDP conn bypasses this netstack.
	VPNServerIP net.IP
}

// NewStack creates a new gVisor netstack for VPN operation.
func NewStack(cfg StackConfig) (*VPNStack, error) {
	if cfg.MTU == 0 {
		cfg.MTU = 1400
	}

	ip4 := cfg.InnerIP.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("invalid IPv4 address: %s", cfg.InnerIP)
	}
	ipAddr := tcpip.AddrFrom4Slice(ip4)

	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
		},
	})

	// Create the PPP link endpoint
	endpoint := NewPPPEndpoint(cfg.SendFunc, cfg.MTU)

	nicID := tcpip.NICID(1)
	if err := s.CreateNIC(nicID, endpoint); err != nil {
		return nil, fmt.Errorf("creating NIC: %v", err)
	}

	// Add our inner IP address
	protoAddr := tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   ipAddr,
			PrefixLen: 32,
		},
	}
	if err := s.AddProtocolAddress(nicID, protoAddr, stack.AddressProperties{}); err != nil {
		return nil, fmt.Errorf("adding address: %v", err)
	}

	// Set default route
	s.SetRouteTable([]tcpip.Route{
		{
			Destination: header.IPv4EmptySubnet,
			NIC:         nicID,
		},
	})

	// Enable forwarding and spoofing
	s.SetForwardingDefaultAndAllNICs(ipv4.ProtocolNumber, true)
	s.SetSpoofing(nicID, true)

	vs := &VPNStack{
		stack:    s,
		endpoint: endpoint,
		nicID:    nicID,
		innerIP:  cfg.InnerIP,
		mtu:      cfg.MTU,
	}

	if cfg.Debug {
		log.Printf("[netstack] initialized: IP=%s MTU=%d", cfg.InnerIP, cfg.MTU)
	}

	return vs, nil
}

// InjectPacket injects a raw IP packet from the VPN into the netstack.
func (vs *VPNStack) InjectPacket(ipPacket []byte) {
	vs.endpoint.InjectIPPacket(ipPacket)
}

// Close shuts down the netstack.
func (vs *VPNStack) Close() {
	vs.stack.Close()
}

// GetStack returns the underlying gVisor stack (for advanced use).
func (vs *VPNStack) GetStack() *stack.Stack {
	return vs.stack
}

// GetInnerIP returns the inner IP address.
func (vs *VPNStack) GetInnerIP() net.IP {
	return vs.innerIP
}
