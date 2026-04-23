package netstack

import (
	"sync"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// PPPEndpoint bridges the gVisor netstack to the PPP/L2TP/ESP pipeline.
// When netstack wants to send an IP packet → we call sendFunc.
// When we receive an IP packet from the VPN → we inject it into netstack.
type PPPEndpoint struct {
	mu         sync.RWMutex
	dispatcher stack.NetworkDispatcher
	sendFunc   func([]byte)
	mtu        uint32
	linkAddr   tcpip.LinkAddress

	// Inbound channel for packet injection
	inboundCh chan *stack.PacketBuffer
}

// NewPPPEndpoint creates a new PPP link endpoint.
func NewPPPEndpoint(sendFunc func([]byte), mtu uint32) *PPPEndpoint {
	ep := &PPPEndpoint{
		sendFunc:  sendFunc,
		mtu:       mtu,
		linkAddr:  tcpip.LinkAddress([]byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x01}),
		inboundCh: make(chan *stack.PacketBuffer, 256),
	}

	// Start processing inbound packets
	go ep.processInbound()

	return ep
}

// InjectInbound injects a raw IP packet from the VPN into the netstack.
func (e *PPPEndpoint) InjectInbound(ipPacket []byte) {
	// Create a packet buffer from the raw IP packet
	buf := buffer.MakeWithData(ipPacket)
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buf,
	})

	select {
	case e.inboundCh <- pkt:
	default:
		// Drop if channel is full
		pkt.DecRef()
	}
}

func (e *PPPEndpoint) processInbound() {
	for pkt := range e.inboundCh {
		e.mu.RLock()
		d := e.dispatcher
		e.mu.RUnlock()

		if d != nil {
			d.DeliverNetworkPacket(ipv4.ProtocolNumber, pkt)
		}
		pkt.DecRef()
	}
}

// --- stack.LinkEndpoint implementation ---

// MTU implements stack.LinkEndpoint.
func (e *PPPEndpoint) MTU() uint32 {
	return e.mtu
}

// Capabilities implements stack.LinkEndpoint.
func (e *PPPEndpoint) Capabilities() stack.LinkEndpointCapabilities {
	return stack.CapabilityNone
	// No checksum offload — we do everything in software
}

// MaxHeaderLength implements stack.LinkEndpoint.
func (e *PPPEndpoint) MaxHeaderLength() uint16 {
	return 0 // No link-layer header (PPP is handled separately)
}

// LinkAddress implements stack.LinkEndpoint.
func (e *PPPEndpoint) LinkAddress() tcpip.LinkAddress {
	return e.linkAddr
}

// WritePackets implements stack.LinkEndpoint.
func (e *PPPEndpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	n := 0
	for pkt := pkts.Front(); pkt != nil; pkt = pkt.Next() {
		// Extract raw IP packet from the packet buffer
		// The packet buffer contains the full IP packet
		ipBytes := stack.PayloadSince(pkt.NetworkHeader())
		if len(ipBytes) == 0 {
			continue
		}

		if e.sendFunc != nil {
			e.sendFunc(ipBytes)
		}
		n++
	}
	return n, nil
}

// Attach implements stack.LinkEndpoint.
func (e *PPPEndpoint) Attach(dispatcher stack.NetworkDispatcher) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.dispatcher = dispatcher
}

// IsAttached implements stack.LinkEndpoint.
func (e *PPPEndpoint) IsAttached() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.dispatcher != nil
}

// Wait implements stack.LinkEndpoint.
func (e *PPPEndpoint) Wait() {}

// ARPHardwareType implements stack.LinkEndpoint.
func (e *PPPEndpoint) ARPHardwareType() header.ARPHardwareType {
	return header.ARPHardwareNone
}

// AddHeader implements stack.LinkEndpoint.
func (e *PPPEndpoint) AddHeader(tcpip.LinkAddress, tcpip.LinkAddress, tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {
	// No link-layer header needed for PPP
}

// ParseHeader implements stack.LinkEndpoint.
func (e *PPPEndpoint) ParseHeader(*stack.PacketBuffer) bool {
	return true
}

// Close closes the endpoint.
func (e *PPPEndpoint) Close() {
	close(e.inboundCh)
}

// Ensure PPPEndpoint implements stack.LinkEndpoint at compile time.
var _ stack.LinkEndpoint = (*PPPEndpoint)(nil)

// Ensure PPPEndpoint implements stack.InjectableLinkEndpoint at compile time.
var _ stack.InjectableLinkEndpoint = (*PPPEndpoint)(nil)

// DeliverNetworkPacket implements stack.InjectableLinkEndpoint.
func (e *PPPEndpoint) DeliverNetworkPacket(protocol tcpip.NetworkProtocolNumber, pkt *stack.PacketBuffer) {
	e.mu.RLock()
	d := e.dispatcher
	e.mu.RUnlock()

	if d != nil {
		d.DeliverNetworkPacket(protocol, pkt)
	}
}

// _ is a compile-time check that channel.Endpoint satisfies the interface.
// (We use channel as reference but implement our own)
var _ *channel.Endpoint //nolint:unused
