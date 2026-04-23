package netstack

import (
	"sync"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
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
	onClose    func()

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
	go ep.processInbound()
	return ep
}

// InjectIPPacket injects a raw IP packet from the VPN into the netstack.
func (e *PPPEndpoint) InjectIPPacket(ipPacket []byte) {
	buf := buffer.MakeWithData(ipPacket)
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buf,
	})
	select {
	case e.inboundCh <- pkt:
	default:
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

// --- stack.LinkEndpoint (NetworkLinkEndpoint + LinkWriter) implementation ---

func (e *PPPEndpoint) MTU() uint32 { return e.mtu }

func (e *PPPEndpoint) SetMTU(mtu uint32) {
	e.mu.Lock()
	e.mtu = mtu
	e.mu.Unlock()
}

func (e *PPPEndpoint) Capabilities() stack.LinkEndpointCapabilities {
	return stack.CapabilityNone
}

func (e *PPPEndpoint) MaxHeaderLength() uint16 { return 0 }

func (e *PPPEndpoint) LinkAddress() tcpip.LinkAddress { return e.linkAddr }

func (e *PPPEndpoint) SetLinkAddress(addr tcpip.LinkAddress) {
	e.mu.Lock()
	e.linkAddr = addr
	e.mu.Unlock()
}

func (e *PPPEndpoint) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	n := 0
	for _, pkt := range pkts.AsSlice() {
		view := stack.PayloadSince(pkt.NetworkHeader())
		if view == nil {
			continue
		}
		ipBytes := view.AsSlice()
		if len(ipBytes) == 0 {
			view.Release()
			continue
		}
		if e.sendFunc != nil {
			e.sendFunc(ipBytes)
		}
		view.Release()
		n++
	}
	return n, nil
}

func (e *PPPEndpoint) Attach(dispatcher stack.NetworkDispatcher) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.dispatcher = dispatcher
}

func (e *PPPEndpoint) IsAttached() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.dispatcher != nil
}

func (e *PPPEndpoint) Wait() {}

func (e *PPPEndpoint) ARPHardwareType() header.ARPHardwareType {
	return header.ARPHardwareNone
}

func (e *PPPEndpoint) AddHeader(*stack.PacketBuffer) {}

func (e *PPPEndpoint) ParseHeader(*stack.PacketBuffer) bool { return true }

func (e *PPPEndpoint) Close() {
	if e.onClose != nil {
		e.onClose()
	}
	close(e.inboundCh)
}

func (e *PPPEndpoint) SetOnCloseAction(f func()) {
	e.mu.Lock()
	e.onClose = f
	e.mu.Unlock()
}

var _ stack.LinkEndpoint = (*PPPEndpoint)(nil)
