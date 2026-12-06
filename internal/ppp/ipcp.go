package ppp

import (
	"fmt"
	"log"
	"net"
)

// IPCPConfig holds the negotiated IP configuration.
type IPCPConfig struct {
	LocalIP      net.IP
	RemoteIP     net.IP
	PrimaryDNS   net.IP
	SecondaryDNS net.IP
}

// IPCPNegotiator handles IPCP negotiation.
type IPCPNegotiator struct {
	debug bool

	// Requested values (0.0.0.0 = ask server to assign)
	requestedIP  net.IP
	requestedDNS [2]net.IP

	// Negotiated values
	config *IPCPConfig

	localID      uint8
	nakCount     int
	rejectedOpts map[uint8]bool
}

// NewIPCPNegotiator creates a new IPCP negotiator.
func NewIPCPNegotiator(debug bool) *IPCPNegotiator {
	return &IPCPNegotiator{
		debug:        debug,
		requestedIP:  net.IPv4zero,
		requestedDNS: [2]net.IP{net.IPv4zero, net.IPv4zero},
		config:       &IPCPConfig{},
		rejectedOpts: make(map[uint8]bool),
	}
}

// BuildConfigureRequest builds an IPCP Configure-Request.
func (n *IPCPNegotiator) BuildConfigureRequest(id uint8) []byte {
	n.localID = id

	var opts []LCPOption

	// IP Address (option 3) — 0.0.0.0 asks the server to assign.
	if !n.rejectedOpts[IPCPoptIPAddress] {
		opts = append(opts, LCPOption{Type: IPCPoptIPAddress, Data: n.requestedIP.To4()})
	}
	// Primary/Secondary DNS (options 129/131) — dropped if the server rejects them.
	if !n.rejectedOpts[IPCPoptPrimaryDNS] {
		opts = append(opts, LCPOption{Type: IPCPoptPrimaryDNS, Data: n.requestedDNS[0].To4()})
	}
	if !n.rejectedOpts[IPCPoptSecondaryDNS] {
		opts = append(opts, LCPOption{Type: IPCPoptSecondaryDNS, Data: n.requestedDNS[1].To4()})
	}

	msg := &LCPMessage{
		Code: IPCPCodeConfigureRequest,
		ID:   id,
		Data: BuildLCPOptions(opts),
	}

	return EncodeFrame(ProtoIPCP, msg.Marshal())
}

// HandleMessage processes an incoming IPCP message and returns a response.
func (n *IPCPNegotiator) HandleMessage(data []byte) ([]byte, error) {
	msg, err := UnmarshalLCPMessage(data)
	if err != nil {
		return nil, err
	}

	switch msg.Code {
	case IPCPCodeConfigureRequest:
		return n.handleConfigureRequest(msg)
	case IPCPCodeConfigureAck:
		return n.handleConfigureAck(msg)
	case IPCPCodeConfigureNak:
		return n.handleConfigureNak(msg)
	case IPCPCodeConfigureReject:
		return n.handleConfigureReject(msg)
	default:
		if n.debug {
			log.Printf("[PPP/IPCP] unhandled code=%d id=%d", msg.Code, msg.ID)
		}
		return nil, nil
	}
}

func (n *IPCPNegotiator) handleConfigureRequest(msg *LCPMessage) ([]byte, error) {
	opts, err := ParseLCPOptions(msg.Data)
	if err != nil {
		return nil, err
	}

	// Accept all options from server
	var ackOpts []LCPOption
	for _, opt := range opts {
		if opt.Type == IPCPoptIPAddress && len(opt.Data) >= 4 {
			n.config.RemoteIP = net.IP(make([]byte, 4))
			copy(n.config.RemoteIP, opt.Data[:4])
			if n.debug {
				log.Printf("[PPP/IPCP] server IP: %s", n.config.RemoteIP)
			}
		}
		ackOpts = append(ackOpts, opt)
	}

	ackMsg := &LCPMessage{
		Code: IPCPCodeConfigureAck,
		ID:   msg.ID,
		Data: BuildLCPOptions(ackOpts),
	}
	return EncodeFrame(ProtoIPCP, ackMsg.Marshal()), nil
}

func (n *IPCPNegotiator) handleConfigureAck(msg *LCPMessage) ([]byte, error) {
	if n.debug {
		log.Printf("[PPP/IPCP] Configure-Ack id=%d", msg.ID)
	}

	// Parse the acked options to get our assigned IP
	opts, err := ParseLCPOptions(msg.Data)
	if err != nil {
		return nil, err
	}

	for _, opt := range opts {
		switch opt.Type {
		case IPCPoptIPAddress:
			if len(opt.Data) >= 4 {
				n.config.LocalIP = net.IP(make([]byte, 4))
				copy(n.config.LocalIP, opt.Data[:4])
			}
		case IPCPoptPrimaryDNS:
			if len(opt.Data) >= 4 {
				n.config.PrimaryDNS = net.IP(make([]byte, 4))
				copy(n.config.PrimaryDNS, opt.Data[:4])
			}
		case IPCPoptSecondaryDNS:
			if len(opt.Data) >= 4 {
				n.config.SecondaryDNS = net.IP(make([]byte, 4))
				copy(n.config.SecondaryDNS, opt.Data[:4])
			}
		}
	}

	return nil, nil
}

func (n *IPCPNegotiator) handleConfigureNak(msg *LCPMessage) ([]byte, error) {
	n.nakCount++
	if n.nakCount > 5 {
		return nil, fmt.Errorf("IPCP Nak'd too many times")
	}

	opts, err := ParseLCPOptions(msg.Data)
	if err != nil {
		return nil, err
	}

	for _, opt := range opts {
		switch opt.Type {
		case IPCPoptIPAddress:
			if len(opt.Data) >= 4 {
				n.requestedIP = net.IP(make([]byte, 4))
				copy(n.requestedIP, opt.Data[:4])
				if n.debug {
					log.Printf("[PPP/IPCP] Nak: assigned IP %s", n.requestedIP)
				}
			}
		case IPCPoptPrimaryDNS:
			if len(opt.Data) >= 4 {
				n.requestedDNS[0] = net.IP(make([]byte, 4))
				copy(n.requestedDNS[0], opt.Data[:4])
				if n.debug {
					log.Printf("[PPP/IPCP] Nak: primary DNS %s", n.requestedDNS[0])
				}
			}
		case IPCPoptSecondaryDNS:
			if len(opt.Data) >= 4 {
				n.requestedDNS[1] = net.IP(make([]byte, 4))
				copy(n.requestedDNS[1], opt.Data[:4])
				if n.debug {
					log.Printf("[PPP/IPCP] Nak: secondary DNS %s", n.requestedDNS[1])
				}
			}
		}
	}

	// Re-send Configure-Request with assigned values
	return n.BuildConfigureRequest(msg.ID), nil
}

func (n *IPCPNegotiator) handleConfigureReject(msg *LCPMessage) ([]byte, error) {
	if n.debug {
		log.Printf("[PPP/IPCP] Configure-Reject id=%d", msg.ID)
	}
	opts, err := ParseLCPOptions(msg.Data)
	if err != nil {
		return nil, err
	}
	for _, opt := range opts {
		n.rejectedOpts[opt.Type] = true
	}
	n.localID++
	return n.BuildConfigureRequest(n.localID), nil
}

// GetConfig returns the negotiated IPCP configuration.
func (n *IPCPNegotiator) GetConfig() *IPCPConfig {
	if n.config == nil {
		return nil
	}
	return n.config
}

// IsComplete returns true if IPCP negotiation is complete.
func (n *IPCPNegotiator) IsComplete() bool {
	return n.config != nil && n.config.LocalIP != nil && !n.config.LocalIP.Equal(net.IPv4zero)
}
