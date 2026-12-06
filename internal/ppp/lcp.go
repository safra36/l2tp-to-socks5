package ppp

import (
	"encoding/binary"
	"fmt"
	"log"
	"math/rand"
)

// LCPNegotiator handles LCP option negotiation.
type LCPNegotiator struct {
	mru         uint16
	magicNumber uint32
	debug       bool

	// Negotiated state
	peerMRU         uint16
	peerMagicNumber uint32
	peerAuthProto   uint16 // 0xC023=PAP, 0xC223=CHAP
	peerAuthAlgo    uint8  // CHAP algorithm: 0x05=MD5, 0x81=MS-CHAPv2
	peerPFC         bool
	peerACFC        bool

	localID  uint8
	peerID   uint8
	nakCount map[uint8]int

	// Convergence tracking: LCP reaches Opened only when both directions ack.
	rejectedOpts map[uint8]bool // option types the peer Config-Rejected
	weAckedPeer  bool           // we Ack'd the peer's Configure-Request
	peerAckedUs  bool           // peer Ack'd our Configure-Request
}

// NewLCPNegotiator creates a new LCP negotiator.
func NewLCPNegotiator(mru uint16, debug bool) *LCPNegotiator {
	return &LCPNegotiator{
		mru:          mru,
		magicNumber:  rand.Uint32(),
		debug:        debug,
		nakCount:     make(map[uint8]int),
		rejectedOpts: make(map[uint8]bool),
	}
}

// IsConverged reports whether LCP has Opened in both directions.
func (n *LCPNegotiator) IsConverged() bool {
	return n.weAckedPeer && n.peerAckedUs
}

// BuildConfigureRequest builds an LCP Configure-Request with our desired options.
func (n *LCPNegotiator) BuildConfigureRequest(id uint8) []byte {
	n.localID = id

	candidates := []LCPOption{
		{Type: LCPOptMRU, Data: []byte{byte(n.mru >> 8), byte(n.mru)}},
		{Type: LCPOptMagicNumber, Data: []byte{
			byte(n.magicNumber >> 24), byte(n.magicNumber >> 16),
			byte(n.magicNumber >> 8), byte(n.magicNumber),
		}},
		{Type: LCPOptACCM, Data: []byte{0, 0, 0, 0}}, // no async mapping
	}
	// Omit anything the peer previously Config-Rejected (e.g. MikroTik rejects
	// ACCM over L2TP); resending it loops forever and LCP never Opens.
	var opts []LCPOption
	for _, o := range candidates {
		if !n.rejectedOpts[o.Type] {
			opts = append(opts, o)
		}
	}

	msg := &LCPMessage{
		Code: LCPCodeConfigureRequest,
		ID:   id,
		Data: BuildLCPOptions(opts),
	}

	return EncodeFrame(ProtoLCP, msg.Marshal())
}

// HandleMessage processes an incoming LCP message and returns a response frame (if any).
func (n *LCPNegotiator) HandleMessage(data []byte) ([]byte, error) {
	msg, err := UnmarshalLCPMessage(data)
	if err != nil {
		return nil, err
	}

	switch msg.Code {
	case LCPCodeConfigureRequest:
		return n.handleConfigureRequest(msg)
	case LCPCodeConfigureAck:
		return n.handleConfigureAck(msg)
	case LCPCodeConfigureNak:
		return n.handleConfigureNak(msg)
	case LCPCodeConfigureReject:
		return n.handleConfigureReject(msg)
	case LCPCodeTerminateRequest:
		return n.handleTerminateRequest(msg)
	case LCPCodeEchoRequest:
		return n.handleEchoRequest(msg)
	default:
		if n.debug {
			log.Printf("[PPP/LCP] unhandled code=%d id=%d", msg.Code, msg.ID)
		}
		return nil, nil
	}
}

func (n *LCPNegotiator) handleConfigureRequest(msg *LCPMessage) ([]byte, error) {
	n.peerID = msg.ID

	opts, err := ParseLCPOptions(msg.Data)
	if err != nil {
		return nil, err
	}

	// Process each option — accept or Nak
	var ackOpts []LCPOption
	var nakOpts []LCPOption

	for _, opt := range opts {
		switch opt.Type {
		case LCPOptMRU:
			if len(opt.Data) >= 2 {
				n.peerMRU = binary.BigEndian.Uint16(opt.Data[:2])
			}
			ackOpts = append(ackOpts, opt)
		case LCPOptMagicNumber:
			if len(opt.Data) >= 4 {
				n.peerMagicNumber = binary.BigEndian.Uint32(opt.Data[:4])
			}
			ackOpts = append(ackOpts, opt)
		case LCPOptAuthProto:
			if len(opt.Data) >= 2 {
				n.peerAuthProto = binary.BigEndian.Uint16(opt.Data[:2])
			}
			if len(opt.Data) >= 3 {
				n.peerAuthAlgo = opt.Data[2] // CHAP algorithm byte
			}
			ackOpts = append(ackOpts, opt)
		case LCPOptACCM:
			ackOpts = append(ackOpts, opt)
		case LCPOptPFC:
			n.peerPFC = true
			ackOpts = append(ackOpts, opt)
		case LCPOptACFC:
			n.peerACFC = true
			ackOpts = append(ackOpts, opt)
		default:
			// Reject unknown options
			nakOpts = append(nakOpts, opt)
		}
	}

	if n.debug {
		log.Printf("[PPP/LCP] Configure-Request id=%d: MRU=%d auth=0x%04x magic=0x%08x",
			msg.ID, n.peerMRU, n.peerAuthProto, n.peerMagicNumber)
	}

	// If we have options to reject, send Reject
	if len(nakOpts) > 0 {
		rejectMsg := &LCPMessage{
			Code: LCPCodeConfigureReject,
			ID:   msg.ID,
			Data: BuildLCPOptions(nakOpts),
		}
		return EncodeFrame(ProtoLCP, rejectMsg.Marshal()), nil
	}

	// Otherwise send Ack
	ackMsg := &LCPMessage{
		Code: LCPCodeConfigureAck,
		ID:   msg.ID,
		Data: BuildLCPOptions(ackOpts),
	}
	n.weAckedPeer = true
	return EncodeFrame(ProtoLCP, ackMsg.Marshal()), nil
}

func (n *LCPNegotiator) handleConfigureAck(msg *LCPMessage) ([]byte, error) {
	if n.debug {
		log.Printf("[PPP/LCP] Configure-Ack id=%d", msg.ID)
	}
	// Peer accepted our Configure-Request — our direction is Opened.
	n.peerAckedUs = true
	return nil, nil
}

func (n *LCPNegotiator) handleConfigureNak(msg *LCPMessage) ([]byte, error) {
	if n.debug {
		log.Printf("[PPP/LCP] Configure-Nak id=%d", msg.ID)
	}

	opts, err := ParseLCPOptions(msg.Data)
	if err != nil {
		return nil, err
	}

	// Adjust our options based on Nak
	for _, opt := range opts {
		n.nakCount[opt.Type]++
		if n.nakCount[opt.Type] > 5 {
			return nil, fmt.Errorf("LCP option %d Nak'd too many times", opt.Type)
		}

		switch opt.Type {
		case LCPOptMRU:
			if len(opt.Data) >= 2 {
				n.mru = binary.BigEndian.Uint16(opt.Data[:2])
				if n.debug {
					log.Printf("[PPP/LCP] adjusting MRU to %d", n.mru)
				}
			}
		case LCPOptMagicNumber:
			n.magicNumber = rand.Uint32()
		}
	}

	// Re-send Configure-Request with adjusted options
	return n.BuildConfigureRequest(msg.ID), nil
}

func (n *LCPNegotiator) handleConfigureReject(msg *LCPMessage) ([]byte, error) {
	if n.debug {
		log.Printf("[PPP/LCP] Configure-Reject id=%d", msg.ID)
	}

	opts, err := ParseLCPOptions(msg.Data)
	if err != nil {
		return nil, err
	}

	// Record rejected option types and immediately resend a corrected request
	// (BuildConfigureRequest omits anything in rejectedOpts).
	for _, opt := range opts {
		n.rejectedOpts[opt.Type] = true
		if n.debug {
			log.Printf("[PPP/LCP] removing rejected option %d", opt.Type)
		}
	}

	n.localID++
	return n.BuildConfigureRequest(n.localID), nil
}

func (n *LCPNegotiator) handleTerminateRequest(msg *LCPMessage) ([]byte, error) {
	if n.debug {
		log.Printf("[PPP/LCP] Terminate-Request id=%d", msg.ID)
	}

	ackMsg := &LCPMessage{
		Code: LCPCodeTerminateAck,
		ID:   msg.ID,
	}
	return EncodeFrame(ProtoLCP, ackMsg.Marshal()), nil
}

func (n *LCPNegotiator) handleEchoRequest(msg *LCPMessage) ([]byte, error) {
	// Echo-Reply with our magic number, preserving any extra data after the
	// peer's 4-byte magic (guard against a short/malformed request).
	data := make([]byte, 4)
	binary.BigEndian.PutUint32(data, n.magicNumber)
	if len(msg.Data) > 4 {
		data = append(data, msg.Data[4:]...)
	}

	replyMsg := &LCPMessage{
		Code: LCPCodeEchoReply,
		ID:   msg.ID,
		Data: data,
	}
	return EncodeFrame(ProtoLCP, replyMsg.Marshal()), nil
}

// GetAuthProto returns the negotiated authentication protocol.
func (n *LCPNegotiator) GetAuthProto() uint16 {
	return n.peerAuthProto
}

// GetCHAPAlgorithm returns the CHAP algorithm the peer requested (0x05=MD5,
// 0x81=MS-CHAPv2), or 0 if no CHAP auth was negotiated.
func (n *LCPNegotiator) GetCHAPAlgorithm() uint8 {
	return n.peerAuthAlgo
}

// GetMRU returns the negotiated MRU.
func (n *LCPNegotiator) GetMRU() uint16 {
	if n.peerMRU > 0 && n.peerMRU < n.mru {
		return n.peerMRU
	}
	return n.mru
}
