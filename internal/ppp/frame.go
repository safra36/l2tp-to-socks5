package ppp

import (
	"encoding/binary"
	"fmt"
)

// PPP protocol numbers (RFC 1661).
const (
	ProtoLCP   uint16 = 0xC021
	ProtoPAP   uint16 = 0xC023
	ProtoCHAP  uint16 = 0xC223
	ProtoIPCP  uint16 = 0x8021
	ProtoIP    uint16 = 0x0021
	ProtoIPv6  uint16 = 0x0057
	ProtoCCP   uint16 = 0x80FD // Compression Control Protocol — must be rejected
	ProtoIPv6CP uint16 = 0x8057 // IPv6 Control Protocol — must be rejected
)

// KnownProtocols lists all protocols we handle. Anything else gets a Protocol-Reject.
var KnownProtocols = map[uint16]bool{
	ProtoLCP:  true,
	ProtoPAP:  true,
	ProtoCHAP: true,
	ProtoIPCP: true,
	ProtoIP:   true,
}

// BuildProtocolReject builds an LCP Protocol-Reject frame (RFC 1661 §5.7).
// id should be the ID from the rejected message. rejectedFrame is the first bytes of the
// rejected PPP payload (protocol field + data). Per RFC the full frame should be included
// up to the MRU limit; in practice the first 20 bytes are sufficient.
func BuildProtocolReject(id uint8, rejectedProto uint16, rejectedData []byte) []byte {
	if len(rejectedData) > 20 {
		rejectedData = rejectedData[:20]
	}
	body := make([]byte, 2+len(rejectedData))
	binary.BigEndian.PutUint16(body[:2], rejectedProto)
	copy(body[2:], rejectedData)
	msg := &LCPMessage{
		Code: LCPCodeProtocolReject,
		ID:   id,
		Data: body,
	}
	return EncodeFrame(ProtoLCP, msg.Marshal())
}

// PPP frame: [FF 03] [Protocol 2 bytes] [Data...]
// In synchronous mode (L2TP), address and control are always FF 03.

// FrameHeader is the 4-byte PPP frame header.
const FrameHeaderSize = 4 // FF 03 + 2-byte protocol

// EncodeFrame wraps data in a PPP frame with the given protocol.
func EncodeFrame(protocol uint16, data []byte) []byte {
	frame := make([]byte, FrameHeaderSize+len(data))
	frame[0] = 0xFF // address
	frame[1] = 0x03 // control
	binary.BigEndian.PutUint16(frame[2:4], protocol)
	copy(frame[4:], data)
	return frame
}

// DecodeFrame extracts the protocol and data from a PPP frame.
func DecodeFrame(frame []byte) (protocol uint16, data []byte, err error) {
	if len(frame) < FrameHeaderSize {
		return 0, nil, fmt.Errorf("PPP frame too short: %d", len(frame))
	}

	// Check address and control (may be compressed)
	if frame[0] == 0xFF && frame[1] == 0x03 {
		// Full header
		protocol = binary.BigEndian.Uint16(frame[2:4])
		data = frame[4:]
	} else if frame[0]&0x01 == 0 {
		// Protocol field compression: single byte protocol
		protocol = uint16(frame[0])
		data = frame[1:]
	} else {
		// Address/Control compression
		protocol = binary.BigEndian.Uint16(frame[0:2])
		data = frame[2:]
	}

	return protocol, data, nil
}

// LCP codes (RFC 1661).
const (
	LCPCodeConfigureRequest  = 1
	LCPCodeConfigureAck      = 2
	LCPCodeConfigureNak      = 3
	LCPCodeConfigureReject   = 4
	LCPCodeTerminateRequest  = 5
	LCPCodeTerminateAck      = 6
	LCPCodeCodeReject        = 7
	LCPCodeProtocolReject    = 8
	LCPCodeEchoRequest       = 9
	LCPCodeEchoReply         = 10
	LCPCodeDiscardRequest    = 11
)

// LCP option types (RFC 1661).
const (
	LCPOptMRU         = 1
	LCPOptACCM        = 2
	LCPOptAuthProto   = 3
	LCPOptQuality     = 4
	LCPOptMagicNumber = 5
	LCPOptPFC         = 7 // Protocol Field Compression
	LCPOptACFC        = 8 // Address/Control Field Compression
)

// LCPMessage represents an LCP control message.
type LCPMessage struct {
	Code   uint8
	ID     uint8
	Length uint16
	Data   []byte
}

// Marshal serializes an LCP message.
func (m *LCPMessage) Marshal() []byte {
	length := uint16(4 + len(m.Data))
	buf := make([]byte, length)
	buf[0] = m.Code
	buf[1] = m.ID
	binary.BigEndian.PutUint16(buf[2:4], length)
	copy(buf[4:], m.Data)
	return buf
}

// UnmarshalLCPMessage parses an LCP message from raw bytes.
func UnmarshalLCPMessage(data []byte) (*LCPMessage, error) {
	if len(data) < 4 {
		return nil, fmt.Errorf("LCP message too short: %d", len(data))
	}

	length := binary.BigEndian.Uint16(data[2:4])
	if int(length) > len(data) {
		return nil, fmt.Errorf("LCP length %d exceeds data %d", length, len(data))
	}

	return &LCPMessage{
		Code:   data[0],
		ID:     data[1],
		Length: length,
		Data:   data[4:length],
	}, nil
}

// LCPOption represents a single LCP option.
type LCPOption struct {
	Type uint8
	Data []byte
}

// ParseLCPoolOptions parses LCP options from raw data.
func ParseLCPOptions(data []byte) ([]LCPOption, error) {
	var opts []LCPOption
	offset := 0

	for offset < len(data) {
		if offset+2 > len(data) {
			return opts, fmt.Errorf("truncated LCP option at offset %d", offset)
		}

		optType := data[offset]
		optLen := int(data[offset+1])

		if optLen < 2 {
			return opts, fmt.Errorf("invalid LCP option length %d at offset %d", optLen, offset)
		}
		if offset+optLen > len(data) {
			return opts, fmt.Errorf("LCP option extends beyond data at offset %d", offset)
		}

		opts = append(opts, LCPOption{
			Type: optType,
			Data: data[offset+2 : offset+optLen],
		})
		offset += optLen
	}

	return opts, nil
}

// BuildLCPOptions builds LCP option bytes from a slice of options.
func BuildLCPOptions(opts []LCPOption) []byte {
	var data []byte
	for _, opt := range opts {
		data = append(data, opt.Type, byte(2+len(opt.Data)))
		data = append(data, opt.Data...)
	}
	return data
}

// IPCP codes.
const (
	IPCPCodeConfigureRequest = 1
	IPCPCodeConfigureAck     = 2
	IPCPCodeConfigureNak     = 3
	IPCPCodeConfigureReject  = 4
)

// IPCP option types.
const (
	IPCPoptIPAddresses  = 1
	IPCPoptIPCompression = 2
	IPCPoptIPAddress    = 3
	IPCPoptPrimaryDNS   = 129
	IPCPoptSecondaryDNS = 131
)

// CHAP codes (RFC 1994).
const (
	CHAPCodeChallenge = 1
	CHAPCodeResponse  = 2
	CHAPCodeSuccess   = 3
	CHAPCodeFailure   = 4
)

// PAP codes (RFC 1334).
const (
	PAPCodeAuthenticateRequest = 1
	PAPCodeAuthenticateAck    = 2
	PAPCodeAuthenticateNak    = 3
)

// EncodeIPFrame wraps an IP packet in a PPP frame with protocol 0x0021 (IP).
func EncodeIPFrame(ipPacket []byte) []byte {
	return EncodeFrame(ProtoIP, ipPacket)
}

// ExtractIPPacket extracts an IP packet from a PPP frame.
// Returns an error if the frame does not contain an IP packet.
func ExtractIPPacket(frame []byte) ([]byte, error) {
	proto, data, err := DecodeFrame(frame)
	if err != nil {
		return nil, err
	}
	if proto != ProtoIP {
		return nil, fmt.Errorf("expected IP protocol 0x0021, got 0x%04x", proto)
	}
	return data, nil
}
