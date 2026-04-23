package ike

import (
	"encoding/binary"
	"fmt"
)

// ISAKMP header constants (RFC 2408 §3.1)
const (
	ISAKMPVersion = 0x10

	// Exchange types
	ExchangeMainMode    uint8 = 2
	ExchangeAggressive  uint8 = 4
	ExchangeQuickMode   uint8 = 32
	ExchangeInformational uint8 = 37

	// Flags (bit positions in the flags byte)
	FlagEncryption  uint8 = 0x01 // E bit — encrypt after Phase 1
	FlagCommit      uint8 = 0x02 // C bit
	FlagAuthOnly    uint8 = 0x04 // A bit

	// Header size
	ISAKMPHeaderSize = 28
)

// ISAKMPHeader represents the 28-byte ISAKMP header.
type ISAKMPHeader struct {
	InitiatorCookie [8]byte
	ResponderCookie [8]byte
	NextPayload     uint8
	Version         uint8
	ExchangeType    uint8
	Flags           uint8
	MessageID       [4]byte
	Length          uint32
}

// Marshal serializes the ISAKMP header to bytes.
func (h *ISAKMPHeader) Marshal() []byte {
	buf := make([]byte, ISAKMPHeaderSize)
	copy(buf[0:8], h.InitiatorCookie[:])
	copy(buf[8:16], h.ResponderCookie[:])
	buf[16] = h.NextPayload
	buf[17] = h.Version
	buf[18] = h.ExchangeType
	buf[19] = h.Flags
	copy(buf[20:24], h.MessageID[:])
	binary.BigEndian.PutUint32(buf[24:28], h.Length)
	return buf
}

// UnmarshalISAKMPHeader parses an ISAKMP header from raw bytes.
func UnmarshalISAKMPHeader(data []byte) (*ISAKMPHeader, error) {
	if len(data) < ISAKMPHeaderSize {
		return nil, fmt.Errorf("ISAKMP header too short: %d < %d", len(data), ISAKMPHeaderSize)
	}

	h := &ISAKMPHeader{}
	copy(h.InitiatorCookie[:], data[0:8])
	copy(h.ResponderCookie[:], data[8:16])
	h.NextPayload = data[16]
	h.Version = data[17]
	h.ExchangeType = data[18]
	h.Flags = data[19]
	copy(h.MessageID[:], data[20:24])
	h.Length = binary.BigEndian.Uint32(data[24:28])

	if h.Version != ISAKMPVersion {
		return nil, fmt.Errorf("unsupported ISAKMP version: 0x%02x", h.Version)
	}

	return h, nil
}

// ISAKMPPacket is a complete ISAKMP message: header + payloads.
type ISAKMPPacket struct {
	Header   ISAKMPHeader
	Payloads []Payload
}

// Marshal serializes a complete ISAKMP packet.
func (p *ISAKMPPacket) Marshal() ([]byte, error) {
	var payloadBytes []byte
	nextPayload := uint8(PayloadTypeNone)

	// Payloads are linked: each payload's "next payload" field points to the next type.
	// We need to set them in reverse order of marshaling.
	for i := len(p.Payloads) - 1; i >= 0; i-- {
		raw, err := p.Payloads[i].Marshal()
		if err != nil {
			return nil, fmt.Errorf("marshaling payload %d: %w", i, err)
		}

		// Set the next payload type in this payload's header
		if len(raw) >= 1 {
			raw[0] = nextPayload
		}
		nextPayload = uint8(p.Payloads[i].Type())

		payloadBytes = append(raw, payloadBytes...)
	}

	p.Header.NextPayload = nextPayload
	p.Header.Length = uint32(ISAKMPHeaderSize + len(payloadBytes))

	headerBytes := p.Header.Marshal()
	result := make([]byte, 0, p.Header.Length)
	result = append(result, headerBytes...)
	result = append(result, payloadBytes...)
	return result, nil
}

// UnmarshalISAKMPPacket parses a complete ISAKMP packet from raw bytes.
func UnmarshalISAKMPPacket(data []byte) (*ISAKMPPacket, error) {
	hdr, err := UnmarshalISAKMPHeader(data)
	if err != nil {
		return nil, err
	}

	pkt := &ISAKMPPacket{Header: *hdr}

	if int(hdr.Length) > len(data) {
		return nil, fmt.Errorf("ISAKMP packet length %d exceeds data length %d", hdr.Length, len(data))
	}

	offset := ISAKMPHeaderSize
	nextPayload := hdr.NextPayload

	for nextPayload != uint8(PayloadTypeNone) && offset < int(hdr.Length) {
		if offset+4 > int(hdr.Length) {
			return nil, fmt.Errorf("truncated payload at offset %d", offset)
		}

		payloadLen := int(binary.BigEndian.Uint16(data[offset+2 : offset+4]))
		if payloadLen < 4 {
			return nil, fmt.Errorf("payload length %d too short at offset %d", payloadLen, offset)
		}
		if offset+payloadLen > int(hdr.Length) {
			return nil, fmt.Errorf("payload extends beyond packet at offset %d", offset)
		}

		payloadData := data[offset : offset+payloadLen]
		payload, err := UnmarshalPayload(PayloadType(nextPayload), payloadData)
		if err != nil {
			return nil, fmt.Errorf("parsing payload type %d at offset %d: %w", nextPayload, offset, err)
		}

		pkt.Payloads = append(pkt.Payloads, payload)
		nextPayload = payloadData[0]
		offset += payloadLen
	}

	return pkt, nil
}
