package l2tp

import (
	"encoding/binary"
	"fmt"
)

// EncodeDataFrame encodes a PPP payload into an L2TP data frame.
//
// Data frame format (T=0, L=1, S=1, Ver=2):
//
//	Bit 0: T=0 (data)
//	Bit 1: L=1 (length present)
//	Bit 4: S=1 (sequence present)
//	Bits 6-7: Ver=2
func EncodeDataFrame(tunnelID, sessionID, ns, nr uint16, pppPayload []byte) []byte {
	// Flags: T=0, L=1, S=1, Ver=2
	// Bit layout (big-endian):
	//   Byte 0: T=0, L=1, x=0, x=0, S=1, x=0, x=0, x=0 = 0x48
	//   Byte 1: Ver=2 = 0x02
	flags := uint16(0x4802)

	length := uint16(10 + len(pppPayload)) // 2(flags) + 2(length) + 2(tid) + 2(sid) + 2(ns) + 2(nr) = 12, minus 2 for flags = 10
	// Actually: total header = 12 bytes, length field = total frame length
	length = 12 + uint16(len(pppPayload))

	buf := make([]byte, 12, 12+len(pppPayload))
	binary.BigEndian.PutUint16(buf[0:2], flags)
	binary.BigEndian.PutUint16(buf[2:4], length)
	binary.BigEndian.PutUint16(buf[4:6], tunnelID)
	binary.BigEndian.PutUint16(buf[6:8], sessionID)
	binary.BigEndian.PutUint16(buf[8:10], ns)
	binary.BigEndian.PutUint16(buf[10:12], nr)
	buf = append(buf, pppPayload...)

	return buf
}

// DecodeDataFrame parses an L2TP data frame and returns the inner PPP payload.
func DecodeDataFrame(data []byte) (tunnelID, sessionID, ns, nr uint16, payload []byte, err error) {
	if len(data) < 6 {
		return 0, 0, 0, 0, nil, fmt.Errorf("L2TP data frame too short: %d", len(data))
	}

	flags := binary.BigEndian.Uint16(data[0:2])

	// Check T bit (must be 0 for data)
	if flags&0x8000 != 0 {
		return 0, 0, 0, 0, nil, fmt.Errorf("not a data frame (T=1)")
	}

	hasLength := (flags & 0x4000) != 0
	hasSeq := (flags & 0x0800) != 0

	offset := 2

	var frameLen uint16
	if hasLength {
		if len(data) < 4 {
			return 0, 0, 0, 0, nil, fmt.Errorf("data frame too short for length")
		}
		frameLen = binary.BigEndian.Uint16(data[2:4])
		offset = 4
	}

	if len(data) < offset+4 {
		return 0, 0, 0, 0, nil, fmt.Errorf("data frame too short for IDs")
	}

	tunnelID = binary.BigEndian.Uint16(data[offset : offset+2])
	sessionID = binary.BigEndian.Uint16(data[offset+2 : offset+4])
	offset += 4

	if hasSeq {
		if len(data) < offset+4 {
			return 0, 0, 0, 0, nil, fmt.Errorf("data frame too short for sequence")
		}
		ns = binary.BigEndian.Uint16(data[offset : offset+2])
		nr = binary.BigEndian.Uint16(data[offset+2 : offset+4])
		offset += 4
	}

	// Skip offset field if present (offset size > 0)
	// The offset field is indicated by the O bit (bit 3)
	if flags&0x0200 != 0 {
		if len(data) < offset+2 {
			return 0, 0, 0, 0, nil, fmt.Errorf("data frame too short for offset")
		}
		offsetSize := int(binary.BigEndian.Uint16(data[offset : offset+2]))
		offset += 2 + offsetSize
	}

	if offset > len(data) {
		return 0, 0, 0, 0, nil, fmt.Errorf("offset %d exceeds data length %d", offset, len(data))
	}

	payload = data[offset:]
	if hasLength && int(frameLen) < len(data) {
		payload = data[offset:frameLen]
	}

	return tunnelID, sessionID, ns, nr, payload, nil
}
