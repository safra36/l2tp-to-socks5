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
	// RFC 2661 data frame: T=0, L=1, S=1, Ver=2
	// Byte 0: T=0, L=1, x=0, x=0, S=1, x=0, Ver=2 → 0100_1010 = 0x4A
	// Bytes 1-2: Length (total frame length)
	// Bytes 3-4: Tunnel ID
	// Bytes 5-6: Session ID
	// Bytes 7-8: Ns
	// Bytes 9-10: Nr
	headerLen := 11
	length := uint16(headerLen + len(pppPayload))

	buf := make([]byte, headerLen, headerLen+len(pppPayload))
	buf[0] = 0x4A // T=0, L=1, S=1, Ver=2
	binary.BigEndian.PutUint16(buf[1:3], length)
	binary.BigEndian.PutUint16(buf[3:5], tunnelID)
	binary.BigEndian.PutUint16(buf[5:7], sessionID)
	binary.BigEndian.PutUint16(buf[7:9], ns)
	binary.BigEndian.PutUint16(buf[9:11], nr)
	buf = append(buf, pppPayload...)

	return buf
}

// DecodeDataFrame parses an L2TP data frame and returns the inner PPP payload.
func DecodeDataFrame(data []byte) (tunnelID, sessionID, ns, nr uint16, payload []byte, err error) {
	if len(data) < 6 {
		return 0, 0, 0, 0, nil, fmt.Errorf("L2TP data frame too short: %d", len(data))
	}

	// Byte 0: flags (T, L, S, Ver)
	flags := data[0]

	// Check T bit (must be 0 for data)
	if flags&0x80 != 0 {
		return 0, 0, 0, 0, nil, fmt.Errorf("not a data frame (T=1)")
	}

	hasLength := (flags & 0x40) != 0 // L bit
	hasSeq := (flags & 0x08) != 0    // S bit

	offset := 1 // start after flags byte

	var frameLen uint16
	if hasLength {
		if len(data) < offset+2 {
			return 0, 0, 0, 0, nil, fmt.Errorf("data frame too short for length")
		}
		frameLen = binary.BigEndian.Uint16(data[offset : offset+2])
		offset += 2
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

	// Skip offset field if present (O bit = bit 2 of flags)
	if flags&0x02 != 0 {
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
