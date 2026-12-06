package l2tp

import (
	"encoding/binary"
	"fmt"
)

// EncodeDataFrame encodes a PPP payload into an L2TP data frame.
//
// RFC 2661 §3.1: the header starts with a 16-bit Flags+Ver field:
// T(15) L(14) x x S(11) x O(9) P(8) x x x x Ver(3-0).
// Data frames use T=0, L=1, Ver=2 and no sequencing (S=0): data-channel
// sequence numbers are a separate space from the control channel and are
// optional; we never negotiate them.
func EncodeDataFrame(tunnelID, sessionID uint16, pppPayload []byte) []byte {
	const headerLen = 8 // flags(2) + length(2) + tunnelID(2) + sessionID(2)
	length := uint16(headerLen + len(pppPayload))

	buf := make([]byte, headerLen, headerLen+len(pppPayload))
	binary.BigEndian.PutUint16(buf[0:2], 0x4002) // T=0, L=1, S=0, Ver=2
	binary.BigEndian.PutUint16(buf[2:4], length)
	binary.BigEndian.PutUint16(buf[4:6], tunnelID)
	binary.BigEndian.PutUint16(buf[6:8], sessionID)
	buf = append(buf, pppPayload...)

	return buf
}

// DecodeDataFrame parses an L2TP data frame and returns the inner PPP payload.
func DecodeDataFrame(data []byte) (tunnelID, sessionID, ns, nr uint16, payload []byte, err error) {
	if len(data) < 6 {
		return 0, 0, 0, 0, nil, fmt.Errorf("L2TP data frame too short: %d", len(data))
	}

	flags := binary.BigEndian.Uint16(data[0:2])

	if flags&0x8000 != 0 {
		return 0, 0, 0, 0, nil, fmt.Errorf("not a data frame (T=1)")
	}
	if flags&0x000f != 2 {
		return 0, 0, 0, 0, nil, fmt.Errorf("unsupported L2TP version %d", flags&0x000f)
	}

	hasLength := flags&0x4000 != 0 // L bit
	hasSeq := flags&0x0800 != 0    // S bit
	hasOffset := flags&0x0200 != 0 // O bit

	offset := 2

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

	if hasOffset {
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
	if hasLength && int(frameLen) >= offset && int(frameLen) < len(data) {
		payload = data[offset:frameLen]
	}

	return tunnelID, sessionID, ns, nr, payload, nil
}
