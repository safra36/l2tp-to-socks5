package l2tp

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
)

// AVP (Attribute-Value-Pair) types from RFC 2661 §4.4.
const (
	AVPTypeMessageType       = 0
	AVPTypeResultCode        = 1
	AVPTypeProtocolVersion   = 2
	AVPTypeFramingCap        = 3
	AVPTypeBearerCap         = 4
	AVPTypeTieBreaker        = 5
	AVPTypeFirmwareRevision  = 6
	AVPTypeHostName          = 7
	AVPTypeVendorName        = 8
	AVPTypeAssignedTunnelID  = 9
	AVPTypeRxWindowSize      = 10
	AVPTypeChallenge         = 11
	AVPTypeQ931CauseCode     = 12
	AVPTypeChallengeResponse = 13
	AVPTypeAssignedSessionID = 14
	AVPTypeCallSerialNumber  = 15
	AVPTypeMinimumBPS        = 16
	AVPTypeMaximumBPS        = 17
	AVPTypeBearerType        = 18
	AVPTypeFramingType       = 19
	AVPTypeCalledNumber      = 21
	AVPTypeCallingNumber     = 22
	AVPTypeSubAddress        = 23
	AVPTypeConnectSpeed      = 24
	AVPTypePhysicalChannelID = 25
	AVPTypePrivateGroupID    = 37
)

// L2TP message types.
const (
	MsgTypeSCCRQ   = 1
	MsgTypeSCCRP   = 2
	MsgTypeSCCCN   = 3
	MsgTypeStopCCN = 4
	MsgTypeHello   = 6
	MsgTypeOCRQ    = 7
	MsgTypeOCRP    = 8
	MsgTypeOCCN    = 9
	MsgTypeICRQ    = 10
	MsgTypeICRP    = 11
	MsgTypeICCN    = 12
	MsgTypeCDN     = 14
	MsgTypeWEN     = 15
	MsgTypeSLI     = 16
)

// AVP represents an L2TP Attribute-Value-Pair.
type AVP struct {
	Mandatory bool
	Hidden    bool
	VendorID  uint16 // 0 for standard
	AttrType  uint16
	Value     []byte
}

// Marshal serializes an AVP to bytes.
func (a *AVP) Marshal() ([]byte, error) {
	// RFC 2661 §4.1:
	//  0                   1                   2                   3
	//  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
	// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	// |M|H| rsvd  |      Length       |         Vendor ID             |
	// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	// |         Attribute Type        |        Attribute Value ...
	// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
	//
	// Header is always 6 bytes: 2 (M|H|length) + 2 (vendor ID) + 2 (attr type)

	totalLen := 6 + len(a.Value)
	if totalLen > 1023 {
		return nil, fmt.Errorf("AVP too large: %d > 1023", totalLen)
	}

	buf := make([]byte, totalLen)

	// Length/Flags field (2 bytes)
	// Bit 0: M (mandatory)
	// Bit 1: H (hidden)
	// Bits 2-7: reserved
	// Bits 8-15: length (10-bit, but top 6 bits are reserved so effectively bits 8-15)
	flags := uint16(totalLen) & 0x03FF // 10-bit length
	if a.Mandatory {
		flags |= 0x8000
	}
	if a.Hidden {
		flags |= 0x4000
	}
	binary.BigEndian.PutUint16(buf[0:2], flags)
	binary.BigEndian.PutUint16(buf[2:4], a.VendorID)
	binary.BigEndian.PutUint16(buf[4:6], a.AttrType)
	copy(buf[6:], a.Value)

	return buf, nil
}

// UnmarshalAVP parses an AVP from raw bytes.
func UnmarshalAVP(data []byte) (*AVP, int, error) {
	if len(data) < 6 {
		return nil, 0, fmt.Errorf("AVP too short: %d", len(data))
	}

	flags := binary.BigEndian.Uint16(data[0:2])
	totalLen := int(flags & 0x03FF)
	if totalLen < 6 {
		return nil, 0, fmt.Errorf("AVP length too small: %d", totalLen)
	}
	if totalLen > len(data) {
		return nil, 0, fmt.Errorf("AVP length %d exceeds data %d", totalLen, len(data))
	}

	a := &AVP{
		Mandatory: (flags & 0x8000) != 0,
		Hidden:    (flags & 0x4000) != 0,
		VendorID:  binary.BigEndian.Uint16(data[2:4]),
		AttrType:  binary.BigEndian.Uint16(data[4:6]),
	}

	a.Value = make([]byte, totalLen-6)
	copy(a.Value, data[6:totalLen])

	return a, totalLen, nil
}

// --- Helper functions for building AVPs ---

// NewMessageTypeAVP creates a Message-Type AVP.
func NewMessageTypeAVP(msgType uint16) *AVP {
	val := make([]byte, 2)
	binary.BigEndian.PutUint16(val, msgType)
	return &AVP{Mandatory: true, AttrType: AVPTypeMessageType, Value: val}
}

// NewProtocolVersionAVP creates a Protocol-Version AVP.
func NewProtocolVersionAVP(version uint16) *AVP {
	val := make([]byte, 2)
	binary.BigEndian.PutUint16(val, version)
	return &AVP{Mandatory: true, AttrType: AVPTypeProtocolVersion, Value: val}
}

// NewFramingCapAVP creates a Framing-Capabilities AVP.
func NewFramingCapAVP(sync, async bool) *AVP {
	var cap uint32
	if async {
		cap |= 1
	}
	if sync {
		cap |= 2
	}
	val := make([]byte, 4)
	binary.BigEndian.PutUint32(val, cap)
	return &AVP{Mandatory: true, AttrType: AVPTypeFramingCap, Value: val}
}

// NewBearerCapAVP creates a Bearer-Capabilities AVP.
func NewBearerCapAVP(analog, digital bool) *AVP {
	var cap uint32
	if analog {
		cap |= 1
	}
	if digital {
		cap |= 2
	}
	val := make([]byte, 4)
	binary.BigEndian.PutUint32(val, cap)
	return &AVP{Mandatory: true, AttrType: AVPTypeBearerCap, Value: val}
}

// NewHostNameAVP creates a Host-Name AVP.
func NewHostNameAVP(name string) *AVP {
	return &AVP{Mandatory: true, AttrType: AVPTypeHostName, Value: []byte(name)}
}

// NewAssignedTunnelIDAVP creates an Assigned-Tunnel-ID AVP.
func NewAssignedTunnelIDAVP(id uint16) *AVP {
	val := make([]byte, 2)
	binary.BigEndian.PutUint16(val, id)
	return &AVP{Mandatory: true, AttrType: AVPTypeAssignedTunnelID, Value: val}
}

// NewRxWindowSizeAVP creates a Receive-Window-Size AVP.
// RFC 2661 §4.4.3: the M bit for this AVP MUST be 0. Strict servers (e.g. MikroTik)
// silently drop a control message whose mandatory bit violates the spec.
func NewRxWindowSizeAVP(size uint16) *AVP {
	val := make([]byte, 2)
	binary.BigEndian.PutUint16(val, size)
	return &AVP{AttrType: AVPTypeRxWindowSize, Value: val}
}

// NewTieBreakerAVP creates a Tie-Breaker AVP with a random 8-byte value.
// RFC 2661 §4.4.5: If two peers both attempt to establish a tunnel to each
// other simultaneously, the Tie-Breaker determines which side becomes the LAC.
func NewTieBreakerAVP() *AVP {
	val := make([]byte, 8)
	_, _ = rand.Read(val)
	return &AVP{AttrType: AVPTypeTieBreaker, Value: val}
}

// NewVendorNameAVP creates a Vendor-Name AVP.
// RFC 2661 §4.4.4: M-bit MUST be 0 (informational only).
func NewVendorNameAVP(name string) *AVP {
	return &AVP{AttrType: AVPTypeVendorName, Value: []byte(name)}
}

// NewFirmwareRevisionAVP creates a Firmware-Revision AVP.
// Some L2TP servers require this AVP in SCCRQ.
func NewFirmwareRevisionAVP(revision uint16) *AVP {
	val := make([]byte, 2)
	binary.BigEndian.PutUint16(val, revision)
	return &AVP{AttrType: AVPTypeFirmwareRevision, Value: val}
}

// NewAssignedSessionIDAVP creates an Assigned-Session-ID AVP.
func NewAssignedSessionIDAVP(id uint16) *AVP {
	val := make([]byte, 2)
	binary.BigEndian.PutUint16(val, id)
	return &AVP{Mandatory: true, AttrType: AVPTypeAssignedSessionID, Value: val}
}

// NewCallSerialNumberAVP creates a Call-Serial-Number AVP.
func NewCallSerialNumberAVP(num uint32) *AVP {
	val := make([]byte, 4)
	binary.BigEndian.PutUint32(val, num)
	return &AVP{Mandatory: true, AttrType: AVPTypeCallSerialNumber, Value: val}
}

// NewMinimumBPSAVP creates a Minimum-BPS AVP.
func NewMinimumBPSAVP(bps uint32) *AVP {
	val := make([]byte, 4)
	binary.BigEndian.PutUint32(val, bps)
	return &AVP{Mandatory: true, AttrType: AVPTypeMinimumBPS, Value: val}
}

// NewMaximumBPSAVP creates a Maximum-BPS AVP.
func NewMaximumBPSAVP(bps uint32) *AVP {
	val := make([]byte, 4)
	binary.BigEndian.PutUint32(val, bps)
	return &AVP{Mandatory: true, AttrType: AVPTypeMaximumBPS, Value: val}
}

// NewBearerTypeAVP creates a Bearer-Type AVP.
func NewBearerTypeAVP(analog, digital bool) *AVP {
	var bt uint32
	if analog {
		bt |= 1
	}
	if digital {
		bt |= 2
	}
	val := make([]byte, 4)
	binary.BigEndian.PutUint32(val, bt)
	return &AVP{Mandatory: true, AttrType: AVPTypeBearerType, Value: val}
}

// NewFramingTypeAVP creates a Framing-Type AVP.
func NewFramingTypeAVP(sync, async bool) *AVP {
	var ft uint32
	if async {
		ft |= 1
	}
	if sync {
		ft |= 2
	}
	val := make([]byte, 4)
	binary.BigEndian.PutUint32(val, ft)
	return &AVP{Mandatory: true, AttrType: AVPTypeFramingType, Value: val}
}

// NewConnectSpeedAVP creates a Connect-Speed AVP.
func NewConnectSpeedAVP(speed uint32) *AVP {
	val := make([]byte, 4)
	binary.BigEndian.PutUint32(val, speed)
	return &AVP{Mandatory: true, AttrType: AVPTypeConnectSpeed, Value: val}
}

// NewResultCodeAVP creates a Result-Code AVP.
func NewResultCodeAVP(code, errCode uint16, msg string) *AVP {
	val := make([]byte, 4+len(msg))
	binary.BigEndian.PutUint16(val[0:2], code)
	binary.BigEndian.PutUint16(val[2:4], errCode)
	copy(val[4:], msg)
	return &AVP{Mandatory: true, AttrType: AVPTypeResultCode, Value: val}
}

// GetUint16 returns the AVP value as a uint16.
func (a *AVP) GetUint16() uint16 {
	if len(a.Value) < 2 {
		return 0
	}
	return binary.BigEndian.Uint16(a.Value[:2])
}

// GetUint32 returns the AVP value as a uint32.
func (a *AVP) GetUint32() uint32 {
	if len(a.Value) < 4 {
		return 0
	}
	return binary.BigEndian.Uint32(a.Value[:4])
}

// GetString returns the AVP value as a string.
func (a *AVP) GetString() string {
	return string(a.Value)
}

// ParseAVPs parses all AVPs from a byte slice.
func ParseAVPs(data []byte) ([]*AVP, error) {
	var avps []*AVP
	offset := 0

	for offset < len(data) {
		if offset+4 > len(data) {
			break
		}

		avp, size, err := UnmarshalAVP(data[offset:])
		if err != nil {
			return avps, fmt.Errorf("parsing AVP at offset %d: %w", offset, err)
		}

		avps = append(avps, avp)
		offset += size
	}

	return avps, nil
}

// FindAVP finds an AVP by type in a slice.
func FindAVP(avps []*AVP, attrType uint16) *AVP {
	for _, a := range avps {
		if a.AttrType == attrType {
			return a
		}
	}
	return nil
}
