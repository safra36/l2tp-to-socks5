package ike

import (
	"encoding/binary"
	"fmt"
)

// PayloadType identifies ISAKMP payload types (RFC 2408 §3.1).
type PayloadType uint8

const (
	PayloadTypeNone    PayloadType = 0
	PayloadTypeSA      PayloadType = 1
	PayloadTypeProp    PayloadType = 2
	PayloadTypeTrans   PayloadType = 3
	PayloadTypeKE      PayloadType = 4
	PayloadTypeID      PayloadType = 5
	PayloadTypeCert    PayloadType = 6
	PayloadTypeCertReq PayloadType = 7
	PayloadTypeHash    PayloadType = 8
	PayloadTypeSig     PayloadType = 9
	PayloadTypeNonce   PayloadType = 10
	PayloadTypeNotify  PayloadType = 11
	PayloadTypeDelete  PayloadType = 12
	PayloadTypeVendor  PayloadType = 13
	PayloadTypeNATD    PayloadType = 20 // RFC 3947
	PayloadTypeNATOA   PayloadType = 21 // RFC 3947
)

// ProtocolID identifies the protocol for SA proposals.
type ProtocolID uint8

const (
	ProtocolISAKMP ProtocolID = 1
	ProtocolIPsecAH ProtocolID = 2
	ProtocolIPsecESP ProtocolID = 3
)

// Payload is the interface all ISAKMP payloads implement.
type Payload interface {
	Type() PayloadType
	Marshal() ([]byte, error)
}

// --- Generic payload header ---

type payloadHeader struct {
	NextPayload uint8
	Critical    bool
	Length      uint16
}

func marshalPayloadHeader(nextPayload uint8, critical bool, length uint16) []byte {
	buf := make([]byte, 4)
	buf[0] = nextPayload
	if critical {
		buf[1] = 0
	}
	binary.BigEndian.PutUint16(buf[2:4], length)
	return buf
}

// --- SA Payload ---

// SAAttribute is a single attribute in a Transform payload.
type SAAttribute struct {
	Type   uint16
	Value  uint16
	IsTV   bool // true = Type/Value (2 bytes), false = Type/Length/Value
	RawTLV []byte // for non-TV attributes
}

// TransformPayload represents a single transform proposal.
type TransformPayload struct {
	Number     uint8
	TransformID uint8
	Attributes []SAAttribute
}

// ProposalPayload represents a single protocol proposal.
type ProposalPayload struct {
	Number     uint8
	ProtocolID ProtocolID
	SPISize    uint8
	SPI        []byte
	Transforms []TransformPayload
}

// SAPayload represents an ISAKMP Security Association payload.
type SAPayload struct {
	DOI      uint32 // always 1 for IPsec
	Situation uint32
	Proposals []ProposalPayload
}

func (p *SAPayload) Type() PayloadType { return PayloadTypeSA }

func (p *SAPayload) Marshal() ([]byte, error) {
	// Build proposals first
	var proposalBytes []byte
	for i := len(p.Proposals) - 1; i >= 0; i-- {
		proposal := p.Proposals[i]
		raw, err := marshalProposal(proposal, i == len(p.Proposals)-1)
		if err != nil {
			return nil, err
		}
		proposalBytes = append(raw, proposalBytes...)
	}

	// SA payload body: DOI (4) + Situation (4) + proposals
	bodyLen := 8 + len(proposalBytes)
	totalLen := 4 + bodyLen // 4 for SA payload header

	buf := make([]byte, totalLen)
	// Next payload will be set by packet marshaler
	buf[0] = 0
	if len(p.Proposals) > 0 {
		buf[1] = 0 // critical
	} else {
		buf[1] = 0
	}
	binary.BigEndian.PutUint16(buf[2:4], uint16(totalLen))
	binary.BigEndian.PutUint32(buf[4:8], p.DOI)
	binary.BigEndian.PutUint32(buf[8:12], p.Situation)
	copy(buf[12:], proposalBytes)

	return buf, nil
}

func marshalProposal(p ProposalPayload, last bool) ([]byte, error) {
	// Build transforms
	var transformBytes []byte
	for i := len(p.Transforms) - 1; i >= 0; i-- {
		t := p.Transforms[i]
		raw := marshalTransform(t, i == len(p.Transforms)-1)
		transformBytes = append(raw, transformBytes...)
	}

	// Proposal header: # (1) + Protocol ID (1) + SPI Size (1) + Num Transforms (1)
	// + SPI + transforms
	bodyLen := 4 + len(p.SPI) + len(transformBytes)
	totalLen := 4 + bodyLen // 4 for proposal payload header

	buf := make([]byte, totalLen)
	if last {
		buf[0] = 0 // next payload = none
	} else {
		buf[0] = uint8(PayloadTypeProp)
	}
	buf[1] = 0
	binary.BigEndian.PutUint16(buf[2:4], uint16(totalLen))
	buf[4] = p.Number
	buf[5] = uint8(p.ProtocolID)
	buf[6] = p.SPISize
	buf[7] = uint8(len(p.Transforms))
	copy(buf[8:8+len(p.SPI)], p.SPI)
	copy(buf[8+len(p.SPI):], transformBytes)

	return buf, nil
}

func marshalTransform(t TransformPayload, last bool) []byte {
	// Build attributes
	var attrBytes []byte
	for _, attr := range t.Attributes {
		if attr.IsTV {
			// TV format: type (15 bits, with high bit 0) + value (16 bits)
			// Actually: format bit (1) + attribute type (15) + value (16)
			// Total: 4 bytes
			b := make([]byte, 4)
			binary.BigEndian.PutUint16(b[0:2], attr.Type|0x8000)
			binary.BigEndian.PutUint16(b[2:4], attr.Value)
			attrBytes = append(attrBytes, b...)
		} else {
			attrBytes = append(attrBytes, attr.RawTLV...)
		}
	}

	bodyLen := 4 + len(attrBytes) // transform header (4) + attributes
	totalLen := 4 + bodyLen       // payload header (4) + body

	buf := make([]byte, totalLen)
	if last {
		buf[0] = 0
	} else {
		buf[0] = uint8(PayloadTypeTrans)
	}
	buf[1] = 0
	binary.BigEndian.PutUint16(buf[2:4], uint16(totalLen))
	buf[4] = t.Number
	buf[5] = t.TransformID
	// Reserved bytes 6-7
	copy(buf[8:], attrBytes)

	return buf
}

// --- KE Payload ---

// KEPayload is a Key Exchange payload containing DH public value.
type KEPayload struct {
	Data []byte
}

func (p *KEPayload) Type() PayloadType { return PayloadTypeKE }

func (p *KEPayload) Marshal() ([]byte, error) {
	totalLen := 4 + len(p.Data)
	buf := make([]byte, totalLen)
	buf[0] = 0 // next payload, set by packet marshaler
	buf[1] = 0
	binary.BigEndian.PutUint16(buf[2:4], uint16(totalLen))
	copy(buf[4:], p.Data)
	return buf, nil
}

// --- Nonce Payload ---

// NoncePayload contains a random nonce value.
type NoncePayload struct {
	Data []byte
}

func (p *NoncePayload) Type() PayloadType { return PayloadTypeNonce }

func (p *NoncePayload) Marshal() ([]byte, error) {
	totalLen := 4 + len(p.Data)
	buf := make([]byte, totalLen)
	buf[0] = 0
	buf[1] = 0
	binary.BigEndian.PutUint16(buf[2:4], uint16(totalLen))
	copy(buf[4:], p.Data)
	return buf, nil
}

// --- ID Payload ---

// IDType identifies the identification type.
type IDType uint8

const (
	IDTypeIPv4Addr    IDType = 1
	IDTypeFQDN        IDType = 2
	IDTypeUserFQDN    IDType = 3
	IDTypeIPv4Subnet  IDType = 4
	IDTypeIPv4Range   IDType = 5
	IDTypeIPv6Addr    IDType = 6
	IDTypeIPv6Subnet  IDType = 7
	IDTypeIPv6Range   IDType = 8
)

// IDPayload contains identification data.
type IDPayload struct {
	IDType  IDType
	Port    uint16
	Proto   uint8
	IDData  []byte
}

func (p *IDPayload) Type() PayloadType { return PayloadTypeID }

func (p *IDPayload) Marshal() ([]byte, error) {
	bodyLen := 4 + len(p.IDData) // ID type (1) + proto (1) + port (2) + data
	totalLen := 4 + bodyLen

	buf := make([]byte, totalLen)
	buf[0] = 0
	buf[1] = 0
	binary.BigEndian.PutUint16(buf[2:4], uint16(totalLen))
	buf[4] = uint8(p.IDType)
	buf[5] = p.Proto
	binary.BigEndian.PutUint16(buf[6:8], p.Port)
	copy(buf[8:], p.IDData)
	return buf, nil
}

// --- Hash Payload ---

// HashPayload contains a hash value for authentication.
type HashPayload struct {
	Data []byte
}

func (p *HashPayload) Type() PayloadType { return PayloadTypeHash }

func (p *HashPayload) Marshal() ([]byte, error) {
	totalLen := 4 + len(p.Data)
	buf := make([]byte, totalLen)
	buf[0] = 0
	buf[1] = 0
	binary.BigEndian.PutUint16(buf[2:4], uint16(totalLen))
	copy(buf[4:], p.Data)
	return buf, nil
}

// --- Vendor ID Payload ---

// VendorIDPayload contains a vendor identification hash.
type VendorIDPayload struct {
	Data []byte
}

func (p *VendorIDPayload) Type() PayloadType { return PayloadTypeVendor }

func (p *VendorIDPayload) Marshal() ([]byte, error) {
	totalLen := 4 + len(p.Data)
	buf := make([]byte, totalLen)
	buf[0] = 0
	buf[1] = 0
	binary.BigEndian.PutUint16(buf[2:4], uint16(totalLen))
	copy(buf[4:], p.Data)
	return buf, nil
}

// --- NAT-D Payload ---

// NATDPayload contains a NAT discovery hash.
type NATDPayload struct {
	Hash []byte
}

func (p *NATDPayload) Type() PayloadType { return PayloadTypeNATD }

func (p *NATDPayload) Marshal() ([]byte, error) {
	totalLen := 4 + len(p.Hash)
	buf := make([]byte, totalLen)
	buf[0] = 0
	buf[1] = 0
	binary.BigEndian.PutUint16(buf[2:4], uint16(totalLen))
	copy(buf[4:], p.Hash)
	return buf, nil
}

// --- NAT-OA Payload ---

// NATOAPayload contains the original address before NAT.
type NATOAPayload struct {
	IDType IDType
	Data   []byte
}

func (p *NATOAPayload) Type() PayloadType { return PayloadTypeNATOA }

func (p *NATOAPayload) Marshal() ([]byte, error) {
	bodyLen := 4 + len(p.Data) // ID type (1) + reserved (1) + port (2) + data
	totalLen := 4 + bodyLen

	buf := make([]byte, totalLen)
	buf[0] = 0
	buf[1] = 0
	binary.BigEndian.PutUint16(buf[2:4], uint16(totalLen))
	buf[4] = uint8(p.IDType)
	// reserved byte 5
	copy(buf[8:], p.Data)
	return buf, nil
}

// --- Unmarshal ---

// UnmarshalPayload parses a single payload from raw bytes based on its type.
func UnmarshalPayload(pt PayloadType, data []byte) (Payload, error) {
	if len(data) < 4 {
		return nil, fmt.Errorf("payload too short: %d", len(data))
	}

	payloadData := data[4:] // skip the generic header

	switch pt {
	case PayloadTypeSA:
		return unmarshalSA(payloadData)
	case PayloadTypeKE:
		return &KEPayload{Data: payloadData}, nil
	case PayloadTypeNonce:
		return &NoncePayload{Data: payloadData}, nil
	case PayloadTypeID:
		return unmarshalID(payloadData)
	case PayloadTypeHash:
		return &HashPayload{Data: payloadData}, nil
	case PayloadTypeVendor:
		return &VendorIDPayload{Data: payloadData}, nil
	case PayloadTypeNATD:
		return &NATDPayload{Hash: payloadData}, nil
	case PayloadTypeNATOA:
		return unmarshalNATOA(payloadData)
	case PayloadTypeNotify:
		return unmarshalNotify(payloadData)
	case PayloadTypeDelete:
		return &RawPayload{PayloadType: pt, Data: payloadData}, nil
	default:
		return &RawPayload{PayloadType: pt, Data: payloadData}, nil
	}
}

// RawPayload is a fallback for unhandled payload types.
type RawPayload struct {
	PayloadType PayloadType
	Data        []byte
}

func (p *RawPayload) Type() PayloadType { return p.PayloadType }

func (p *RawPayload) Marshal() ([]byte, error) {
	totalLen := 4 + len(p.Data)
	buf := make([]byte, totalLen)
	buf[0] = 0
	binary.BigEndian.PutUint16(buf[2:4], uint16(totalLen))
	copy(buf[4:], p.Data)
	return buf, nil
}

func unmarshalSA(data []byte) (*SAPayload, error) {
	if len(data) < 8 {
		return nil, fmt.Errorf("SA payload too short: %d", len(data))
	}

	sa := &SAPayload{
		DOI:       binary.BigEndian.Uint32(data[0:4]),
		Situation: binary.BigEndian.Uint32(data[4:8]),
	}

	if sa.DOI != 1 {
		return nil, fmt.Errorf("unsupported DOI: %d", sa.DOI)
	}

	offset := 8
	for offset < len(data) {
		if offset+4 > len(data) {
			return nil, fmt.Errorf("truncated proposal at offset %d", offset)
		}

		// Proposal payload header
		// nextPayload := data[offset] // not used for inner proposals
		propLen := int(binary.BigEndian.Uint16(data[offset+2 : offset+4]))
		if propLen < 8 {
			return nil, fmt.Errorf("proposal too short: %d", propLen)
		}

		prop := ProposalPayload{
			Number:     data[offset+4],
			ProtocolID: ProtocolID(data[offset+5]),
			SPISize:    data[offset+6],
		}

		numTransforms := int(data[offset+7])
		spiEnd := offset + 8 + int(prop.SPISize)
		if spiEnd > offset+propLen {
			return nil, fmt.Errorf("SPI extends beyond proposal")
		}
		if prop.SPISize > 0 {
			prop.SPI = make([]byte, prop.SPISize)
			copy(prop.SPI, data[offset+8:spiEnd])
		}

		// Parse transforms
		tOffset := spiEnd
		for t := 0; t < numTransforms && tOffset < offset+propLen; t++ {
			if tOffset+4 > offset+propLen {
				return nil, fmt.Errorf("truncated transform at offset %d", tOffset)
			}

			tLen := int(binary.BigEndian.Uint16(data[tOffset+2 : tOffset+4]))
			if tLen < 8 {
				return nil, fmt.Errorf("transform too short: %d", tLen)
			}

			transform := TransformPayload{
				Number:      data[tOffset+4],
				TransformID: data[tOffset+5],
			}

			// Parse SA attributes starting after transform header (8 bytes)
			attrOffset := tOffset + 8
			for attrOffset < tOffset+tLen {
				if attrOffset+4 > tOffset+tLen {
					break
				}

				attrType := binary.BigEndian.Uint16(data[attrOffset : attrOffset+2])
				isTV := (attrType & 0x8000) != 0

				if isTV {
					// TV format: type (2) + value (2)
					attr := SAAttribute{
						Type:  attrType & 0x7FFF,
						Value: binary.BigEndian.Uint16(data[attrOffset+2 : attrOffset+4]),
						IsTV:  true,
					}
					transform.Attributes = append(transform.Attributes, attr)
					attrOffset += 4
				} else {
					// TLV format: type (2) + length (2) + value
					if attrOffset+4 > tOffset+tLen {
						break
					}
					attrLen := int(binary.BigEndian.Uint16(data[attrOffset+2 : attrOffset+4]))
					if attrLen < 4 {
						break
					}
					attr := SAAttribute{
						Type:   attrType & 0x7FFF,
						IsTV:   false,
						RawTLV: make([]byte, attrLen),
					}
					copy(attr.RawTLV, data[attrOffset:attrOffset+attrLen])
					transform.Attributes = append(transform.Attributes, attr)
					attrOffset += attrLen
				}
			}

			prop.Transforms = append(prop.Transforms, transform)
			tOffset += tLen
		}

		sa.Proposals = append(sa.Proposals, prop)

		nextPayload := data[offset]
		offset += propLen
		if nextPayload == 0 {
			break
		}
	}

	return sa, nil
}

func unmarshalID(data []byte) (*IDPayload, error) {
	if len(data) < 4 {
		return nil, fmt.Errorf("ID payload too short")
	}
	return &IDPayload{
		IDType: IDType(data[0]),
		Proto:  data[1],
		Port:   binary.BigEndian.Uint16(data[2:4]),
		IDData: data[4:],
	}, nil
}

// --- Notify Payload ---

// Notify message type codes (RFC 2408 §3.14).
const (
	NotifyInvalidPayloadType   uint16 = 1
	NotifyDoiNotSupported      uint16 = 2
	NotifySituationNotSupported uint16 = 3
	NotifyInvalidCookie        uint16 = 4
	NotifyInvalidMajorVersion  uint16 = 5
	NotifyInvalidMinorVersion  uint16 = 6
	NotifyInvalidExchangeType  uint16 = 7
	NotifyInvalidFlags         uint16 = 8
	NotifyInvalidMessageID     uint16 = 9
	NotifyInvalidProtocolID    uint16 = 10
	NotifyInvalidSPI           uint16 = 11
	NotifyInvalidTransformID   uint16 = 12
	NotifyAttributesNotSupported uint16 = 13
	NotifyNoProposalChosen     uint16 = 14
	NotifyBadProposalSyntax    uint16 = 15
	NotifyPayloadMalformed     uint16 = 16
	NotifyInvalidKeyInfo       uint16 = 17
	NotifyInvalidIDInfo        uint16 = 18
	NotifyInvalidCertEncoding  uint16 = 19
	NotifyInvalidCert          uint16 = 20
	NotifyCertTypeUnsupported  uint16 = 21
	NotifyInvalidCertAuthority uint16 = 22
	NotifyInvalidHashInfo      uint16 = 23
	NotifyAuthenticationFailed uint16 = 24
	NotifyInvalidSignature     uint16 = 25
	NotifyAddressNotification  uint16 = 26
	NotifySALifetimeNotification uint16 = 27
	NotifyCertUnavailable      uint16 = 28
	NotifyUnsupportedExchangeType uint16 = 29
	NotifyUnequalPayloadLengths uint16 = 30
	NotifyConnectedNotification uint16 = 16384
	NotifyRespLifetime         uint16 = 24576
	NotifyReplayStatusNotification uint16 = 24577
	NotifyInitialContact       uint16 = 24578
	// DPD (RFC 3706)
	NotifyRUThere    uint16 = 36136
	NotifyRUThereAck uint16 = 36137
	// XAUTH (draft-beaulieu-ike-xauth)
	NotifyXAUTHStatusType      uint16 = 16520
	NotifyXAUTHMessageType     uint16 = 16521
)

// NotifyPayload carries an ISAKMP notification (RFC 2408 §3.14).
type NotifyPayload struct {
	DOI        uint32
	ProtocolID ProtocolID
	SPISize    uint8
	NotifyType uint16
	SPI        []byte
	NotifyData []byte
}

func (p *NotifyPayload) Type() PayloadType { return PayloadTypeNotify }

func (p *NotifyPayload) Marshal() ([]byte, error) {
	bodyLen := 4 + 1 + 1 + 2 + len(p.SPI) + len(p.NotifyData)
	totalLen := 4 + bodyLen
	buf := make([]byte, totalLen)
	buf[0] = 0
	buf[1] = 0
	binary.BigEndian.PutUint16(buf[2:4], uint16(totalLen))
	binary.BigEndian.PutUint32(buf[4:8], p.DOI)
	buf[8] = uint8(p.ProtocolID)
	buf[9] = p.SPISize
	binary.BigEndian.PutUint16(buf[10:12], p.NotifyType)
	copy(buf[12:], p.SPI)
	copy(buf[12+len(p.SPI):], p.NotifyData)
	return buf, nil
}

func unmarshalNotify(data []byte) (*NotifyPayload, error) {
	if len(data) < 8 {
		return nil, fmt.Errorf("notify payload too short: %d", len(data))
	}
	p := &NotifyPayload{
		DOI:        binary.BigEndian.Uint32(data[0:4]),
		ProtocolID: ProtocolID(data[4]),
		SPISize:    data[5],
		NotifyType: binary.BigEndian.Uint16(data[6:8]),
	}
	offset := 8
	if p.SPISize > 0 && offset+int(p.SPISize) <= len(data) {
		p.SPI = data[offset : offset+int(p.SPISize)]
		offset += int(p.SPISize)
	}
	if offset < len(data) {
		p.NotifyData = data[offset:]
	}
	return p, nil
}

func unmarshalNATOA(data []byte) (*NATOAPayload, error) {
	if len(data) < 4 {
		return nil, fmt.Errorf("NAT-OA payload too short")
	}
	return &NATOAPayload{
		IDType: IDType(data[0]),
		Data:   data[4:],
	}, nil
}

// --- SA attribute constants ---

// Encryption algorithm IDs (RFC 2409 Appendix A)
const (
	EncAlgDES_CBC   uint16 = 1
	EncAlgIDEA_CBC  uint16 = 3
	EncAlgBlowfish  uint16 = 4
	EncAlg3DES_CBC  uint16 = 5
	EncAlgCAST_CBC  uint16 = 6
	EncAlgAES_CBC   uint16 = 7
)

// Hash algorithm IDs
const (
	HashAlgMD5   uint16 = 1
	HashAlgSHA1  uint16 = 2
	HashAlgSHA256 uint16 = 4
)

// Authentication method IDs
const (
	AuthPSK      uint16 = 1
	AuthDSSSig   uint16 = 2
	AuthRSASig   uint16 = 3
	AuthRSAEnc   uint16 = 4
	AuthRevRSAEnc uint16 = 5
)

// DH Group IDs
const (
	DHGroupModP2  uint16 = 2
	DHGroupModP5  uint16 = 5
	DHGroupModP14 uint16 = 14
)

// SA attribute type IDs
const (
	SAAttrEncAlg       uint16 = 1
	SAAttrHashAlg      uint16 = 2
	SAAttrAuthMethod   uint16 = 3
	SAAttrGroupDesc    uint16 = 4
	SAAttrGroupType    uint16 = 5
	SAAttrLifeType     uint16 = 11
	SAAttrLifeDuration uint16 = 12
	SAAttrKeyLength    uint16 = 14
	SAAttrAuthAlg      uint16 = 2 // ESP authentication algorithm (same type as hash for ESP transforms)
)

// SA lifetime type IDs
const (
	LifeTypeSeconds uint16 = 1
	LifeTypeKB      uint16 = 2
)

// IPSec DOI Phase 2 SA attribute type IDs (RFC 2407 §4.5)
const (
	IPSecAttrLifeType    uint16 = 1
	IPSecAttrLifeDuration uint16 = 2
	IPSecAttrGroupDesc   uint16 = 3
	IPSecAttrEncapMode   uint16 = 4
	IPSecAttrAuthAlg     uint16 = 5
	IPSecAttrKeyLength   uint16 = 6
)

// IPSec ESP Transform IDs (RFC 2407 §4.4.4)
const (
	ESPTransformNULL uint8 = 11
	ESPTransform3DES uint8 = 3
	ESPTransformAES  uint8 = 12
)

// IPSec ESP Auth Algorithm values (RFC 2407 §4.5 attribute 5)
const (
	IPSecAuthHMACMD5  uint16 = 1
	IPSecAuthHMACSHA1 uint16 = 2
)

// IPSec Encapsulation Mode values
const (
	EncapModeTunnel    uint16 = 1
	EncapModeTransport uint16 = 2
	// NAT-T draft-ietf-ipsec-nat-t-ike-02 (Windows, strongSwan default)
	EncapModeUDPTunnelDraft    uint16 = 61443
	EncapModeUDPTransportDraft uint16 = 61444
	// NAT-T RFC 3947 §4: Tunnel=3, Transport=4
	EncapModeUDPTunnelRFC    uint16 = 3
	EncapModeUDPTransportRFC uint16 = 4
)

// SA attribute type constants for TV format
const (
	SAAttrTVEncAlg       = SAAttrEncAlg       // TV: type in lower 15 bits
	SAAttrTVHashAlg      = SAAttrHashAlg
	SAAttrTVAuthMethod   = SAAttrAuthMethod
	SAAttrTVGroupDesc    = SAAttrGroupDesc
	SAAttrTVLifeType     = SAAttrLifeType
	SAAttrTVLifeDuration = SAAttrLifeDuration
)

// --- Helper: find selected transform from SA response ---

// SelectedProposal holds the negotiated algorithm choices.
type SelectedProposal struct {
	EncAlg    uint16
	HashAlg   uint16
	AuthMethod uint16
	DHGroup   uint16
	KeyLength int // 0 = default for algorithm
}

// SelectProposal picks the first matching transform from the server's SA response.
// The server should respond with exactly one proposal containing one transform.
func SelectProposal(sa *SAPayload) (*SelectedProposal, error) {
	if len(sa.Proposals) == 0 {
		return nil, fmt.Errorf("SA response has no proposals")
	}

	prop := sa.Proposals[0]
	if len(prop.Transforms) == 0 {
		return nil, fmt.Errorf("SA response proposal has no transforms")
	}

	transform := prop.Transforms[0]
	sel := &SelectedProposal{}

	for _, attr := range transform.Attributes {
		switch attr.Type {
		case SAAttrEncAlg:
			sel.EncAlg = attr.Value
		case SAAttrHashAlg:
			sel.HashAlg = attr.Value
		case SAAttrAuthMethod:
			sel.AuthMethod = attr.Value
		case SAAttrGroupDesc:
			sel.DHGroup = attr.Value
		case SAAttrKeyLength:
			sel.KeyLength = int(attr.Value)
		}
	}

	return sel, nil
}
