package ike

import (
	"encoding/binary"
	"fmt"
	"log"
)

// XAUTH implements Cisco's IKE Extended Authentication (draft-beaulieu-ike-xauth-02).
// Many L2TP/IPsec servers (Cisco, Juniper, Fortinet, some strongSwan configs) insert an
// XAUTH round between Phase 1 and Phase 2. Without handling it, QM#1 is never reached.
//
// XAUTH uses Mode-Config (IKE config-mode) payloads piggybacked on Informational exchanges.

// Mode-Config attribute types (ISAKMP cfg-attr).
const (
	XAUTHAttrType       uint16 = 16520 // XAUTH-TYPE
	XAUTHAttrUserName   uint16 = 16521 // XAUTH-USER-NAME
	XAUTHAttrUserPwd    uint16 = 16522 // XAUTH-USER-PASSWORD
	XAUTHAttrMessage    uint16 = 16524 // XAUTH-MESSAGE
	XAUTHAttrStatus     uint16 = 16527 // XAUTH-STATUS (0=fail, 1=pass)

	// Mode-Config payload type (14 = CFG_REQUEST, 15 = CFG_REPLY, 16 = CFG_SET, 17 = CFG_ACK)
	ModeCfgRequest uint8 = 1
	ModeCfgReply   uint8 = 2
	ModeCfgSet     uint8 = 3
	ModeCfgAck     uint8 = 4

	PayloadTypeModeCfg PayloadType = 14
)

// XAUTHAttr is a single Mode-Config attribute.
type XAUTHAttr struct {
	Type  uint16
	Value []byte
}

// ModeCfgPayload is an ISAKMP Mode-Config payload.
type ModeCfgPayload struct {
	CfgType uint8
	Attrs   []XAUTHAttr
}

func (p *ModeCfgPayload) Type() PayloadType { return PayloadTypeModeCfg }

func (p *ModeCfgPayload) Marshal() ([]byte, error) {
	var attrBytes []byte
	for _, a := range p.Attrs {
		b := make([]byte, 4+len(a.Value))
		binary.BigEndian.PutUint16(b[0:2], a.Type&0x7FFF) // TLV format
		binary.BigEndian.PutUint16(b[2:4], uint16(len(a.Value)))
		copy(b[4:], a.Value)
		attrBytes = append(attrBytes, b...)
	}
	// Body: type(1) + reserved(3) + attrs
	bodyLen := 4 + len(attrBytes)
	totalLen := 4 + bodyLen
	buf := make([]byte, totalLen)
	buf[0] = 0
	buf[1] = 0x80
	binary.BigEndian.PutUint16(buf[2:4], uint16(totalLen))
	buf[4] = p.CfgType
	copy(buf[8:], attrBytes)
	return buf, nil
}

// XAUTHSession handles the XAUTH credential exchange.
type XAUTHSession struct {
	username []byte
	password []byte
	debug    bool
}

// NewXAUTHSession creates an XAUTH handler with the given credentials.
func NewXAUTHSession(username, password string, debug bool) *XAUTHSession {
	return &XAUTHSession{
		username: []byte(username),
		password: []byte(password),
		debug:    debug,
	}
}

// HandleRequest processes an incoming XAUTH request payload and returns the reply payload bytes.
// Returns nil if this is not an XAUTH packet.
func (x *XAUTHSession) HandleRequest(data []byte) ([]byte, error) {
	if len(data) < 8 {
		return nil, nil
	}

	cfgType := data[4]
	if cfgType != ModeCfgSet && cfgType != ModeCfgRequest {
		return nil, nil
	}

	// Parse attributes to detect XAUTH request
	offset := 8
	isXAUTH := false
	for offset+4 <= len(data) {
		attrType := binary.BigEndian.Uint16(data[offset : offset+2])
		attrLen := int(binary.BigEndian.Uint16(data[offset+2 : offset+4]))
		if attrType == XAUTHAttrUserName || attrType == XAUTHAttrType {
			isXAUTH = true
		}
		offset += 4 + attrLen
	}

	if !isXAUTH {
		return nil, nil
	}

	if x.debug {
		log.Printf("[XAUTH] received credential request, responding with username=%s", x.username)
	}

	// Build CFG_REPLY with credentials
	reply := &ModeCfgPayload{
		CfgType: ModeCfgReply,
		Attrs: []XAUTHAttr{
			{Type: XAUTHAttrUserName, Value: x.username},
			{Type: XAUTHAttrUserPwd, Value: x.password},
		},
	}

	return reply.Marshal()
}

// CheckStatus parses an XAUTH status payload (CFG_SET with XAUTH_STATUS).
// Returns nil on success, error on authentication failure.
func (x *XAUTHSession) CheckStatus(data []byte) error {
	if len(data) < 8 {
		return nil
	}

	cfgType := data[4]
	if cfgType != ModeCfgSet {
		return nil
	}

	offset := 8
	for offset+4 <= len(data) {
		attrType := binary.BigEndian.Uint16(data[offset : offset+2])
		attrLen := int(binary.BigEndian.Uint16(data[offset+2 : offset+4]))
		if attrType == XAUTHAttrStatus && attrLen >= 2 {
			status := binary.BigEndian.Uint16(data[offset+4 : offset+6])
			if status == 0 {
				return fmt.Errorf("XAUTH: authentication failed")
			}
			if x.debug {
				log.Printf("[XAUTH] authentication succeeded")
			}
			return nil
		}
		offset += 4 + attrLen
	}

	return nil
}
