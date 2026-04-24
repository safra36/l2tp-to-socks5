package ike

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"time"
)

// QuickModeSession manages IKE Phase 2 Quick Mode exchange.
type QuickModeSession struct {
	conn       *net.UDPConn
	serverAddr *net.UDPAddr
	debug      bool

	// From Phase 1
	initiatorCookie [8]byte
	responderCookie [8]byte
	skeyidD         []byte
	skeyidA         []byte
	encAlg          uint16
	hashAlg         uint16
	encKey          []byte
	iv              []byte
	phase1IV        []byte
	natt            bool

	// Phase 2 negotiation
	messageID [4]byte

	// Our proposal
	outSPI    uint32 // our outbound ESP SPI
	inSPI     uint32 // server's outbound ESP SPI (our inbound)
	nonceI    []byte
	nonceR    []byte

	// ESP proposals
	espEncAlg  uint16
	espAuthAlg uint16

	// Transport mode endpoint IPs for ID payloads
	localIP  net.IP
	remoteIP net.IP

	// Derived keys
	keys   *Phase2KeyMaterial // KEYMAT for our inbound SA (keyed by outSPI, which we proposed)
	keysOut *Phase2KeyMaterial // KEYMAT for our outbound SA (keyed by inSPI, server's proposed)
}

// ESPProposal describes an ESP proposal.
type ESPProposal struct {
	EncAlg  uint16
	AuthAlg uint16
}

// DefaultESPProposals returns default ESP proposals.
func DefaultESPProposals() []ESPProposal {
	return []ESPProposal{
		{EncAlg: EncAlgAES_CBC, AuthAlg: HashAlgSHA1},
		{EncAlg: EncAlg3DES_CBC, AuthAlg: HashAlgSHA1},
	}
}

// QuickModeConfig holds configuration for Phase 2.
type QuickModeConfig struct {
	Conn       *net.UDPConn
	ServerAddr *net.UDPAddr
	Debug      bool

	// Phase 1 material
	InitiatorCookie [8]byte
	ResponderCookie [8]byte
	SKEYIDd         []byte
	SKEYIDa         []byte
	EncAlg          uint16
	HashAlg         uint16
	EncKey          []byte
	IV              []byte // Phase 1 IV; QM IV is derived from it

	// Transport mode endpoint IDs (required for L2TP/IPsec transport mode).
	// RFC 2409 §5.5: Quick Mode MUST include ID payloads for transport mode.
	LocalIP  net.IP
	RemoteIP net.IP

	Proposals     []ESPProposal
	IPSecLifetime int
	NATT          bool // wrap with non-ESP marker on send; unwrap on recv
}

// NewQuickModeSession creates a new Phase 2 session.
func NewQuickModeSession(cfg QuickModeConfig) (*QuickModeSession, error) {
	if len(cfg.Proposals) == 0 {
		cfg.Proposals = DefaultESPProposals()
	}

	// Generate random message ID
	var msgID [4]byte
	if _, err := rand.Read(msgID[:]); err != nil {
		return nil, fmt.Errorf("generating message ID: %w", err)
	}

	// Generate our outbound SPI (4 random bytes)
	spiBytes := make([]byte, 4)
	if _, err := rand.Read(spiBytes); err != nil {
		return nil, fmt.Errorf("generating SPI: %w", err)
	}
	outSPI := binary.BigEndian.Uint32(spiBytes)

	// Generate nonce
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generating nonce: %w", err)
	}

	// Derive QM-specific IV = hash(Phase1_IV | MessageID).
	// This is required by RFC 2409 §5.5 so each QM exchange has an independent IV.
	qmIV := deriveQMIV(cfg.HashAlg, cfg.IV, msgID[:], encBlockSize(cfg.EncAlg))

	return &QuickModeSession{
		conn:            cfg.Conn,
		serverAddr:      cfg.ServerAddr,
		debug:           cfg.Debug,
		initiatorCookie: cfg.InitiatorCookie,
		responderCookie: cfg.ResponderCookie,
		skeyidD:         cfg.SKEYIDd,
		skeyidA:         cfg.SKEYIDa,
		encAlg:          cfg.EncAlg,
		hashAlg:         cfg.HashAlg,
		encKey:          cfg.EncKey,
		iv:              qmIV,
		phase1IV:        cfg.IV,
		natt:            cfg.NATT,
		messageID:       msgID,
		outSPI:          outSPI,
		nonceI:          nonce,
		espEncAlg:       cfg.Proposals[0].EncAlg,
		espAuthAlg:      cfg.Proposals[0].AuthAlg,
		localIP:         cfg.LocalIP,
		remoteIP:        cfg.RemoteIP,
	}, nil
}

// Run executes the Quick Mode exchange and returns the ESP channel configuration.
func (s *QuickModeSession) Run() (*ESPChannelConfig, error) {
	// QM#1: Send HASH(1) + SA + Nonce + ID
	if err := s.sendQM1(); err != nil {
		return nil, fmt.Errorf("sending QM#1: %w", err)
	}

	// QM#2: Receive HASH(2) + SA + Nonce
	if err := s.recvQM2(); err != nil {
		return nil, fmt.Errorf("receiving QM2: %w", err)
	}

	// QM#3: Send HASH(3)
	if err := s.sendQM3(); err != nil {
		return nil, fmt.Errorf("sending QM#3: %w", err)
	}

	// Derive ESP keys
	if err := s.deriveKeys(); err != nil {
		return nil, fmt.Errorf("deriving Phase 2 keys: %w", err)
	}

	if s.debug {
		log.Printf("[IKE] Phase 2 established: outSPI=0x%08x inSPI=0x%08x", s.outSPI, s.inSPI)
	}

	// SPI direction: we PROPOSED outSPI in QM1 → this is our inbound SPI (server writes it).
	// Server's inSPI is server's inbound → we write it in outgoing packets.
	return &ESPChannelConfig{
		OutSPI:     s.inSPI,  // write server's inbound SPI in outgoing packets
		InSPI:      s.outSPI, // expect our proposed SPI on incoming packets
		EncAlg:     s.espEncAlg,
		AuthAlg:    s.espAuthAlg,
		OutEncKey:  s.keysOut.EncKey,
		OutAuthKey: s.keysOut.AuthKey,
		InEncKey:   s.keys.EncKey,
		InAuthKey:  s.keys.AuthKey,
	}, nil
}

// sendQM1 sends Quick Mode message 1.
func (s *QuickModeSession) sendQM1() error {
	// Build SA payload for ESP
	var espXformID uint8
	var keyLen uint16
	switch s.espEncAlg {
	case EncAlgAES_CBC:
		espXformID = ESPTransformAES
		keyLen = 128
	case EncAlg3DES_CBC:
		espXformID = ESPTransform3DES
	default:
		espXformID = ESPTransform3DES
	}
	espAuth := IPSecAuthHMACSHA1
	if s.espAuthAlg == HashAlgMD5 {
		espAuth = IPSecAuthHMACMD5
	}
	attrs := []SAAttribute{
		{Type: IPSecAttrLifeType, Value: LifeTypeSeconds, IsTV: true},
		{Type: IPSecAttrLifeDuration, Value: 3600, IsTV: true},
		{Type: IPSecAttrEncapMode, Value: EncapModeTransport, IsTV: true},
		{Type: IPSecAttrAuthAlg, Value: espAuth, IsTV: true},
	}
	if keyLen != 0 {
		attrs = append(attrs, SAAttribute{Type: IPSecAttrKeyLength, Value: keyLen, IsTV: true})
	}
	saPayload := &SAPayload{
		DOI:       1,
		Situation: 1,
		Proposals: []ProposalPayload{
			{
				Number:     1,
				ProtocolID: ProtocolIPsecESP,
				SPISize:    4,
				SPI:        make([]byte, 4),
				Transforms: []TransformPayload{
					{
						Number:      1,
						TransformID: espXformID,
						Attributes:  attrs,
					},
				},
			},
		},
	}
	binary.BigEndian.PutUint32(saPayload.Proposals[0].SPI, s.outSPI)

	noncePayload := &NoncePayload{Data: s.nonceI}

	// Transport mode requires ID payloads (RFC 2409 §5.5).
	// L2TP/IPsec always uses transport mode: IDs are the endpoint IP addresses.
	// Proto=17 (UDP), Port=1701 (L2TP) identifies the protected traffic selector.
	// RFC 3193: L2TP/IPsec transport-mode selectors use UDP/1701 with endpoint IPs.
	var idI, idR *IDPayload
	if s.localIP != nil && s.remoteIP != nil {
		idI = &IDPayload{IDType: IDTypeIPv4Addr, Proto: 17, Port: 1701, IDData: s.localIP.To4()}
		idR = &IDPayload{IDType: IDTypeIPv4Addr, Proto: 17, Port: 1701, IDData: s.remoteIP.To4()}
	}

	// NAT-OA payloads (RFC 3947 §5.2): required for transport-mode + NAT.
	var natOAI, natOAR *NATOAPayload
	if s.natt && s.localIP != nil && s.remoteIP != nil {
		natOAI = &NATOAPayload{IDType: IDTypeIPv4Addr, Data: s.localIP.To4()}
		natOAR = &NATOAPayload{IDType: IDTypeIPv4Addr, Data: s.remoteIP.To4()}
	}

	// Compute HASH(1) — server uses full payloads (with generic headers, NextPayload set).
	saRaw, _ := saPayload.Marshal()
	nonceRaw, _ := noncePayload.Marshal()
	var idIBody, idRBody, oaIBody, oaRBody []byte
	if idI != nil {
		idIBody, _ = idI.Marshal()
		idRBody, _ = idR.Marshal()
	}
	if natOAI != nil {
		oaIBody, _ = natOAI.Marshal()
		oaRBody, _ = natOAR.Marshal()
	}
	// Set NextPayload chain as it will appear on wire: SA->Nonce, Nonce->ID|0, IDi->IDr, IDr->NATOA|0, NATOAi->NATOAr, NATOAr->0.
	saBody := append([]byte{}, saRaw...)
	nonceBody := append([]byte{}, nonceRaw...)
	saBody[0] = uint8(PayloadTypeNonce)
	if idI != nil {
		nonceBody[0] = uint8(PayloadTypeID)
		idIBody = append([]byte{}, idIBody...)
		idIBody[0] = uint8(PayloadTypeID)
		idRBody = append([]byte{}, idRBody...)
		if natOAI != nil {
			idRBody[0] = uint8(PayloadTypeNATOA)
		}
	}
	if natOAI != nil {
		oaIBody = append([]byte{}, oaIBody...)
		oaIBody[0] = uint8(PayloadTypeNATOA)
	}
	hash1 := DeriveHashQM(s.hashAlg, s.skeyidA, s.messageID, saBody, nonceBody, idIBody, idRBody, oaIBody, oaRBody)
	if s.debug {
		log.Printf("[IKE] HASH(1) inputs: msgID=%x skeyidA=%x", s.messageID, s.skeyidA)
		log.Printf("[IKE]   SA body (%d):\n%s", len(saBody), hexDump(saBody))
		log.Printf("[IKE]   Nonce body (%d):\n%s", len(nonceBody), hexDump(nonceBody))
		log.Printf("[IKE]   IDi body (%d):\n%s", len(idIBody), hexDump(idIBody))
		log.Printf("[IKE]   IDr body (%d):\n%s", len(idRBody), hexDump(idRBody))
		log.Printf("[IKE]   NAT-OAi body (%d):\n%s", len(oaIBody), hexDump(oaIBody))
		log.Printf("[IKE]   NAT-OAr body (%d):\n%s", len(oaRBody), hexDump(oaRBody))
		log.Printf("[IKE]   HASH(1) = %x", hash1)
	}
	hashPayload := &HashPayload{Data: hash1}

	payloads := []Payload{hashPayload, saPayload, noncePayload}
	if idI != nil {
		payloads = append(payloads, idI, idR)
	}
	if natOAI != nil {
		payloads = append(payloads, natOAI, natOAR)
	}

	// Build encrypted packet
	pkt := &ISAKMPPacket{
		Header: ISAKMPHeader{
			InitiatorCookie: s.initiatorCookie,
			ResponderCookie: s.responderCookie,
			Version:         ISAKMPVersion,
			ExchangeType:    ExchangeQuickMode,
			Flags:           FlagEncryption,
			MessageID:       s.messageID,
		},
		Payloads: payloads,
	}

	data, err := pkt.Marshal()
	if err != nil {
		return err
	}

	// Encrypt payloads
	encrypted, err := s.encryptPayloads(data[ISAKMPHeaderSize:])
	if err != nil {
		return fmt.Errorf("encrypting QM#1: %w", err)
	}

	result := make([]byte, ISAKMPHeaderSize, ISAKMPHeaderSize+len(encrypted))
	copy(result, data[:ISAKMPHeaderSize])
	result = append(result, encrypted...)
	binary.BigEndian.PutUint32(result[24:28], uint32(len(result)))

	if s.debug {
		log.Printf("[IKE] QM#1 TX %d bytes to %s:\n%s", len(result), s.serverAddr, hexDump(result))
	}

	out := result
	if s.natt {
		out = WrapNATT(result)
	}
	if _, err := s.conn.WriteToUDP(out, s.serverAddr); err != nil {
		return fmt.Errorf("sending QM#1: %w", err)
	}

	// Update IV
	s.iv = nextIV(s.iv, encrypted, encBlockSize(s.encAlg))

	if s.debug {
		log.Printf("[IKE] QM#1 sent (%d bytes)", len(result))
	}
	return nil
}

// recvQM2 receives Quick Mode message 2.
func (s *QuickModeSession) recvQM2() error {
	buf := make([]byte, 4096)
	s.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer s.conn.SetReadDeadline(time.Time{})

	n, _, err := s.conn.ReadFromUDP(buf)
	if err != nil {
		return fmt.Errorf("reading QM#2: %w", err)
	}

	data := buf[:n]

	// Handle NAT-T
	if inner, ok := UnwrapNATT(data); ok {
		data = inner
	}

	hdr, err := UnmarshalISAKMPHeader(data)
	if err != nil {
		return err
	}

	if s.debug {
		log.Printf("[IKE] QM#2 RX %d bytes (exchange=%d flags=0x%02x msgID=%x):\n%s",
			n, hdr.ExchangeType, hdr.Flags, hdr.MessageID, hexDump(data))
	}
	if hdr.ExchangeType == 5 && hdr.Flags&FlagEncryption != 0 {
		// Decrypt informational to see notify content
		infoIV := deriveQMIV(s.hashAlg, s.phase1IV, hdr.MessageID[:], encBlockSize(s.encAlg))
		block, _ := NewCipher(s.encAlg, s.encKey)
		bs := block.BlockSize()
		enc := data[ISAKMPHeaderSize:]
		if len(enc)%bs == 0 {
			dec := make([]byte, len(enc))
			NewCBCDecrypter(block, infoIV).CryptBlocks(dec, enc)
			log.Printf("[IKE] Informational decrypted:\n%s", hexDump(dec))
			// Verify HASH(I) = prf(SKEYID_a, M-ID | N/D_body) to sanity-check SKEYID_a.
			if len(dec) >= 4 && dec[0] != 0 {
				hashLen := int(binary.BigEndian.Uint16(dec[2:4]))
				if hashLen >= 4 && hashLen <= len(dec) {
					gotHash := dec[4:hashLen]
					notify := dec[hashLen:]
					if len(notify) >= 4 {
						notifyLen := int(binary.BigEndian.Uint16(notify[2:4]))
						if notifyLen >= 4 && notifyLen <= len(notify) {
							notifyBody := notify[4:notifyLen]
							full := notify[:notifyLen]
							input1 := append(append([]byte{}, hdr.MessageID[:]...), notifyBody...)
							input2 := append(append([]byte{}, hdr.MessageID[:]...), full...)
							e1 := PRF(s.hashAlg, s.skeyidA, input1)
							e2 := PRF(s.hashAlg, s.skeyidA, input2)
							log.Printf("[IKE] HASH(I) got=%x", gotHash)
							log.Printf("[IKE] HASH(I) body-only=%x match=%v", e1, bytesEqual(gotHash, e1))
							log.Printf("[IKE] HASH(I) full=%x match=%v", e2, bytesEqual(gotHash, e2))
						}
					}
				}
			}
		}
	}
	if hdr.ExchangeType != ExchangeQuickMode {
		return fmt.Errorf("expected Quick Mode, got %d", hdr.ExchangeType)
	}

	// Decrypt
	encrypted := data[ISAKMPHeaderSize:]
	decrypted, err := s.decryptPayloads(encrypted)
	if err != nil {
		return fmt.Errorf("decrypting QM#2: %w", err)
	}

	// Parse payloads
	var saPayload *SAPayload
	var noncePayload *NoncePayload
	var hashPayload *HashPayload

	offset := 0
	nextPayload := hdr.NextPayload
	for nextPayload != uint8(PayloadTypeNone) && offset < len(decrypted) {
		if offset+4 > len(decrypted) {
			break
		}
		payloadLen := int(binary.BigEndian.Uint16(decrypted[offset+2 : offset+4]))
		if payloadLen < 4 || offset+payloadLen > len(decrypted) {
			break
		}

		payloadData := decrypted[offset : offset+payloadLen]
		payload, err := UnmarshalPayload(PayloadType(nextPayload), payloadData)
		if err != nil {
			return fmt.Errorf("parsing QM#2 payload: %w", err)
		}

		switch p := payload.(type) {
		case *SAPayload:
			saPayload = p
		case *NoncePayload:
			noncePayload = p
		case *HashPayload:
			hashPayload = p
		case *NotifyPayload:
			if p.NotifyType < 16384 { // error range
				return fmt.Errorf("QM#2: server error notify type=%d", p.NotifyType)
			}
		}

		nextPayload = payloadData[0]
		offset += payloadLen
	}

	if hashPayload == nil {
		return fmt.Errorf("QM#2: no HASH payload")
	}
	if noncePayload == nil {
		return fmt.Errorf("QM#2: no Nonce payload")
	}

	s.nonceR = noncePayload.Data

	// Extract server's SPI
	if saPayload != nil && len(saPayload.Proposals) > 0 {
		prop := saPayload.Proposals[0]
		if len(prop.SPI) >= 4 {
			s.inSPI = binary.BigEndian.Uint32(prop.SPI[:4])
		}
		if len(prop.Transforms) > 0 {
			for _, attr := range prop.Transforms[0].Attributes {
				if attr.Type == SAAttrEncAlg {
					s.espEncAlg = attr.Value
				}
				if attr.Type == SAAttrAuthAlg {
					s.espAuthAlg = attr.Value
				}
			}
		}
	}

	if s.debug {
		log.Printf("[IKE] QM#2 received: inSPI=0x%08x", s.inSPI)
	}

	return nil
}

// sendQM3 sends Quick Mode message 3 (HASH(3) only).
func (s *QuickModeSession) sendQM3() error {
	hash3 := DeriveHashQM(s.hashAlg, s.skeyidA, s.messageID)
	hashPayload := &HashPayload{Data: hash3}

	pkt := &ISAKMPPacket{
		Header: ISAKMPHeader{
			InitiatorCookie: s.initiatorCookie,
			ResponderCookie: s.responderCookie,
			Version:         ISAKMPVersion,
			ExchangeType:    ExchangeQuickMode,
			Flags:           FlagEncryption,
			MessageID:       s.messageID,
		},
		Payloads: []Payload{hashPayload},
	}

	data, err := pkt.Marshal()
	if err != nil {
		return err
	}

	encrypted, err := s.encryptPayloads(data[ISAKMPHeaderSize:])
	if err != nil {
		return fmt.Errorf("encrypting QM#3: %w", err)
	}

	result := make([]byte, ISAKMPHeaderSize, ISAKMPHeaderSize+len(encrypted))
	copy(result, data[:ISAKMPHeaderSize])
	result = append(result, encrypted...)
	binary.BigEndian.PutUint32(result[24:28], uint32(len(result)))

	out := result
	if s.natt {
		out = WrapNATT(result)
	}
	if _, err := s.conn.WriteToUDP(out, s.serverAddr); err != nil {
		return fmt.Errorf("sending QM#3: %w", err)
	}

	if s.debug {
		log.Printf("[IKE] QM#3 sent")
	}
	return nil
}

// deriveKeys derives ESP SA key material.
func (s *QuickModeSession) deriveKeys() error {
	// Inbound KEYMAT (keyed by outSPI — SPI we proposed, server writes it when sending to us).
	keysIn, err := DerivePhase2Keys(s.hashAlg, s.skeyidD, s.nonceI, s.nonceR,
		3, s.outSPI, s.espEncAlg, s.espAuthAlg)
	if err != nil {
		return err
	}
	// Outbound KEYMAT (keyed by inSPI — SPI server proposed, we write it when sending).
	keysOut, err := DerivePhase2Keys(s.hashAlg, s.skeyidD, s.nonceI, s.nonceR,
		3, s.inSPI, s.espEncAlg, s.espAuthAlg)
	if err != nil {
		return err
	}

	s.keys = keysIn
	s.keysOut = keysOut
	return nil
}

func (s *QuickModeSession) encryptPayloads(data []byte) ([]byte, error) {
	block, err := NewCipher(s.encAlg, s.encKey)
	if err != nil {
		return nil, err
	}

	bs := block.BlockSize()
	padLen := bs - (len(data) % bs)
	padded := make([]byte, len(data)+padLen)
	copy(padded, data)
	for i := len(data); i < len(padded); i++ {
		padded[i] = byte(padLen)
	}

	encrypted := make([]byte, len(padded))
	cbc := NewCBCEncrypter(block, s.iv)
	cbc.CryptBlocks(encrypted, padded)

	return encrypted, nil
}

func (s *QuickModeSession) decryptPayloads(data []byte) ([]byte, error) {
	block, err := NewCipher(s.encAlg, s.encKey)
	if err != nil {
		return nil, err
	}

	bs := block.BlockSize()
	if len(data)%bs != 0 {
		return nil, fmt.Errorf("encrypted data not multiple of block size")
	}

	decrypted := make([]byte, len(data))
	cbc := NewCBCDecrypter(block, s.iv)
	cbc.CryptBlocks(decrypted, data)

	padLen := int(decrypted[len(decrypted)-1])
	if padLen == 0 || padLen > bs {
		return nil, fmt.Errorf("invalid padding: %d", padLen)
	}

	return decrypted[:len(decrypted)-padLen], nil
}

// deriveQMIV computes the IV for a Quick Mode exchange from the Phase 1 IV and message ID.
// QM_IV = first blockSize bytes of hash(Phase1_IV | MessageID)  — RFC 2409 §5.5.
func deriveQMIV(hashAlg uint16, phase1IV, msgID []byte, blockSize int) []byte {
	input := append(phase1IV, msgID...)
	var h []byte
	switch hashAlg {
	case HashAlgMD5:
		sum := md5.Sum(input)
		h = sum[:]
	default:
		sum := sha1.Sum(input)
		h = sum[:]
	}
	if blockSize > len(h) {
		blockSize = len(h)
	}
	iv := make([]byte, blockSize)
	copy(iv, h[:blockSize])
	return iv
}

func nextIV(currentIV, encryptedData []byte, blockSize int) []byte {
	if len(encryptedData) < blockSize {
		return currentIV
	}
	iv := make([]byte, blockSize)
	copy(iv, encryptedData[len(encryptedData)-blockSize:])
	return iv
}

// ESPChannelConfig holds the configuration for an ESP channel.
type ESPChannelConfig struct {
	OutSPI     uint32 // SPI to write in outgoing ESP packets (server's inbound)
	InSPI      uint32 // SPI expected on incoming ESP packets (our inbound)
	EncAlg     uint16
	AuthAlg    uint16
	OutEncKey  []byte
	OutAuthKey []byte
	InEncKey   []byte
	InAuthKey  []byte
}
