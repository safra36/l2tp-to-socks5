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
	keys *Phase2KeyMaterial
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

	return &ESPChannelConfig{
		OutSPI:   s.outSPI,
		InSPI:    s.inSPI,
		EncAlg:   s.espEncAlg,
		AuthAlg:  s.espAuthAlg,
		EncKey:   s.keys.EncKey,
		AuthKey:  s.keys.AuthKey,
	}, nil
}

// sendQM1 sends Quick Mode message 1.
func (s *QuickModeSession) sendQM1() error {
	// Build SA payload for ESP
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
						TransformID: 3, // ESP
						Attributes: []SAAttribute{
							{Type: SAAttrEncAlg, Value: s.espEncAlg, IsTV: true},
							{Type: SAAttrAuthAlg, Value: s.espAuthAlg, IsTV: true},
							{Type: SAAttrLifeType, Value: LifeTypeSeconds, IsTV: true},
							{Type: SAAttrLifeDuration, Value: 3600, IsTV: true},
						},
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
	var idI, idR *IDPayload
	if s.localIP != nil && s.remoteIP != nil {
		idI = &IDPayload{IDType: IDTypeIPv4Addr, Proto: 17, Port: 1701, IDData: s.localIP.To4()}
		idR = &IDPayload{IDType: IDTypeIPv4Addr, Proto: 17, Port: 1701, IDData: s.remoteIP.To4()}
	}

	// Compute HASH(1)
	saBody, _ := saPayload.Marshal()
	nonceBody, _ := noncePayload.Marshal()
	var idIBody, idRBody []byte
	if idI != nil {
		idIBody, _ = idI.Marshal()
		idRBody, _ = idR.Marshal()
	}
	hash1 := DeriveHashQM(s.hashAlg, s.skeyidA, s.messageID, saBody, nonceBody, idIBody, idRBody)
	hashPayload := &HashPayload{Data: hash1}

	payloads := []Payload{hashPayload, saPayload, noncePayload}
	if idI != nil {
		payloads = append(payloads, idI, idR)
	}

	// Build encrypted packet
	pkt := &ISAKMPPacket{
		Header: ISAKMPHeader{
			InitiatorCookie: s.initiatorCookie,
			ResponderCookie: s.responderCookie,
			Version:         ISAKMPVersion,
			ExchangeType:    ExchangeQuickMode,
			Flags:           FlagEncryption,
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

	if _, err := s.conn.WriteToUDP(result, s.serverAddr); err != nil {
		return fmt.Errorf("sending QM#1: %w", err)
	}

	// Update IV
	s.iv = nextIV(s.iv, encrypted, encBlockSize(s.espEncAlg))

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

	if _, err := s.conn.WriteToUDP(result, s.serverAddr); err != nil {
		return fmt.Errorf("sending QM#3: %w", err)
	}

	if s.debug {
		log.Printf("[IKE] QM#3 sent")
	}
	return nil
}

// deriveKeys derives ESP SA key material.
func (s *QuickModeSession) deriveKeys() error {
	keys, err := DerivePhase2Keys(
		s.hashAlg,
		s.skeyidD,
		s.nonceI,
		s.nonceR,
		3, // ESP protocol
		s.outSPI,
		s.espEncAlg,
		s.espAuthAlg,
	)
	if err != nil {
		return err
	}

	s.keys = keys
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
	OutSPI  uint32
	InSPI   uint32
	EncAlg  uint16
	AuthAlg uint16
	EncKey  []byte
	AuthKey []byte
}
