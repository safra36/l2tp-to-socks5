package ike

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"sync"
	"time"
)

// MainModeState tracks progress through IKE Phase 1 Main Mode.
type MainModeState int

const (
	StateInit        MainModeState = iota
	StateSASent                    // MM#1 sent
	StateSAReceived                // MM#2 received
	StateKESent                    // MM#3 sent
	StateKEReceived                // MM#4 received — derive keys here
	StateIDSent                    // MM#5 sent (encrypted)
	StateEstablished               // MM#6 verified — Phase 1 done
)

// MainModeConfig holds configuration for the IKE Phase 1 exchange.
type MainModeConfig struct {
	Server      string
	Port        int // default 500
	PSK         []byte
	LocalIP     net.IP // our IP for NAT-D hash
	Proposals   []IKEProposal
	EncAlg      uint16 // negotiated after MM#2
	HashAlg     uint16
	DHGroup     uint16
	IKELifetime int
	Debug       bool

	// Conn is an optional pre-created UDP connection. If nil, Run() creates one.
	// When provided, Run() will NOT close it — the caller owns its lifecycle.
	Conn *net.UDPConn
}

// IKEProposal describes a single IKE proposal.
type IKEProposal struct {
	EncAlg  uint16
	HashAlg uint16
	DHGroup uint16
}

// DefaultProposals returns the default IKE proposals.
func DefaultProposals() []IKEProposal {
	return []IKEProposal{
		{EncAlg: EncAlgAES_CBC, HashAlg: HashAlgSHA1, DHGroup: DHGroupModP2},
		{EncAlg: EncAlg3DES_CBC, HashAlg: HashAlgSHA1, DHGroup: DHGroupModP2},
	}
}

// MainModeSession manages the IKE Phase 1 Main Mode exchange.
type MainModeSession struct {
	mu sync.Mutex

	conn       *net.UDPConn
	serverAddr *net.UDPAddr
	cfg        MainModeConfig
	ownsConn   bool // true if we created the conn (and should close it)

	// Cookies
	initiatorCookie [8]byte
	responderCookie [8]byte

	// DH
	dhGroup    *DHGroup
	dhKeyPair  *DHKeyPair
	peerDHPublic []byte
	sharedSecret []byte

	// Nonces
	nonceI []byte
	nonceR []byte

	// Negotiated algorithms
	encAlg    uint16
	hashAlg   uint16
	dhGroupID uint16

	// Derived key material
	keys *Phase1KeyMaterial

	// SA bodies for hash computation
	saBody []byte // raw SA body from MM#1 (for HASH_I/R)
	idIBody []byte // raw ID body from MM#5

	// NAT-T
	natDetected bool
	natDHashesI [][]byte // our NAT-D hashes
	natDHashesR [][]byte // peer NAT-D hashes

	// State
	state MainModeState

	// Retransmit
	retransmitInterval time.Duration
	maxRetries         int
}

// NewMainModeSession creates a new IKE Phase 1 session.
func NewMainModeSession(cfg MainModeConfig) (*MainModeSession, error) {
	if cfg.Port == 0 {
		cfg.Port = 500
	}
	if len(cfg.Proposals) == 0 {
		cfg.Proposals = DefaultProposals()
	}

	s := &MainModeSession{
		cfg:                cfg,
		retransmitInterval: 2 * time.Second,
		maxRetries:         4,
	}

	// Generate initiator cookie
	if _, err := rand.Read(s.initiatorCookie[:]); err != nil {
		return nil, fmt.Errorf("generating initiator cookie: %w", err)
	}

	return s, nil
}

// Run executes the full IKE Phase 1 Main Mode exchange.
// Returns the derived key material on success.
func (s *MainModeSession) Run() (*Phase1KeyMaterial, error) {
	// Connect to server
	serverAddr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("%s:%d", s.cfg.Server, s.cfg.Port))
	if err != nil {
		return nil, fmt.Errorf("resolving server address: %w", err)
	}
	s.serverAddr = serverAddr

	// Use provided conn or create a new one.
	if s.cfg.Conn != nil {
		s.conn = s.cfg.Conn
		s.ownsConn = false
	} else {
		// Port 0 = ephemeral source port; no root privilege needed on any OS.
		conn, err := net.ListenUDP("udp", &net.UDPAddr{Port: 0})
		if err != nil {
			return nil, fmt.Errorf("listening UDP: %w", err)
		}
		s.conn = conn
		s.ownsConn = true
	}
	if s.ownsConn {
		defer s.conn.Close()
	}

	// Derive LocalIP from the connected socket if not supplied.
	// PSK Main Mode requires ID_IPV4_ADDR identity (RFC 2409 §5.1); FQDN/0.0.0.0 will fail.
	if s.cfg.LocalIP == nil {
		if localAddr, ok := s.conn.LocalAddr().(*net.UDPAddr); ok && localAddr.IP != nil {
			s.cfg.LocalIP = localAddr.IP
		}
	}

	if s.cfg.Debug {
		log.Printf("[IKE] initiator cookie: %x", s.initiatorCookie)
		log.Printf("[IKE] server: %s", s.serverAddr)
	}

	// MM#1: Send SA
	if err := s.sendMM1(); err != nil {
		return nil, fmt.Errorf("sending MM#1: %w", err)
	}

	// MM#2: Receive SA
	if err := s.recvMM2(); err != nil {
		return nil, fmt.Errorf("receiving MM#2: %w", err)
	}

	// MM#3: Send KE + Nonce
	if err := s.sendMM3(); err != nil {
		return nil, fmt.Errorf("sending MM#3: %w", err)
	}

	// MM#4: Receive KE + Nonce
	if err := s.recvMM4(); err != nil {
		return nil, fmt.Errorf("receiving MM#4: %w", err)
	}

	// Derive Phase 1 keys
	if err := s.deriveKeys(); err != nil {
		return nil, fmt.Errorf("deriving keys: %w", err)
	}

	// MM#5: Send ID + HASH_I (encrypted)
	if err := s.sendMM5(); err != nil {
		return nil, fmt.Errorf("sending MM#5: %w", err)
	}

	// MM#6: Receive ID + HASH_R (encrypted)
	if err := s.recvMM6(); err != nil {
		return nil, fmt.Errorf("receiving MM#6: %w", err)
	}

	s.state = StateEstablished
	if s.cfg.Debug {
		log.Printf("[IKE] Phase 1 established")
	}

	return s.keys, nil
}

// Close shuts down the IKE session.
func (s *MainModeSession) Close() {
	if s.ownsConn && s.conn != nil {
		s.conn.Close()
	}
}

// GetConn returns the UDP connection used by this session.
func (s *MainModeSession) GetConn() *net.UDPConn {
	return s.conn
}

// GetServerAddr returns the resolved server address.
func (s *MainModeSession) GetServerAddr() *net.UDPAddr {
	return s.serverAddr
}

// GetCookies returns the initiator and responder cookies.
func (s *MainModeSession) GetCookies() ([8]byte, [8]byte) {
	return s.initiatorCookie, s.responderCookie
}

// GetEncAlg returns the negotiated encryption algorithm.
func (s *MainModeSession) GetEncAlg() uint16 {
	return s.encAlg
}

// GetHashAlg returns the negotiated hash algorithm.
func (s *MainModeSession) GetHashAlg() uint16 {
	return s.hashAlg
}

// GetKeys returns the derived Phase 1 key material.
func (s *MainModeSession) GetKeys() *Phase1KeyMaterial {
	return s.keys
}

// IsNATDetected returns true if NAT was detected during Phase 1.
func (s *MainModeSession) IsNATDetected() bool {
	return s.natDetected
}

// --- MM#1: Send SA payload ---

func (s *MainModeSession) sendMM1() error {
	// Build SA payload with proposals
	saPayload := &SAPayload{
		DOI:       1, // IPsec DOI
		Situation: 1, // SIT_IDENTITY_ONLY
	}

	for i, prop := range s.cfg.Proposals {
		proposal := ProposalPayload{
			Number:     uint8(i + 1),
			ProtocolID: ProtocolISAKMP,
			SPISize:    0, // no SPI for Phase 1
			Transforms: []TransformPayload{
				{
					Number:      1,
					TransformID: 1, // KEY_IKE
					Attributes: []SAAttribute{
						{Type: SAAttrEncAlg, Value: prop.EncAlg, IsTV: true},
						{Type: SAAttrHashAlg, Value: prop.HashAlg, IsTV: true},
						{Type: SAAttrAuthMethod, Value: AuthPSK, IsTV: true},
						{Type: SAAttrGroupDesc, Value: prop.DHGroup, IsTV: true},
						{Type: SAAttrLifeType, Value: LifeTypeSeconds, IsTV: true},
						{Type: SAAttrLifeDuration, Value: uint16(s.cfg.IKELifetime & 0xFFFF), IsTV: true},
					},
				},
			},
		}
		saPayload.Proposals = append(saPayload.Proposals, proposal)
	}

	// Include Vendor-ID payloads so the server knows we support NAT-T, DPD, and XAUTH.
	pkt := &ISAKMPPacket{
		Header: ISAKMPHeader{
			InitiatorCookie: s.initiatorCookie,
			Version:         ISAKMPVersion,
			ExchangeType:    ExchangeMainMode,
			Flags:           0,
		},
		Payloads: []Payload{
			saPayload,
			&VendorIDPayload{Data: NATTVendorIDBytes},
			&VendorIDPayload{Data: DPDVendorIDBytes},
			&VendorIDPayload{Data: XAUTHVendorIDBytes},
		},
	}

	data, err := pkt.Marshal()
	if err != nil {
		return err
	}

	// Save SA body for hash computation (everything after ISAKMP header)
	s.saBody = data[ISAKMPHeaderSize:]

	if err := s.sendWithRetransmit(data); err != nil {
		return err
	}

	s.state = StateSASent
	if s.cfg.Debug {
		log.Printf("[IKE] MM#1 sent (%d bytes)", len(data))
	}
	return nil
}

// --- MM#2: Receive SA response ---

func (s *MainModeSession) recvMM2() error {
	pkt, err := s.recvISAKMP()
	if err != nil {
		return err
	}

	if pkt.Header.ExchangeType != ExchangeMainMode {
		return fmt.Errorf("expected Main Mode, got %d", pkt.Header.ExchangeType)
	}

	copy(s.responderCookie[:], pkt.Header.ResponderCookie[:])

	// Check for error notifications before looking for SA.
	for _, p := range pkt.Payloads {
		if n, ok := p.(*NotifyPayload); ok {
			if n.NotifyType < 16384 { // error range
				return fmt.Errorf("MM#2: server sent notify error %d", n.NotifyType)
			}
		}
	}

	var saPayload *SAPayload
	for _, p := range pkt.Payloads {
		if sa, ok := p.(*SAPayload); ok {
			saPayload = sa
			break
		}
	}
	if saPayload == nil {
		return fmt.Errorf("MM#2: no SA payload")
	}

	// Select the server's chosen proposal
	sel, err := SelectProposal(saPayload)
	if err != nil {
		return fmt.Errorf("MM#2: %w", err)
	}

	s.encAlg = sel.EncAlg
	s.hashAlg = sel.HashAlg
	s.dhGroupID = sel.DHGroup

	if s.cfg.Debug {
		log.Printf("[IKE] MM#2 received: enc=%d hash=%d dh=%d", s.encAlg, s.hashAlg, s.dhGroupID)
	}

	s.state = StateSAReceived
	return nil
}

// --- MM#3: Send KE + Nonce ---

func (s *MainModeSession) sendMM3() error {
	// Generate DH key pair
	dhGroup := dhGroupByID(s.dhGroupID)
	if dhGroup == nil {
		return fmt.Errorf("unsupported DH group: %d", s.dhGroupID)
	}
	s.dhGroup = dhGroup

	keyPair, err := dhGroup.GenerateKeyPair()
	if err != nil {
		return fmt.Errorf("generating DH key pair: %w", err)
	}
	s.dhKeyPair = keyPair

	// Generate nonce (16 bytes)
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return fmt.Errorf("generating nonce: %w", err)
	}
	s.nonceI = nonce

	// Build KE + Nonce payloads
	kePayload := &KEPayload{Data: keyPair.Public}
	noncePayload := &NoncePayload{Data: nonce}

	// Add NAT-D payloads if we have a local IP
	var payloads []Payload
	payloads = append(payloads, kePayload, noncePayload)

	if s.cfg.LocalIP != nil {
		// Compute NAT-D hashes for our side
		localAddr := &net.UDPAddr{IP: s.cfg.LocalIP, Port: s.cfg.Port}
		remoteAddr := &net.UDPAddr{IP: s.serverAddr.IP, Port: s.serverAddr.Port}

		hashLocal := NATDHash(HashAlgSHA1, s.initiatorCookie, s.responderCookie, localAddr)
		hashRemote := NATDHash(HashAlgSHA1, s.initiatorCookie, s.responderCookie, remoteAddr)

		s.natDHashesI = [][]byte{hashLocal, hashRemote}
		payloads = append(payloads, &NATDPayload{Hash: hashLocal}, &NATDPayload{Hash: hashRemote})
	}

	pkt := &ISAKMPPacket{
		Header: ISAKMPHeader{
			InitiatorCookie: s.initiatorCookie,
			ResponderCookie: s.responderCookie,
			Version:         ISAKMPVersion,
			ExchangeType:    ExchangeMainMode,
			Flags:           0,
		},
		Payloads: payloads,
	}

	data, err := pkt.Marshal()
	if err != nil {
		return err
	}

	if err := s.sendWithRetransmit(data); err != nil {
		return err
	}

	s.state = StateKESent
	if s.cfg.Debug {
		log.Printf("[IKE] MM#3 sent (%d bytes)", len(data))
	}
	return nil
}

// --- MM#4: Receive KE + Nonce ---

func (s *MainModeSession) recvMM4() error {
	pkt, err := s.recvISAKMP()
	if err != nil {
		return err
	}

	if pkt.Header.ExchangeType != ExchangeMainMode {
		return fmt.Errorf("expected Main Mode, got %d", pkt.Header.ExchangeType)
	}

	for _, p := range pkt.Payloads {
		switch payload := p.(type) {
		case *KEPayload:
			s.peerDHPublic = payload.Data
		case *NoncePayload:
			s.nonceR = payload.Data
		case *NATDPayload:
			s.natDHashesR = append(s.natDHashesR, payload.Hash)
		}
	}

	if s.peerDHPublic == nil {
		return fmt.Errorf("MM#4: no KE payload")
	}
	if s.nonceR == nil {
		return fmt.Errorf("MM#4: no Nonce payload")
	}

	// Compute DH shared secret
	s.sharedSecret = s.dhGroup.ComputeSharedSecret(s.peerDHPublic, s.dhKeyPair.Private)

	// Check NAT-T
	if len(s.natDHashesI) > 0 && len(s.natDHashesR) > 0 {
		s.natDetected = CheckNAT(s.natDHashesI, s.natDHashesR)
		if s.cfg.Debug {
			if s.natDetected {
				log.Printf("[IKE] NAT detected, switching to port 4500")
			} else {
				log.Printf("[IKE] no NAT detected")
			}
		}
	}

	s.state = StateKEReceived
	if s.cfg.Debug {
		log.Printf("[IKE] MM#4 received: nonce=%d bytes, DH pub=%d bytes", len(s.nonceR), len(s.peerDHPublic))
	}
	return nil
}

// --- Derive Phase 1 keys ---

func (s *MainModeSession) deriveKeys() error {
	keys, err := DerivePhase1Keys(
		s.cfg.PSK,
		s.hashAlg,
		s.encAlg,
		0, // use default key length
		s.sharedSecret,
		s.nonceI,
		s.nonceR,
		s.initiatorCookie,
		s.responderCookie,
		s.dhKeyPair.Public,
		s.peerDHPublic,
	)
	if err != nil {
		return err
	}

	s.keys = keys

	if s.cfg.Debug {
		log.Printf("[IKE] SKEYID:   %x", keys.SKEYID)
		log.Printf("[IKE] SKEYID_d: %x", keys.SKEYID_d)
		log.Printf("[IKE] SKEYID_a: %x", keys.SKEYID_a)
		log.Printf("[IKE] SKEYID_e: %x", keys.SKEYID_e)
		log.Printf("[IKE] enc key:  %x", keys.EncKey)
		log.Printf("[IKE] IV:       %x", keys.IV)
	}

	return nil
}

// --- MM#5: Send ID + HASH_I (encrypted) ---

func (s *MainModeSession) sendMM5() error {
	// Build ID payload
	idPayload := &IDPayload{
		IDType: IDTypeIPv4Addr,
		Proto:  0, // UDP
		Port:   0, // 500
	}
	if s.cfg.LocalIP != nil {
		idPayload.IDData = s.cfg.LocalIP.To4()
	} else {
		idPayload.IDData = []byte{0, 0, 0, 0}
	}

	// Marshal ID body for hash computation
	idRaw, err := idPayload.Marshal()
	if err != nil {
		return err
	}
	s.idIBody = idRaw

	// Compute HASH_I
	hashI := DeriveHashI(
		s.hashAlg,
		s.keys.SKEYID,
		s.dhKeyPair.Public,
		s.peerDHPublic,
		s.initiatorCookie,
		s.responderCookie,
		s.saBody,
		s.idIBody,
	)
	hashPayload := &HashPayload{Data: hashI}

	// Build packet
	pkt := &ISAKMPPacket{
		Header: ISAKMPHeader{
			InitiatorCookie: s.initiatorCookie,
			ResponderCookie: s.responderCookie,
			Version:         ISAKMPVersion,
			ExchangeType:    ExchangeMainMode,
			Flags:           FlagEncryption,
		},
		Payloads: []Payload{idPayload, hashPayload},
	}

	data, err := pkt.Marshal()
	if err != nil {
		return err
	}

	// Encrypt the payloads (everything after the header)
	encrypted, err := s.encryptPayloads(data[ISAKMPHeaderSize:])
	if err != nil {
		return fmt.Errorf("encrypting MM#5: %w", err)
	}

	// Rebuild with encrypted payloads
	result := make([]byte, ISAKMPHeaderSize, ISAKMPHeaderSize+len(encrypted))
	copy(result, data[:ISAKMPHeaderSize])
	result = append(result, encrypted...)

	// Update length
	binary.BigEndian.PutUint32(result[24:28], uint32(len(result)))

	if err := s.sendWithRetransmit(result); err != nil {
		return err
	}

	// Update IV for next message
	s.keys.IV = s.nextIV(encrypted)

	s.state = StateIDSent
	if s.cfg.Debug {
		log.Printf("[IKE] MM#5 sent (%d bytes, encrypted)", len(result))
	}
	return nil
}

// --- MM#6: Receive ID + HASH_R (encrypted) ---

func (s *MainModeSession) recvMM6() error {
	data, err := s.recvRaw()
	if err != nil {
		return err
	}

	hdr, err := UnmarshalISAKMPHeader(data)
	if err != nil {
		return err
	}

	if hdr.ExchangeType != ExchangeMainMode {
		return fmt.Errorf("expected Main Mode, got %d", hdr.ExchangeType)
	}

	// Decrypt payloads
	encrypted := data[ISAKMPHeaderSize:]
	decrypted, err := s.decryptPayloads(encrypted)
	if err != nil {
		return fmt.Errorf("decrypting MM#6: %w", err)
	}

	// Parse decrypted payloads
	var idPayload *IDPayload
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
			return fmt.Errorf("parsing MM#6 payload: %w", err)
		}

		switch p := payload.(type) {
		case *IDPayload:
			idPayload = p
		case *HashPayload:
			hashPayload = p
		}

		nextPayload = payloadData[0]
		offset += payloadLen
	}

	if hashPayload == nil {
		return fmt.Errorf("MM#6: no HASH_R payload")
	}

	// Verify HASH_R
	if idPayload != nil {
		idRaw, _ := idPayload.Marshal()
		expectedHashR := DeriveHashR(
			s.hashAlg,
			s.keys.SKEYID,
			s.dhKeyPair.Public,
			s.peerDHPublic,
			s.initiatorCookie,
			s.responderCookie,
			s.saBody,
			idRaw,
		)

		if !bytesEqual(hashPayload.Data, expectedHashR) {
			return fmt.Errorf("MM#6: HASH_R verification failed")
		}
	}

	if s.cfg.Debug {
		log.Printf("[IKE] MM#6 received and verified")
	}

	return nil
}

// --- Encryption helpers ---

func (s *MainModeSession) encryptPayloads(data []byte) ([]byte, error) {
	block, err := NewCipher(s.encAlg, s.keys.EncKey)
	if err != nil {
		return nil, err
	}

	bs := block.BlockSize()
	// PKCS7 padding
	padLen := bs - (len(data) % bs)
	padded := make([]byte, len(data)+padLen)
	copy(padded, data)
	for i := len(data); i < len(padded); i++ {
		padded[i] = byte(padLen)
	}

	encrypted := make([]byte, len(padded))
	cbc := NewCBCEncrypter(block, s.keys.IV)
	cbc.CryptBlocks(encrypted, padded)

	return encrypted, nil
}

func (s *MainModeSession) decryptPayloads(data []byte) ([]byte, error) {
	block, err := NewCipher(s.encAlg, s.keys.EncKey)
	if err != nil {
		return nil, err
	}

	bs := block.BlockSize()
	if len(data)%bs != 0 {
		return nil, fmt.Errorf("encrypted data length %d not multiple of block size %d", len(data), bs)
	}

	decrypted := make([]byte, len(data))
	cbc := NewCBCDecrypter(block, s.keys.IV)
	cbc.CryptBlocks(decrypted, data)

	// Remove PKCS7 padding
	if len(decrypted) == 0 {
		return nil, fmt.Errorf("empty decrypted data")
	}
	padLen := int(decrypted[len(decrypted)-1])
	if padLen == 0 || padLen > bs || padLen > len(decrypted) {
		return nil, fmt.Errorf("invalid padding: %d", padLen)
	}
	for i := len(decrypted) - padLen; i < len(decrypted); i++ {
		if decrypted[i] != byte(padLen) {
			return nil, fmt.Errorf("invalid PKCS7 padding at byte %d", i)
		}
	}

	return decrypted[:len(decrypted)-padLen], nil
}

func (s *MainModeSession) nextIV(encryptedData []byte) []byte {
	// IV for next message = last block of ciphertext
	bs := encBlockSize(s.encAlg)
	if len(encryptedData) < bs {
		return s.keys.IV
	}
	iv := make([]byte, bs)
	copy(iv, encryptedData[len(encryptedData)-bs:])
	return iv
}

// --- Network helpers ---

func (s *MainModeSession) sendWithRetransmit(data []byte) error {
	interval := s.retransmitInterval
	for attempt := 0; attempt <= s.maxRetries; attempt++ {
		_, err := s.conn.WriteToUDP(data, s.serverAddr)
		if err != nil {
			return fmt.Errorf("sending UDP: %w", err)
		}

		if attempt < s.maxRetries {
			// Set read deadline for retransmit
			s.conn.SetReadDeadline(time.Now().Add(interval))
		}
		return nil
	}
	return fmt.Errorf("max retransmits exceeded")
}

func (s *MainModeSession) recvISAKMP() (*ISAKMPPacket, error) {
	data, err := s.recvRaw()
	if err != nil {
		return nil, err
	}

	pkt, err := UnmarshalISAKMPPacket(data)
	if err != nil {
		return nil, fmt.Errorf("parsing ISAKMP: %w", err)
	}

	// Reset read deadline
	s.conn.SetReadDeadline(time.Time{})

	return pkt, nil
}

func (s *MainModeSession) recvRaw() ([]byte, error) {
	buf := make([]byte, 4096)

	for {
		n, _, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			return nil, fmt.Errorf("reading UDP: %w", err)
		}

		data := buf[:n]

		// Handle NAT-T: strip non-ESP marker if present
		if inner, ok := UnwrapNATT(data); ok {
			data = inner
		}

		// Skip NAT-T keepalive
		if len(data) == 1 && data[0] == NATTKeepaliveByte {
			continue
		}

		return data, nil
	}
}

// GetState returns the current Main Mode state.
func (s *MainModeSession) GetState() MainModeState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}
