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

	// XAuth credentials (optional; if set, XAuth exchange is performed after Phase 1)
	Username string
	Password string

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
	floated     bool // true once we switched to UDP/4500 + non-ESP marker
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

	// RFC 3947: if NAT detected, float to UDP/4500 with non-ESP marker for all subsequent IKE.
	if s.natDetected {
		if err := s.floatToNATT(); err != nil {
			return nil, fmt.Errorf("floating to NAT-T: %w", err)
		}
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

	// No XAuth. This is PSK L2TP/IPsec (same as the Windows client): the IKE SA is
	// authenticated by the pre-shared key, and Username/Password are for L2TP/PPP, not
	// IKE XAuth. XAuth is server-initiated; this server signals none (it sends DPD, not
	// a CFG_REQUEST, after Phase 1). Blocking ~10s on a CFG_REQUEST that never arrives
	// only stalls us and leaves that DPD unacked — go straight to Quick Mode like Windows.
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
			&VendorIDPayload{Data: MSNTVendorIDBytes},
			&VendorIDPayload{Data: NATTVendorIDBytes},
			&VendorIDPayload{Data: DPDVendorIDBytes},
			&VendorIDPayload{Data: XAUTHVendorIDBytes},
		},
	}

	data, err := pkt.Marshal()
	if err != nil {
		return err
	}

	// SAi_b per RFC 2409 §5: SA payload body only (DOI+Situation+proposals), without
	// the 4-byte generic payload header and excluding subsequent Vendor IDs.
	saRaw, err := saPayload.Marshal()
	if err != nil {
		return err
	}
	s.saBody = saRaw[4:]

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
		localAddr := &net.UDPAddr{IP: s.cfg.LocalIP, Port: s.cfg.Port}
		remoteAddr := &net.UDPAddr{IP: s.serverAddr.IP, Port: s.serverAddr.Port}

		hashLocal := NATDHash(s.hashAlg, s.initiatorCookie, s.responderCookie, localAddr)
		hashRemote := NATDHash(s.hashAlg, s.initiatorCookie, s.responderCookie, remoteAddr)

		// RFC 3947 §3.2: destination (remote) first, then source (local).
		s.natDHashesI = [][]byte{hashRemote, hashLocal}
		payloads = append(payloads, &NATDPayload{Hash: hashRemote}, &NATDPayload{Hash: hashLocal})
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
		log.Printf("[IKE] g^xy (DH shared secret, first 20 bytes): %x...", s.sharedSecret[:20])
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
	s.idIBody = idRaw[4:]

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

	// INITIAL_CONTACT tells the server to delete any existing SAs for this peer,
	// ensuring stale sessions from prior connections don't block L2TP establishment.
	// RFC 2407 §4.6.3.3: for an ISAKMP-protocol notify the SPI is the 16-byte cookie
	// pair (CKY-I | CKY-R). With SPISize 0 many servers can't tell which peer's SAs to
	// clear and ignore it, so stale SAs from our reconnect loop linger.
	icSPI := make([]byte, 16)
	copy(icSPI[:8], s.initiatorCookie[:])
	copy(icSPI[8:], s.responderCookie[:])
	initialContact := &NotifyPayload{
		DOI:        1,
		ProtocolID: ProtocolISAKMP,
		SPISize:    16,
		NotifyType: NotifyInitialContact,
		SPI:        icSPI,
	}

	// Build packet
	pkt := &ISAKMPPacket{
		Header: ISAKMPHeader{
			InitiatorCookie: s.initiatorCookie,
			ResponderCookie: s.responderCookie,
			Version:         ISAKMPVersion,
			ExchangeType:    ExchangeMainMode,
			Flags:           FlagEncryption,
		},
		Payloads: []Payload{idPayload, hashPayload, initialContact},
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

	// Update IV to last block of MM#6 ciphertext (used as base for Quick Mode IV derivation)
	s.keys.IV = s.nextIV(encrypted)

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
		idRBody := idRaw[4:]
		expectedHashR := DeriveHashR(
			s.hashAlg,
			s.keys.SKEYID,
			s.dhKeyPair.Public,
			s.peerDHPublic,
			s.initiatorCookie,
			s.responderCookie,
			s.saBody,
			idRBody,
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

// --- XAuth exchange (Cisco draft-beaulieu-ike-xauth-02) ---

// runXAuth handles the XAuth challenge-response after Phase 1:
//   server → CFG_REQUEST (XAUTH_USER_NAME + XAUTH_USER_PASSWORD attrs)
//   client → CFG_REPLY   (credentials)
//   server → CFG_SET     (XAUTH_STATUS = 1)
//   client → CFG_ACK
func (s *MainModeSession) runXAuth() error {
	deadline := time.Now().Add(10 * time.Second)
	s.conn.SetReadDeadline(deadline)
	defer s.conn.SetReadDeadline(time.Time{})

	block, err := NewCipher(s.encAlg, s.keys.EncKey)
	if err != nil {
		return err
	}

	var msgID [4]byte
	var iv []byte
	var cfgType uint8
	var xauthIdentifier uint16

	for {
		s.conn.SetReadDeadline(deadline)
		raw, err := s.recvRaw()
		if err != nil {
			// timeout = server doesn't require XAuth
			if s.cfg.Debug {
				log.Printf("[XAUTH] no CFG_REQUEST (timeout or error: %v), skipping XAuth", err)
			}
			return nil
		}
		if len(raw) < ISAKMPHeaderSize {
			continue
		}

		reqHdr, err := UnmarshalISAKMPHeader(raw)
		if err != nil {
			continue
		}

		// Drop strays from other sessions sharing :4500 (cookies don't match ours).
		if reqHdr.InitiatorCookie != s.initiatorCookie || reqHdr.ResponderCookie != s.responderCookie {
			if s.cfg.Debug {
				log.Printf("[XAUTH] dropping stray packet (cookie mismatch): I=%x R=%x", reqHdr.InitiatorCookie, reqHdr.ResponderCookie)
			}
			continue
		}

		// XAUTH CFG_REQUEST is delivered via Informational exchange (Cisco draft-beaulieu-ike-xauth-02).
		// DPD R_U_THERE is also Informational — distinguish by decrypting and checking for ModeCfg payload.
		msgID = reqHdr.MessageID

		// Derive per-message IV
		iv = deriveQMIV(s.hashAlg, s.keys.IV, msgID[:], encBlockSize(s.encAlg))

		enc := raw[ISAKMPHeaderSize:]
		if len(enc) == 0 || len(enc)%block.BlockSize() != 0 {
			continue
		}
		decrypted := make([]byte, len(enc))
		NewCBCDecrypter(block, iv).CryptBlocks(decrypted, enc)

		if s.cfg.Debug {
			log.Printf("[XAUTH] request decrypted (%d bytes): %x", len(decrypted), decrypted)
		}

		// Parse payloads looking for Mode-Config
		curType := reqHdr.NextPayload
		offset := 0
		for offset+4 <= len(decrypted) && curType != 0 {
			nextPT := decrypted[offset]
			payloadLen := int(binary.BigEndian.Uint16(decrypted[offset+2 : offset+4]))
			if payloadLen < 4 || offset+payloadLen > len(decrypted) {
				break
			}
			if PayloadType(curType) == PayloadTypeModeCfg && payloadLen >= 8 {
				cfgType = decrypted[offset+4]
				xauthIdentifier = binary.BigEndian.Uint16(decrypted[offset+6 : offset+8])
				if s.cfg.Debug {
					log.Printf("[XAUTH] CFG payload: type=%d identifier=%d", cfgType, xauthIdentifier)
				}
			}
			curType = nextPT
			offset += payloadLen
		}

		if cfgType != ModeCfgRequest {
			if s.cfg.Debug {
				log.Printf("[XAUTH] non-CFG_REQUEST (cfgType=%d, exchange=%d) — likely DPD R_U_THERE, continuing wait", cfgType, reqHdr.ExchangeType)
			}
			cfgType = 0
			continue
		}
		if s.cfg.Debug {
			log.Printf("[XAUTH] CFG_REQUEST received (msgID=%x identifier=%d)", msgID, xauthIdentifier)
		}
		break
	}

	// Build CFG_REPLY with credentials
	replyAttrs := buildXAUTHCredAttrs([]byte(s.cfg.Username), []byte(s.cfg.Password))
	cfgReplyBody := buildCFGPayload(ModeCfgReply, xauthIdentifier, replyAttrs)

	// HASH = prf(SKEYID_a, msgID | cfgPayload)
	hashVal := PRF(s.hashAlg, s.keys.SKEYID_a, append(msgID[:], cfgReplyBody...))

	// Build plaintext: HASH | CFG_REPLY
	hashPT := buildHashPayload(uint8(PayloadTypeModeCfg), hashVal)
	cfgReplyBody[0] = 0 // nextPT = none
	plain := append(hashPT, cfgReplyBody...)

	// Encrypt reply with same IV (we derived iv from the request msgID)
	encReply, err := s.encryptWithIV(plain, iv)
	if err != nil {
		return fmt.Errorf("XAUTH reply encrypt: %w", err)
	}

	replyPkt := s.buildInfoPkt(msgID, uint8(PayloadTypeHash), encReply)
	if err := s.sendRaw(replyPkt); err != nil {
		return fmt.Errorf("XAUTH reply send: %w", err)
	}
	if s.cfg.Debug {
		log.Printf("[XAUTH] sent CFG_REPLY with credentials")
	}

	// Update IV: last block of our ciphertext
	iv = s.nextIV(encReply)

	// Receive XAUTH status (CFG_SET with XAUTH_STATUS) — filter strays and skip DPD until CFG_SET arrives.
	statusDeadline := time.Now().Add(10 * time.Second)
	var statusHdr *ISAKMPHeader
	var statusMsgID [4]byte
	var statusIV []byte
	var statusDec []byte
	for {
		s.conn.SetReadDeadline(statusDeadline)
		statusRaw, err := s.recvRaw()
		if err != nil {
			return fmt.Errorf("receiving XAUTH status: %w", err)
		}
		if len(statusRaw) < ISAKMPHeaderSize {
			continue
		}
		h, err := UnmarshalISAKMPHeader(statusRaw)
		if err != nil {
			continue
		}
		if h.InitiatorCookie != s.initiatorCookie || h.ResponderCookie != s.responderCookie {
			if s.cfg.Debug {
				log.Printf("[XAUTH] dropping stray status packet (cookie mismatch)")
			}
			continue
		}
		statusHdr = h
		statusMsgID = h.MessageID
		statusIV = deriveQMIV(s.hashAlg, s.keys.IV, statusMsgID[:], encBlockSize(s.encAlg))
		statusEnc := statusRaw[ISAKMPHeaderSize:]
		if len(statusEnc) == 0 || len(statusEnc)%block.BlockSize() != 0 {
			if s.cfg.Debug {
				log.Printf("[XAUTH] status: bad encrypted length %d, continuing wait", len(statusEnc))
			}
			continue
		}
		statusDec = make([]byte, len(statusEnc))
		NewCBCDecrypter(block, statusIV).CryptBlocks(statusDec, statusEnc)

		// Verify this is a CFG_SET; otherwise (e.g., DPD R_U_THERE) keep waiting.
		hasCfgSet := false
		sCurT := h.NextPayload
		sOff := 0
		for sOff+4 <= len(statusDec) && sCurT != 0 {
			nextPT := statusDec[sOff]
			plen := int(binary.BigEndian.Uint16(statusDec[sOff+2 : sOff+4]))
			if plen < 4 || sOff+plen > len(statusDec) {
				break
			}
			if PayloadType(sCurT) == PayloadTypeModeCfg && plen >= 8 && statusDec[sOff+4] == ModeCfgSet {
				hasCfgSet = true
				break
			}
			sCurT = nextPT
			sOff += plen
		}
		if !hasCfgSet {
			if s.cfg.Debug {
				log.Printf("[XAUTH] non-CFG_SET response (msgID=%x), continuing wait", statusMsgID)
			}
			continue
		}
		if s.cfg.Debug {
			log.Printf("[XAUTH] CFG_SET received (msgID=%x)", statusMsgID)
			log.Printf("[XAUTH] status decrypted (%d bytes): %x", len(statusDec), statusDec)
		}
		break
	}

	// Parse status — look for XAUTH_STATUS attribute
	authOK := false
	var statusCfgID uint16
	sCurType := statusHdr.NextPayload
	sOffset := 0
	for sOffset+4 <= len(statusDec) && sCurType != 0 {
		nextPT := statusDec[sOffset]
		payloadLen := int(binary.BigEndian.Uint16(statusDec[sOffset+2 : sOffset+4]))
		if payloadLen < 4 || sOffset+payloadLen > len(statusDec) {
			break
		}
		if PayloadType(sCurType) == PayloadTypeModeCfg && payloadLen >= 8 {
			statusCfgID = binary.BigEndian.Uint16(statusDec[sOffset+6 : sOffset+8])
			// Walk attrs
			attrOff := sOffset + 8
			for attrOff+4 <= sOffset+payloadLen {
				aType := binary.BigEndian.Uint16(statusDec[attrOff : attrOff+2])
				aLen := int(binary.BigEndian.Uint16(statusDec[attrOff+2 : attrOff+4]))
				if aType == XAUTHAttrStatus && aLen >= 2 {
					status := binary.BigEndian.Uint16(statusDec[attrOff+4 : attrOff+6])
					authOK = status != 0
				}
				attrOff += 4 + aLen
			}
		}
		sCurType = nextPT
		sOffset += payloadLen
	}

	if !authOK {
		return fmt.Errorf("XAUTH authentication failed")
	}
	if s.cfg.Debug {
		log.Printf("[XAUTH] authentication succeeded")
	}

	// Send CFG_ACK
	ackAttrs := buildXAUTHStatusAttr(1)
	cfgAckBody := buildCFGPayload(ModeCfgAck, statusCfgID, ackAttrs)
	ackHashVal := PRF(s.hashAlg, s.keys.SKEYID_a, append(statusMsgID[:], cfgAckBody...))
	ackHashPT := buildHashPayload(uint8(PayloadTypeModeCfg), ackHashVal)
	cfgAckBody[0] = 0
	ackPlain := append(ackHashPT, cfgAckBody...)

	encAck, err := s.encryptWithIV(ackPlain, statusIV)
	if err != nil {
		return fmt.Errorf("XAUTH ACK encrypt: %w", err)
	}
	ackPkt := s.buildInfoPkt(statusMsgID, uint8(PayloadTypeHash), encAck)
	if err := s.sendRaw(ackPkt); err != nil {
		return fmt.Errorf("XAUTH ACK send: %w", err)
	}
	if s.cfg.Debug {
		log.Printf("[XAUTH] sent CFG_ACK")
	}

	// Update Phase 1 IV for Quick Mode
	s.keys.IV = s.nextIV(encAck)
	return nil
}

func buildXAUTHCredAttrs(username, password []byte) []byte {
	return buildTLVAttrs([]struct{ t uint16; v []byte }{
		{XAUTHAttrUserName, username},
		{XAUTHAttrUserPwd, password},
	})
}

func buildXAUTHStatusAttr(status uint16) []byte {
	b := make([]byte, 6)
	binary.BigEndian.PutUint16(b[0:2], XAUTHAttrStatus)
	binary.BigEndian.PutUint16(b[2:4], 2)
	binary.BigEndian.PutUint16(b[4:6], status)
	return b
}

func buildTLVAttrs(attrs []struct{ t uint16; v []byte }) []byte {
	var out []byte
	for _, a := range attrs {
		hdr := make([]byte, 4)
		binary.BigEndian.PutUint16(hdr[0:2], a.t)
		binary.BigEndian.PutUint16(hdr[2:4], uint16(len(a.v)))
		out = append(out, hdr...)
		out = append(out, a.v...)
	}
	return out
}

// buildCFGPayload builds a Mode-Config payload body (with generic header).
// nextPT is set to 0 (caller patches it if needed).
func buildCFGPayload(cfgType uint8, identifier uint16, attrs []byte) []byte {
	// Generic header(4) + cfgtype(1) + reserved(1) + identifier(2) + attrs
	totalLen := 4 + 1 + 1 + 2 + len(attrs)
	buf := make([]byte, totalLen)
	buf[0] = 0 // nextPT placeholder
	buf[1] = 0 // reserved
	binary.BigEndian.PutUint16(buf[2:4], uint16(totalLen))
	buf[4] = cfgType
	buf[5] = 0
	binary.BigEndian.PutUint16(buf[6:8], identifier)
	copy(buf[8:], attrs)
	return buf
}

func buildHashPayload(nextPT uint8, hash []byte) []byte {
	totalLen := 4 + len(hash)
	buf := make([]byte, totalLen)
	buf[0] = nextPT
	buf[1] = 0
	binary.BigEndian.PutUint16(buf[2:4], uint16(totalLen))
	copy(buf[4:], hash)
	return buf
}

func (s *MainModeSession) encryptWithIV(plain []byte, iv []byte) ([]byte, error) {
	block, err := NewCipher(s.encAlg, s.keys.EncKey)
	if err != nil {
		return nil, err
	}
	bs := block.BlockSize()
	padLen := bs - (len(plain) % bs)
	if padLen == bs {
		padLen = 0
	}
	padded := make([]byte, len(plain)+padLen)
	copy(padded, plain)
	encrypted := make([]byte, len(padded))
	NewCBCEncrypter(block, iv).CryptBlocks(encrypted, padded)
	return encrypted, nil
}

func (s *MainModeSession) buildInfoPkt(msgID [4]byte, firstPayloadType uint8, encPayload []byte) []byte {
	pkt := make([]byte, ISAKMPHeaderSize+len(encPayload))
	copy(pkt[0:8], s.initiatorCookie[:])
	copy(pkt[8:16], s.responderCookie[:])
	pkt[16] = firstPayloadType
	pkt[17] = ISAKMPVersion
	pkt[18] = ExchangeInformational
	pkt[19] = FlagEncryption
	copy(pkt[20:24], msgID[:])
	binary.BigEndian.PutUint32(pkt[24:28], uint32(len(pkt)))
	copy(pkt[ISAKMPHeaderSize:], encPayload)
	return pkt
}

func (s *MainModeSession) sendRaw(data []byte) error {
	if s.floated {
		data = WrapNATT(data)
	}
	_, err := s.conn.WriteToUDP(data, s.serverAddr)
	if err != nil {
		return err
	}
	if s.cfg.Debug {
		log.Printf("[IKE] TX %d bytes to %s:\n%s", len(data), s.serverAddr, hexDump(data))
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

	// IKEv1 padding is implementation-defined; payload parser walks by length fields.
	return decrypted, nil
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

func (s *MainModeSession) floatToNATT() error {
	oldConn := s.conn
	// Bind an ephemeral local port, not 4500: reusing 4500 makes the NAT hand out
	// the same public (IP,port) tuple every attempt, and servers that still hold
	// stale SAs for that tuple (e.g. from a previous crashed session) silently
	// drop the new session's ESP. A fresh tuple per attempt avoids that; RFC 3947
	// responders learn our port from the floated packet anyway.
	newConn, err := net.ListenUDP("udp4", &net.UDPAddr{Port: 0})
	if err != nil {
		return fmt.Errorf("binding :4500: %w", err)
	}
	oldConn.Close()
	s.conn = newConn
	s.ownsConn = false
	s.serverAddr = &net.UDPAddr{IP: s.serverAddr.IP, Port: 4500}
	s.floated = true
	if s.cfg.Debug {
		log.Printf("[IKE] floated to NAT-T: %s -> %s", newConn.LocalAddr(), s.serverAddr)
	}
	return nil
}

func (s *MainModeSession) sendWithRetransmit(data []byte) error {
	if s.floated {
		data = WrapNATT(data)
	}
	_, err := s.conn.WriteToUDP(data, s.serverAddr)
	if err != nil {
		return fmt.Errorf("sending UDP: %w", err)
	}
	if s.cfg.Debug {
		log.Printf("[IKE] TX %d bytes to %s:\n%s", len(data), s.serverAddr, hexDump(data))
	}
	s.conn.SetReadDeadline(time.Now().Add(s.retransmitInterval))
	return nil
}

func hexDump(data []byte) string {
	var b []byte
	for i := 0; i < len(data); i += 16 {
		end := i + 16
		if end > len(data) {
			end = len(data)
		}
		b = append(b, fmt.Sprintf("  %04x  ", i)...)
		for j := i; j < end; j++ {
			b = append(b, fmt.Sprintf("%02x ", data[j])...)
		}
		b = append(b, '\n')
	}
	return string(b)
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
		n, from, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			return nil, fmt.Errorf("reading UDP: %w", err)
		}

		data := buf[:n]
		if s.cfg.Debug {
			log.Printf("[IKE] RX %d bytes from %s:\n%s", n, from, hexDump(data))
		}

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
