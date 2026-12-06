package ike

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// ESPChannel manages encrypting/decrypting ESP packets for the L2TP tunnel.
type ESPChannel struct {
	mu sync.Mutex

	conn       *net.UDPConn
	serverAddr *net.UDPAddr
	debug      bool

	// Outbound (our) ESP SA
	outSPI     uint32
	outSeqNo   uint32
	outEncKey  []byte
	outAuthKey []byte

	// Inbound (server's) ESP SA
	inSPI     uint32
	inReplay  replayWindow
	inEncKey  []byte
	inAuthKey []byte

	// Algorithm
	encAlg  uint16
	authAlg uint16

	// NAT-T
	natT bool

	// Block ciphers (cached)
	outBlock cipher.Block
	inBlock  cipher.Block

	// Phase 1 keys for decrypting/encrypting IKE notifications
	phase1EncKey  []byte
	phase1AuthKey []byte // SKEYID_a for DPD ACK HASH
	phase1IV      []byte
	phase1HashAlg uint16
	phase1EncAlg  uint16

	// Cookies for DPD ACK
	initiatorCookie [8]byte
	responderCookie [8]byte

	// Pre-NAT IPs for inner UDP checksum pseudo-header (RFC 3948 §3.1.2)
	localIP  net.IP
	remoteIP net.IP

	// Optional pcap writer for packet capture
	pcap *PcapWriter

	// Monotonic count of inbound packets, used as a liveness signal for DPD:
	// any traffic from the peer (data, keepalive, IKE) proves it is alive.
	rxCount atomic.Uint64
}

// RxCount returns the number of packets received from the peer so far.
func (e *ESPChannel) RxCount() uint64 { return e.rxCount.Load() }

// NewESPChannel creates a new ESP channel from the Phase 2 configuration.
func NewESPChannel(cfg ESPChannelConfig, conn *net.UDPConn, serverAddr *net.UDPAddr, natT bool, debug bool) (*ESPChannel, error) {
	return newESPChannel(cfg, conn, serverAddr, natT, debug, nil)
}

// NewESPChannelWithPcap creates a new ESP channel with optional pcap capture.
func NewESPChannelWithPcap(cfg ESPChannelConfig, conn *net.UDPConn, serverAddr *net.UDPAddr, natT bool, debug bool, pcap *PcapWriter) (*ESPChannel, error) {
	return newESPChannel(cfg, conn, serverAddr, natT, debug, pcap)
}

func newESPChannel(cfg ESPChannelConfig, conn *net.UDPConn, serverAddr *net.UDPAddr, natT bool, debug bool, pcap *PcapWriter) (*ESPChannel, error) {
	ch := &ESPChannel{
		conn:          conn,
		serverAddr:    serverAddr,
		debug:         debug,
		outSPI:        cfg.OutSPI,
		inSPI:         cfg.InSPI,
		outEncKey:     cfg.OutEncKey,
		outAuthKey:    cfg.OutAuthKey,
		inEncKey:      cfg.InEncKey,
		inAuthKey:     cfg.InAuthKey,
		encAlg:        cfg.EncAlg,
		authAlg:       cfg.AuthAlg,
		natT:            natT,
		phase1EncKey:    cfg.Phase1EncKey,
		phase1AuthKey:   cfg.Phase1AuthKey,
		phase1IV:        cfg.Phase1IV,
		phase1HashAlg:   cfg.Phase1HashAlg,
		phase1EncAlg:    cfg.Phase1EncAlg,
		initiatorCookie: cfg.InitiatorCookie,
		responderCookie: cfg.ResponderCookie,
		localIP:         cfg.LocalIP,
		remoteIP:        cfg.RemoteIP,
		pcap:            pcap,
	}

	var err error
	ch.outBlock, err = NewCipher(cfg.EncAlg, cfg.OutEncKey)
	if err != nil {
		return nil, fmt.Errorf("creating outbound cipher: %w", err)
	}

	ch.inBlock, err = NewCipher(cfg.EncAlg, cfg.InEncKey)
	if err != nil {
		return nil, fmt.Errorf("creating inbound cipher: %w", err)
	}

	return ch, nil
}

// Encrypt encrypts a plaintext L2TP UDP packet into an ESP packet.
func (e *ESPChannel) Encrypt(plaintext []byte) ([]byte, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.debug {
		log.Printf("[ESP] L2TP plaintext (%d bytes):\n%s", len(plaintext), hexDump(plaintext))
	}

	// Transport-mode ESP wraps UDP/1701 + L2TP. Prepend the inner UDP header and
	// compute its checksum over the pre-NAT pseudo-header (our NAT-OA addresses),
	// the same as the Windows client. A NAT-OA-honoring server validates against
	// exactly these addresses; a zero checksum can trip incremental-fixup receivers
	// (RFC 3948 §3.1.2) that then drop the inner datagram before L2TP ever sees it.
	udpLen := uint16(8 + len(plaintext))
	udpPkt := make([]byte, udpLen)
	binary.BigEndian.PutUint16(udpPkt[0:2], 1701) // src port
	binary.BigEndian.PutUint16(udpPkt[2:4], 1701) // dst port
	binary.BigEndian.PutUint16(udpPkt[4:6], udpLen)
	copy(udpPkt[8:], plaintext)
	if e.localIP != nil && e.remoteIP != nil {
		csum := udpChecksum(e.localIP.To4(), e.remoteIP.To4(), udpPkt)
		binary.BigEndian.PutUint16(udpPkt[6:8], csum)
	}
	plaintext = udpPkt
	if e.debug {
		log.Printf("[ESP] inner-UDP+L2TP (%d bytes):\n%s", len(plaintext), hexDump(plaintext))
	}

	e.outSeqNo++

	bs := e.outBlock.BlockSize()

	// Generate random IV
	iv := make([]byte, bs)
	if _, err := rand.Read(iv); err != nil {
		return nil, fmt.Errorf("generating IV: %w", err)
	}

	// ESP trailer: pad + pad_length + next_header
	// Total = plaintext + pad + 2 bytes (pad_len + next_hdr)
	// Must be multiple of block size
	totalLen := len(plaintext) + 2 // +2 for pad_len + next_hdr
	padLen := bs - (totalLen % bs)
	if padLen == bs {
		padLen = 0
	}

	// Build padded plaintext
	padded := make([]byte, len(plaintext)+padLen+2)
	copy(padded, plaintext)
	// Padding bytes (can be anything, use sequential)
	for i := len(plaintext); i < len(plaintext)+padLen; i++ {
		padded[i] = byte(i - len(plaintext) + 1)
	}
	padded[len(plaintext)+padLen] = byte(padLen) // pad length
	padded[len(plaintext)+padLen+1] = 0x11       // next header = UDP (17)

	// Encrypt
	encrypted := make([]byte, len(padded))
	cbc := cipher.NewCBCEncrypter(e.outBlock, iv)
	cbc.CryptBlocks(encrypted, padded)

	// Build ESP packet: SPI (4) + SeqNo (4) + IV + encrypted
	espPacket := make([]byte, 4+4+bs+len(encrypted))
	binary.BigEndian.PutUint32(espPacket[0:4], e.outSPI)
	binary.BigEndian.PutUint32(espPacket[4:8], e.outSeqNo)
	copy(espPacket[8:8+bs], iv)
	copy(espPacket[8+bs:], encrypted)

	// Compute HMAC over SPI + SeqNo + IV + ciphertext
	icv := e.computeICV(espPacket[:8+bs+len(encrypted)], e.outAuthKey)
	espPacket = append(espPacket, icv...)

	if e.debug {
		log.Printf("[ESP] encrypt: SPI=0x%08x seq=%d innerLen=%d padLen=%d totalLen=%d iv=%x",
			e.outSPI, e.outSeqNo, len(plaintext)-8, padLen, len(espPacket), iv)
		log.Printf("[ESP] padded plaintext (%d bytes, encAlg=0x%04x, encKey=%x):\n%s",
			len(padded), e.encAlg, e.outEncKey, hexDump(padded))
		log.Printf("[ESP] ICV input (%d bytes, authAlg=0x%04x, authKey=%x): %x",
			len(espPacket)-len(icv), e.authAlg, e.outAuthKey, espPacket[:len(espPacket)-len(icv)])
		log.Printf("[ESP] ICV (%d bytes): %x", len(icv), icv)
	}

	return espPacket, nil
}

// Decrypt decrypts an ESP packet and returns the inner L2TP UDP payload.
func (e *ESPChannel) Decrypt(packet []byte) ([]byte, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	icvLen := e.icvLength()
	minLen := 8 + e.outBlock.BlockSize() + icvLen // SPI + SeqNo + IV + ICV

	if len(packet) < minLen {
		return nil, fmt.Errorf("ESP packet too short: %d < %d", len(packet), minLen)
	}

	// Extract SPI and sequence number
	spi := binary.BigEndian.Uint32(packet[0:4])
	seqNo := binary.BigEndian.Uint32(packet[4:8])

	if spi != e.inSPI {
		return nil, fmt.Errorf("ESP SPI mismatch: got 0x%08x, want 0x%08x (seq=%d)", spi, e.inSPI, seqNo)
	}
	if e.debug {
		log.Printf("[ESP] decrypt: SPI=0x%08x seq=%d totalLen=%d", spi, seqNo, len(packet))
	}

	// Anti-replay check (64-packet bitmap window per RFC 4303 §3.4.3).
	if !e.inReplay.check(seqNo) {
		return nil, fmt.Errorf("ESP replay detected: seq=%d", seqNo)
	}

	// Verify ICV
	dataForICV := packet[:len(packet)-icvLen]
	expectedICV := e.computeICV(dataForICV, e.inAuthKey)
	actualICV := packet[len(packet)-icvLen:]

	if !hmac.Equal(expectedICV, actualICV) {
		return nil, fmt.Errorf("ESP ICV verification failed")
	}

	// Extract IV and ciphertext
	bs := e.inBlock.BlockSize()
	iv := packet[8 : 8+bs]
	ciphertext := packet[8+bs : len(packet)-icvLen]

	if len(ciphertext)%bs != 0 {
		return nil, fmt.Errorf("ESP ciphertext length %d not multiple of block size %d", len(ciphertext), bs)
	}

	// Decrypt
	decrypted := make([]byte, len(ciphertext))
	cbc := cipher.NewCBCDecrypter(e.inBlock, iv)
	cbc.CryptBlocks(decrypted, ciphertext)

	// Remove padding: read pad_len from second-to-last byte
	if len(decrypted) < 2 {
		return nil, fmt.Errorf("ESP decrypted data too short")
	}

	padLen := int(decrypted[len(decrypted)-2])
	if padLen+2 > len(decrypted) {
		return nil, fmt.Errorf("ESP invalid pad length: %d", padLen)
	}

	// Verify padding
	for i := len(decrypted) - 2 - padLen; i < len(decrypted)-2; i++ {
		expected := byte(i - (len(decrypted) - 2 - padLen) + 1)
		if decrypted[i] != expected {
			// Some servers use zero padding, be lenient
			break
		}
	}

	e.inReplay.update(seqNo)

	payload := decrypted[:len(decrypted)-padLen-2]
	nextHdr := decrypted[len(decrypted)-1]
	if e.debug {
		log.Printf("[ESP] decrypt OK: nextHdr=%d padLen=%d innerLen=%d", nextHdr, padLen, len(payload))
	}
	// Strip inner UDP/1701 header (transport mode).
	if nextHdr == 17 && len(payload) >= 8 {
		if e.debug {
			srcPort := binary.BigEndian.Uint16(payload[0:2])
			dstPort := binary.BigEndian.Uint16(payload[2:4])
			log.Printf("[ESP] inner UDP: src=%d dst=%d", srcPort, dstPort)
		}
		payload = payload[8:]
	}
	return payload, nil
}

// Send sends an L2TP UDP packet through the ESP tunnel.
func (e *ESPChannel) Send(l2tpPacket []byte) error {
	espPacket, err := e.Encrypt(l2tpPacket)
	if err != nil {
		return fmt.Errorf("ESP encrypt: %w", err)
	}

	// RFC 3948: UDP-encapsulated ESP has NO non-ESP marker (marker is only for IKE on :4500).
	log.Printf("[ESP] TX %d bytes to %s outSPI=%08x:\n%s", len(espPacket), e.serverAddr, e.outSPI, hexDump(espPacket))
	_, err = e.conn.WriteToUDP(espPacket, e.serverAddr)
	if err != nil {
		return fmt.Errorf("sending ESP packet: %w", err)
	}

	// Write to pcap if enabled
	if e.pcap != nil {
		e.pcap.WritePacket(espPacket, false)
	}

	return nil
}

// Receive receives and decrypts an ESP packet, returning the inner L2TP UDP payload.
func (e *ESPChannel) Receive() ([]byte, error) {
	buf := make([]byte, 65536)

	for {
		n, from, err := e.conn.ReadFromUDP(buf)
		if err != nil {
			return nil, fmt.Errorf("reading ESP: %w", err)
		}
		e.rxCount.Add(1) // any inbound packet counts as peer liveness

		data := buf[:n]

		// Always log every received packet for diagnostics
		first4 := uint32(0)
		if len(data) >= 4 {
			first4 = uint32(data[0])<<24 | uint32(data[1])<<16 | uint32(data[2])<<8 | uint32(data[3])
		}
		log.Printf("[ESP] RX raw %d bytes from %s first4=%08x inSPI=%08x", n, from, first4, e.inSPI)

		// Skip NAT-T keepalive
		if len(data) == 1 && data[0] == NATTKeepaliveByte {
			log.Printf("[ESP] RX NAT-T keepalive")
			continue
		}

		// On NAT-T port, zero-prefixed packets are IKE (informational/DPD), not ESP.
		if e.natT && len(data) >= 4 && data[0] == 0 && data[1] == 0 && data[2] == 0 && data[3] == 0 {
			ikeData := data[4:] // skip non-ESP marker
			// Drop strays from other sessions sharing :4500 — match cookies before decrypt.
			if len(ikeData) >= 16 {
				var iCookie, rCookie [8]byte
				copy(iCookie[:], ikeData[0:8])
				copy(rCookie[:], ikeData[8:16])
				if iCookie != e.initiatorCookie || rCookie != e.responderCookie {
					if e.debug {
						log.Printf("[ESP] dropping stray IKE notification (cookie mismatch): I=%x R=%x", iCookie, rCookie)
					}
					continue
				}
			}
			log.Printf("[ESP] RX IKE notification (%d bytes):\n%s", n, hexDump(data))
			e.handleIKENotification(ikeData)
			continue
		}

		// Check if this is an ESP packet (non-zero SPI)
		if !IsESPHeader(data) {
			log.Printf("[ESP] RX non-ESP packet (%d bytes), skipping:\n%s", n, hexDump(data))
			continue
		}

		log.Printf("[ESP] RX %d bytes SPI=%08x (expected inSPI=%08x)", len(data), first4, e.inSPI)

		// Write to pcap if enabled
		if e.pcap != nil {
			e.pcap.WritePacket(data, true)
		}

		plaintext, err := e.Decrypt(data)
		if err != nil {
			log.Printf("[ESP] decrypt error: %v", err)
			continue
		}
		log.Printf("[ESP] decrypted %d bytes:\n%s", len(plaintext), hexDump(plaintext))

		return plaintext, nil
	}
}

// decryptNotification attempts to decrypt an IKE notification using Phase 1 keys.
func (e *ESPChannel) decryptNotification(ikeData []byte) {
	if len(e.phase1EncKey) == 0 || len(e.phase1IV) == 0 {
		return
	}
	if len(ikeData) < ISAKMPHeaderSize {
		log.Printf("[ESP]   notification too short to decrypt (%d bytes)", len(ikeData))
		return
	}

	// Parse ISAKMP header
	exchType := ikeData[18]
	flags := ikeData[19]
	msgID := binary.BigEndian.Uint32(ikeData[20:24])
	encLen := binary.BigEndian.Uint32(ikeData[24:28])

	log.Printf("[ESP]   notification: exchange=%d flags=0x%02x msgID=%08x len=%d", exchType, flags, msgID, encLen)

	if flags&0x01 == 0 {
		log.Printf("[ESP]   notification not encrypted, cannot decrypt")
		return
	}

	encrypted := ikeData[ISAKMPHeaderSize:]
	if len(encrypted) == 0 {
		return
	}

	encAlg := e.phase1EncAlg
	if encAlg == 0 {
		encAlg = EncAlg3DES_CBC
	}
	hashAlg := e.phase1HashAlg
	if hashAlg == 0 {
		hashAlg = HashAlgSHA1
	}

	block, err := NewCipher(encAlg, e.phase1EncKey)
	if err != nil {
		log.Printf("[ESP]   cannot create cipher: %v", err)
		return
	}

	bs := block.BlockSize()
	if len(encrypted)%bs != 0 {
		log.Printf("[ESP]   encrypted data not multiple of block size (%d %% %d = %d)", len(encrypted), bs, len(encrypted)%bs)
		return
	}

	// IV for an Informational message = first bs bytes of hash(Phase1_IV | MessageID).
	msgIDBytes := ikeData[20:24]
	derivedIV := deriveQMIV(hashAlg, e.phase1IV, msgIDBytes, bs)
	log.Printf("[ESP]   info IV derived from phase1IV=%x msgID=%x → %x", e.phase1IV, msgIDBytes, derivedIV)

	decrypted := make([]byte, len(encrypted))
	cbc := cipher.NewCBCDecrypter(block, derivedIV)
	cbc.CryptBlocks(decrypted, encrypted)
	log.Printf("[ESP]   decrypted body:\n%s", hexDump(decrypted))

	// Parse decrypted payloads
	if len(decrypted) < 4 {
		log.Printf("[ESP]   decrypted data too short (%d bytes)", len(decrypted))
		return
	}

	// Remove padding
	padLen := int(decrypted[len(decrypted)-1])
	if padLen > bs || padLen+2 > len(decrypted) {
		log.Printf("[ESP]   invalid padding length: %d", padLen)
		// Try to parse anyway
	} else {
		decrypted = decrypted[:len(decrypted)-padLen-1]
	}

	// First payload type comes from ISAKMP header NextPayload field (byte 16).
	// Each payload's header has [NextPayload(1) | Reserved(1) | Length(2) | Body...].
	curType := ikeData[16]
	offset := 0
	for offset+4 <= len(decrypted) && curType != 0 {
		nextPayload := decrypted[offset]
		payloadLen := int(binary.BigEndian.Uint16(decrypted[offset+2 : offset+4]))
		if payloadLen < 4 || offset+payloadLen > len(decrypted) {
			break
		}
		payloadData := decrypted[offset : offset+payloadLen]

		switch curType {
		case 11: // Notify
			// RFC 2408 §3.8: Notify payload body = DOI(4) + ProtocolID(1) + SPISize(1) + NotifyType(2) + SPI + Data
			if payloadLen >= 12 {
				doi := binary.BigEndian.Uint32(payloadData[4:8])
				protoID := payloadData[8]
				spiSize := payloadData[9]
				notifyType := binary.BigEndian.Uint16(payloadData[10:12])
				log.Printf("[ESP]   NOTIFY: DOI=%d proto=%d spiSize=%d type=0x%04x (%s)",
					doi, protoID, spiSize, notifyType, notifyTypeName(notifyType))
				if spiSize > 0 && payloadLen >= 12+int(spiSize) {
					log.Printf("[ESP]     SPI: %x", payloadData[12:12+spiSize])
				}
				if payloadLen > 12+int(spiSize) {
					log.Printf("[ESP]     data: %x", payloadData[12+spiSize:])
				}
			}
		case 12: // Delete
			log.Printf("[ESP]   DELETE payload: %x", payloadData[4:])
		case 8: // Hash
			log.Printf("[ESP]   HASH payload (%d bytes): %x", payloadLen-4, payloadData[4:])
		default:
			log.Printf("[ESP]   payload type %d (%d bytes): %x", curType, payloadLen-4, payloadData[4:])
		}

		curType = nextPayload
		offset += payloadLen
	}
}

// handleIKENotification decrypts an IKE notification and responds to DPD R_U_THERE.
func (e *ESPChannel) handleIKENotification(ikeData []byte) {
	e.decryptNotification(ikeData)

	if len(ikeData) < ISAKMPHeaderSize || len(e.phase1EncKey) == 0 || len(e.phase1AuthKey) == 0 {
		return
	}

	flags := ikeData[19]
	if flags&0x01 == 0 {
		return // not encrypted
	}

	msgIDBytes := ikeData[20:24]

	encAlg := e.phase1EncAlg
	if encAlg == 0 {
		encAlg = EncAlg3DES_CBC
	}
	hashAlg := e.phase1HashAlg
	if hashAlg == 0 {
		hashAlg = HashAlgSHA1
	}

	block, err := NewCipher(encAlg, e.phase1EncKey)
	if err != nil {
		return
	}
	bs := block.BlockSize()
	encrypted := ikeData[ISAKMPHeaderSize:]
	if len(encrypted) == 0 || len(encrypted)%bs != 0 {
		return
	}
	iv := deriveQMIV(hashAlg, e.phase1IV, msgIDBytes, bs)
	decrypted := make([]byte, len(encrypted))
	NewCBCDecrypter(block, iv).CryptBlocks(decrypted, encrypted)

	// Find NOTIFY payload; first payload type is in ISAKMP header byte 16.
	curType := ikeData[16]
	offset := 0
	var dpdSeq uint32
	foundDPD := false
	for offset+4 <= len(decrypted) && curType != 0 {
		nextPT := decrypted[offset]
		payloadLen := int(binary.BigEndian.Uint16(decrypted[offset+2 : offset+4]))
		if payloadLen < 4 || offset+payloadLen > len(decrypted) {
			break
		}
		if curType == 11 && payloadLen >= 12 { // Notify
			notifyType := binary.BigEndian.Uint16(decrypted[offset+10 : offset+12])
			if notifyType == NotifyRUThere {
				// DPD sequence number is in the notify data (after DOI+proto+spisize+type+spi)
				spiSize := int(decrypted[offset+9])
				dataOff := offset + 12 + spiSize
				if dataOff+4 <= offset+payloadLen {
					dpdSeq = binary.BigEndian.Uint32(decrypted[dataOff : dataOff+4])
					foundDPD = true
				}
			}
		}
		curType = nextPT
		offset += payloadLen
	}

	if !foundDPD {
		return
	}

	log.Printf("[ESP] RX DPD R_U_THERE seq=%d, sending ACK", dpdSeq)
	if err := e.sendDPDAck(msgIDBytes, dpdSeq, hashAlg, encAlg, iv); err != nil {
		log.Printf("[ESP] DPD ACK send error: %v", err)
	}
}

// sendDPDAck sends an IKE R_U_THERE_ACK Informational response.
func (e *ESPChannel) sendDPDAck(msgID []byte, seq uint32, hashAlg, encAlg uint16, iv []byte) error {
	seqBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(seqBytes, seq)

	spi := make([]byte, 16)
	copy(spi[:8], e.initiatorCookie[:])
	copy(spi[8:], e.responderCookie[:])

	// Build NOTIFY body (without generic header) for HASH computation
	// NOTIFY body: DOI(4) + ProtocolID(1) + SPISize(1) + NotifyType(2) + SPI(16) + data(4)
	notifyBody := make([]byte, 4+1+1+2+16+4)
	binary.BigEndian.PutUint32(notifyBody[0:4], 1)       // DOI
	notifyBody[4] = 1                                    // ProtocolID = ISAKMP
	notifyBody[5] = 16                                   // SPISize
	binary.BigEndian.PutUint16(notifyBody[6:8], NotifyRUThereAck)
	copy(notifyBody[8:24], spi)
	binary.BigEndian.PutUint32(notifyBody[24:28], seq)

	// HASH = prf(SKEYID_a, M-ID | notify_body_with_header)
	// The notify payload with generic header: [nextPT=0][reserved=0][len(2)][body...]
	notifyWithHdr := make([]byte, 4+len(notifyBody))
	notifyWithHdr[0] = 0
	notifyWithHdr[1] = 0
	binary.BigEndian.PutUint16(notifyWithHdr[2:4], uint16(4+len(notifyBody)))
	copy(notifyWithHdr[4:], notifyBody)

	hashInput := append(msgID, notifyWithHdr...)
	hashVal := PRF(hashAlg, e.phase1AuthKey, hashInput)

	// Build payloads: HASH | NOTIFY
	// HASH payload: [nextPT=11][0][len(2)][hash_data]
	hashPayloadLen := 4 + len(hashVal)
	notifyPayloadLen := len(notifyWithHdr)
	plain := make([]byte, hashPayloadLen+notifyPayloadLen)
	plain[0] = 11 // nextPT = Notify
	plain[1] = 0
	binary.BigEndian.PutUint16(plain[2:4], uint16(hashPayloadLen))
	copy(plain[4:], hashVal)
	copy(plain[hashPayloadLen:], notifyWithHdr)

	// Encrypt with IV derived from this msgID (same IV used to decrypt the request)
	block, err := NewCipher(encAlg, e.phase1EncKey)
	if err != nil {
		return err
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

	// Build ISAKMP packet
	var msgIDArr [4]byte
	copy(msgIDArr[:], msgID)

	pkt := make([]byte, ISAKMPHeaderSize+len(encrypted))
	copy(pkt[0:8], e.initiatorCookie[:])
	copy(pkt[8:16], e.responderCookie[:])
	pkt[16] = 8    // NextPayload = Hash
	pkt[17] = 0x10 // Version 1.0
	pkt[18] = ExchangeInformational
	pkt[19] = FlagEncryption
	copy(pkt[20:24], msgIDArr[:])
	binary.BigEndian.PutUint32(pkt[24:28], uint32(len(pkt)))

	copy(pkt[ISAKMPHeaderSize:], encrypted)

	// Wrap with non-ESP marker for NAT-T port
	out := WrapNATT(pkt)
	_, err = e.conn.WriteToUDP(out, e.serverAddr)
	return err
}

func notifyTypeName(t uint16) string {
	switch t {
	case 1:
		return "INVALID_PAYLOAD_TYPE"
	case 2:
		return "DOI_NOT_SUPPORTED"
	case 3:
		return "SITUATION_NOT_SUPPORTED"
	case 4:
		return "INVALID_COOKIE"
	case 5:
		return "INVALID_MAJOR_VERSION"
	case 6:
		return "INVALID_MINOR_VERSION"
	case 7:
		return "INVALID_EXCHANGE_TYPE"
	case 8:
		return "INVALID_FLAGS"
	case 9:
		return "INVALID_MESSAGE_ID"
	case 10:
		return "INVALID_PROTOCOL_ID"
	case 11:
		return "INVALID_SPI"
	case 12:
		return "INVALID_TRANSFORM_ID"
	case 13:
		return "ATTRIBUTES_NOT_SUPPORTED"
	case 14:
		return "NO_PROPOSAL_CHOSEN"
	case 15:
		return "BAD_PROPOSAL_SYNTAX"
	case 16:
		return "PAYLOAD_MALFORMED"
	case 17:
		return "INVALID_KEY_INFORMATION"
	case 18:
		return "INVALID_ID_INFORMATION"
	case 19:
		return "INVALID_CERT_ENCODING"
	case 20:
		return "INVALID_CERTIFICATE"
	case 21:
		return "CERT_TYPE_UNSUPPORTED"
	case 22:
		return "INVALID_CERT_AUTHORITY"
	case 23:
		return "INVALID_HASH_INFORMATION"
	case 24:
		return "AUTHENTICATION_FAILED"
	case 25:
		return "INVALID_SIGNATURE"
	case 26:
		return "ADDRESS_NOTIFICATION"
	case 27:
		return "NOTIFY_SA_LIFETIME"
	case 28:
		return "CERTIFICATE_UNAVAILABLE"
	case 29:
		return "UNSUPPORTED_EXCHANGE_TYPE"
	case 30:
		return "UNEQUAL_PAYLOAD_LENGTHS"
	case 31:
		return "Connected"
	case 32:
		return "Additional 4-5"
	case 36138:
		return "NAT_DETECTION_ORIGINAL_ADDRESS"
	case 16384:
		return "INITIAL_CONTACT"
	case 16385:
		return "SET_WINDOW_SIZE"
	case 16386:
		return "ADDITIONAL_TS_POSSIBLE"
	case 16387:
		return "IPCOMP_SUPPORTED"
	case 16388:
		return "NAT_DETECTION_SOURCE_IP_v2"
	case 16389:
		return "NAT_DETECTION_DESTINATION_IP_v2"
	case 16390:
		return "IKEV2_FRAGMENTATION_SUPPORTED"
	case 16391:
		return "SIGNATURE_HASH_ALGORITHMS"
	case 36136:
		return "R_U_THERE (DPD request, RFC 3706)"
	case 36137:
		return "R_U_THERE_ACK (DPD response, RFC 3706)"
	case 40501:
		return "HEARTBEAT_NOTIFY"
	case 40502:
		return "HEARTBEAT_REQUEST"
	default:
		return fmt.Sprintf("unknown(%d)", t)
	}
}

// computeICV computes the ESP Integrity Check Value.
func (e *ESPChannel) computeICV(data []byte, key []byte) []byte {
	switch e.authAlg {
	case HashAlgMD5:
		h := hmac.New(md5.New, key)
		h.Write(data)
		return h.Sum(nil)[:12]
	default:
		h := hmac.New(sha1.New, key)
		h.Write(data)
		return h.Sum(nil)[:12]
	}
}

// icvLength returns the ICV length in bytes.
func (e *ESPChannel) icvLength() int {
	return 12 // 96 bits for HMAC-SHA1-96 / HMAC-MD5-96
}

// replayWindow is a 64-packet anti-replay bitmap per RFC 4303 §3.4.3.
type replayWindow struct {
	last uint32
	bits uint64 // bit N set = packet (last-N) received
}

func (w *replayWindow) check(seqNo uint32) bool {
	if seqNo == 0 {
		return false
	}
	if w.last == 0 {
		return true
	}
	if seqNo > w.last {
		return true
	}
	diff := w.last - seqNo
	if diff >= 64 {
		return false // outside window
	}
	return w.bits&(uint64(1)<<diff) == 0
}

func (w *replayWindow) update(seqNo uint32) {
	if seqNo > w.last {
		shift := seqNo - w.last
		if shift >= 64 {
			w.bits = 1
		} else {
			w.bits = (w.bits << shift) | 1
		}
		w.last = seqNo
	} else {
		diff := w.last - seqNo
		if diff < 64 {
			w.bits |= uint64(1) << diff
		}
	}
}

// StartNATTKeepalive starts sending NAT-T keepalive packets periodically.
func (e *ESPChannel) StartNATTKeepalive(interval time.Duration, stop <-chan struct{}) {
	if !e.natT {
		return
	}

	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				SendNATTKeepalive(e.conn, e.serverAddr)
			case <-stop:
				return
			}
		}
	}()
}

// Close closes the ESP channel (no-op for now, conn lifecycle is managed separately).
func (e *ESPChannel) Close() {
	// The underlying UDP conn is shared and managed by the manager
}

// udpChecksum computes the IPv4 UDP checksum over (pseudo-header || udpPkt).
// udpPkt is the full UDP datagram (header + payload) with the checksum field zeroed.
func udpChecksum(srcIP, dstIP net.IP, udpPkt []byte) uint16 {
	var sum uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(b[i])<<8 | uint32(b[i+1])
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	add(srcIP)
	add(dstIP)
	sum += 17                  // protocol = UDP
	sum += uint32(len(udpPkt)) // UDP length
	add(udpPkt)
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	cs := uint16(^sum)
	if cs == 0 {
		cs = 0xffff
	}
	return cs
}
