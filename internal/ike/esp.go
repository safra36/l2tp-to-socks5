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

	// Phase 1 keys for decrypting IKE notifications
	phase1EncKey  []byte
	phase1IV      []byte
	phase1HashAlg uint16
	phase1EncAlg  uint16

	// Optional pcap writer for packet capture
	pcap *PcapWriter
}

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
		natT:          natT,
		phase1EncKey:  cfg.Phase1EncKey,
		phase1IV:      cfg.Phase1IV,
		phase1HashAlg: cfg.Phase1HashAlg,
		phase1EncAlg:  cfg.Phase1EncAlg,
		pcap:          pcap,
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

	// Transport-mode ESP wraps UDP/1701 + L2TP. Prepend inner UDP header.
	udpHdr := make([]byte, 8)
	binary.BigEndian.PutUint16(udpHdr[0:2], 1701) // src port
	binary.BigEndian.PutUint16(udpHdr[2:4], 1701) // dst port
	binary.BigEndian.PutUint16(udpHdr[4:6], uint16(8+len(plaintext)))
	// checksum = 0 (IPv4 UDP checksum is optional; with NAT-T transport mode it's typically zero)
	plaintext = append(udpHdr, plaintext...)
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
	if e.debug {
		log.Printf("[ESP] TX %d bytes to %s:\n%s", len(espPacket), e.serverAddr, hexDump(espPacket))
	}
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
		n, _, err := e.conn.ReadFromUDP(buf)
		if err != nil {
			return nil, fmt.Errorf("reading ESP: %w", err)
		}

		data := buf[:n]

		// Skip NAT-T keepalive
		if len(data) == 1 && data[0] == NATTKeepaliveByte {
			if e.debug {
				log.Printf("[ESP] RX NAT-T keepalive (%d byte)", n)
			}
			continue
		}

		// On NAT-T port, zero-prefixed packets are IKE (informational/DPD), not ESP — skip.
		if e.natT && len(data) >= 4 && data[0] == 0 && data[1] == 0 && data[2] == 0 && data[3] == 0 {
			if e.debug {
				log.Printf("[ESP] RX IKE notification (%d bytes), skipping:\n%s", n, hexDump(data))
				e.decryptNotification(data[4:]) // skip non-ESP marker
			}
			continue
		}

		// Check if this is an ESP packet (non-zero SPI)
		if !IsESPHeader(data) {
			if e.debug {
				log.Printf("[ESP] RX non-ESP packet (%d bytes), skipping:\n%s", n, hexDump(data))
			}
			continue
		}

		if e.debug {
			log.Printf("[ESP] RX %d bytes SPI=%x", len(data), data[:4])
		}

		// Write to pcap if enabled
		if e.pcap != nil {
			e.pcap.WritePacket(data, true)
		}

		plaintext, err := e.Decrypt(data)
		if err != nil {
			if e.debug {
				log.Printf("[ESP] decrypt error: %v", err)
			}
			continue
		}
		if e.debug {
			log.Printf("[ESP] decrypted %d bytes:\n%s", len(plaintext), hexDump(plaintext))
		}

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
