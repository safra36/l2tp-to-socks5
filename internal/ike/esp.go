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
	outSPI   uint32
	outSeqNo uint32
	outEncKey []byte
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
}

// NewESPChannel creates a new ESP channel from the Phase 2 configuration.
func NewESPChannel(cfg ESPChannelConfig, conn *net.UDPConn, serverAddr *net.UDPAddr, natT bool, debug bool) (*ESPChannel, error) {
	ch := &ESPChannel{
		conn:       conn,
		serverAddr: serverAddr,
		debug:      debug,
		outSPI:     cfg.OutSPI,
		inSPI:      cfg.InSPI,
		outEncKey:  cfg.OutEncKey,
		outAuthKey: cfg.OutAuthKey,
		inEncKey:   cfg.InEncKey,
		inAuthKey:  cfg.InAuthKey,
		encAlg:     cfg.EncAlg,
		authAlg:    cfg.AuthAlg,
		natT:       natT,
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

	// Transport-mode ESP wraps UDP/1701 + L2TP. Prepend inner UDP header.
	udpHdr := make([]byte, 8)
	binary.BigEndian.PutUint16(udpHdr[0:2], 1701) // src port
	binary.BigEndian.PutUint16(udpHdr[2:4], 1701) // dst port
	binary.BigEndian.PutUint16(udpHdr[4:6], uint16(8+len(plaintext)))
	// checksum = 0 (IPv4 UDP checksum is optional; with NAT-T transport mode it's typically zero)
	plaintext = append(udpHdr, plaintext...)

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
		// Only log occasionally to avoid spam
		if e.outSeqNo%100 == 1 {
			// log.Printf("[ESP] encrypt: SPI=0x%08x seq=%d len=%d", e.outSPI, e.outSeqNo, len(espPacket))
		}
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
		return nil, fmt.Errorf("ESP SPI mismatch: got 0x%08x, want 0x%08x", spi, e.inSPI)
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
	// Strip inner UDP/1701 header (transport mode).
	if len(payload) >= 8 {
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
			continue
		}

		// On NAT-T port, zero-prefixed packets are IKE (informational/DPD), not ESP — skip.
		if e.natT && len(data) >= 4 && data[0] == 0 && data[1] == 0 && data[2] == 0 && data[3] == 0 {
			continue
		}

		// Check if this is an ESP packet (non-zero SPI)
		if !IsESPHeader(data) {
			continue
		}

		if e.debug {
			log.Printf("[ESP] RX %d bytes SPI=%x", len(data), data[:4])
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
			w.bits = (w.bits<<shift) | 1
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
