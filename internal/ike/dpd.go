package ike

import (
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"sync/atomic"
	"time"
)

// DPDHandler implements Dead Peer Detection (RFC 3706).
// It sends R-U-THERE notifications and expects R-U-THERE-ACK responses.
// If no ACK is received within the configured timeout, the peer is declared dead.
type DPDHandler struct {
	conn       *net.UDPConn
	serverAddr *net.UDPAddr
	debug      bool

	// Phase 1 material needed to build encrypted NOTIFY packets
	initiatorCookie [8]byte
	responderCookie [8]byte
	encAlg          uint16
	hashAlg         uint16
	encKey          []byte
	authKey         []byte
	iv              []byte

	// DPD sequence counter
	seq uint32

	// liveness returns a monotonic inbound-packet count (optional)
	liveness func() uint64

	// Signals
	stop     chan struct{}
	DeadCh   chan struct{} // closed when peer declared dead
	dead     atomic.Bool
}

// DPDConfig holds configuration for the DPD handler.
type DPDConfig struct {
	Conn            *net.UDPConn
	ServerAddr      *net.UDPAddr
	Debug           bool
	InitiatorCookie [8]byte
	ResponderCookie [8]byte
	EncAlg          uint16
	HashAlg         uint16
	EncKey          []byte
	AuthKey         []byte
	IV              []byte

	// Interval between DPD probes (default: 30s)
	Interval time.Duration
	// Timeout waiting for ACK before retrying (default: 5s)
	Timeout time.Duration
	// MaxRetries before declaring peer dead (default: 3)
	MaxRetries int

	// Liveness returns a monotonic count of packets received from the peer.
	// Any advance during a probe window proves the peer is alive, even if it
	// doesn't implement DPD R-U-THERE-ACK (many L2TP servers don't). Optional.
	Liveness func() uint64
}

// NewDPDHandler creates a DPD handler. Call Run() in a goroutine.
func NewDPDHandler(cfg DPDConfig) *DPDHandler {
	if cfg.Interval == 0 {
		cfg.Interval = 30 * time.Second
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Second
	}
	if cfg.MaxRetries == 0 {
		cfg.MaxRetries = 3
	}
	return &DPDHandler{
		conn:            cfg.Conn,
		serverAddr:      cfg.ServerAddr,
		debug:           cfg.Debug,
		initiatorCookie: cfg.InitiatorCookie,
		responderCookie: cfg.ResponderCookie,
		encAlg:          cfg.EncAlg,
		hashAlg:         cfg.HashAlg,
		encKey:          cfg.EncKey,
		authKey:         cfg.AuthKey,
		iv:              cfg.IV,
		liveness:        cfg.Liveness,
		stop:            make(chan struct{}),
		DeadCh:          make(chan struct{}),
	}
}

// Stop shuts down the DPD goroutine.
func (d *DPDHandler) Stop() {
	select {
	case <-d.stop:
	default:
		close(d.stop)
	}
}

// HandleACK should be called by the IKE receive loop when a NotifyRUThereAck is received.
func (d *DPDHandler) HandleACK(seq uint32) {
	// The receive loop records receipt; this is checked in Run via atomic.
	atomic.StoreUint32(&d.seq, seq|0x80000000) // high bit = ack received
}

// Run periodically sends R-U-THERE and waits for ACK. Closes DeadCh if no response.
func (d *DPDHandler) Run(interval, timeout time.Duration, maxRetries int) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	var lastRx uint64
	if d.liveness != nil {
		lastRx = d.liveness()
	}

	for {
		select {
		case <-d.stop:
			return
		case <-ticker.C:
			// Only probe an idle tunnel. If any traffic arrived since the last
			// tick, the peer is alive and we skip the probe (RFC 3706 on-demand).
			if d.liveness != nil {
				if cur := d.liveness(); cur != lastRx {
					lastRx = cur
					continue
				}
			}
			if err := d.probe(timeout, maxRetries); err != nil {
				if d.debug {
					log.Printf("[DPD] peer declared dead: %v", err)
				}
				if d.dead.CompareAndSwap(false, true) {
					close(d.DeadCh)
				}
				return
			}
			if d.liveness != nil {
				lastRx = d.liveness()
			}
		}
	}
}

func (d *DPDHandler) probe(timeout time.Duration, maxRetries int) error {
	seq := atomic.AddUint32(&d.seq, 1) & 0x7FFFFFFF

	var startRx uint64
	if d.liveness != nil {
		startRx = d.liveness()
	}

	for attempt := 0; attempt < maxRetries; attempt++ {
		if err := d.sendRUThere(seq); err != nil {
			return fmt.Errorf("sending R-U-THERE: %w", err)
		}

		deadline := time.Now().Add(timeout)
		for time.Now().Before(deadline) {
			time.Sleep(100 * time.Millisecond)
			// Any inbound traffic since the probe started proves liveness, even
			// if the peer never sends a DPD ACK (many L2TP servers don't).
			if d.liveness != nil && d.liveness() != startRx {
				return nil
			}
			stored := atomic.LoadUint32(&d.seq)
			if stored&0x80000000 != 0 && stored&0x7FFFFFFF == seq {
				atomic.StoreUint32(&d.seq, seq) // clear ack flag
				return nil
			}
			select {
			case <-d.stop:
				return nil
			default:
			}
		}
	}
	return fmt.Errorf("no R-U-THERE-ACK after %d attempts", maxRetries)
}

func (d *DPDHandler) sendRUThere(seq uint32) error {
	// Build NOTIFY payload: DOI=1, protocol=ISAKMP(1), SPI=cookies, type=R_U_THERE, data=seq
	seqBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(seqBytes, seq)

	spi := make([]byte, 16)
	copy(spi[:8], d.initiatorCookie[:])
	copy(spi[8:], d.responderCookie[:])

	notify := &NotifyPayload{
		DOI:        1,
		ProtocolID: ProtocolISAKMP,
		SPISize:    16,
		NotifyType: NotifyRUThere,
		SPI:        spi,
		NotifyData: seqBytes,
	}

	// Generate a fresh message ID for this informational exchange
	var msgID [4]byte
	binary.BigEndian.PutUint32(msgID[:], seq)

	pkt := &ISAKMPPacket{
		Header: ISAKMPHeader{
			InitiatorCookie: d.initiatorCookie,
			ResponderCookie: d.responderCookie,
			Version:         ISAKMPVersion,
			ExchangeType:    ExchangeInformational,
			Flags:           FlagEncryption,
			MessageID:       msgID,
		},
		Payloads: []Payload{notify},
	}

	data, err := pkt.Marshal()
	if err != nil {
		return err
	}

	// Encrypt payloads using current Phase 1 keys
	plain := data[ISAKMPHeaderSize:]
	block, err := NewCipher(d.encAlg, d.encKey)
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
	NewCBCEncrypter(block, d.iv).CryptBlocks(encrypted, padded)

	result := make([]byte, ISAKMPHeaderSize, ISAKMPHeaderSize+len(encrypted))
	copy(result, data[:ISAKMPHeaderSize])
	result = append(result, encrypted...)
	binary.BigEndian.PutUint32(result[24:28], uint32(len(result)))

	_, err = d.conn.WriteToUDP(result, d.serverAddr)
	return err
}
