package l2tp

import (
	"encoding/binary"
	"fmt"
	"log"
	"sync"
	"time"
)

// ControlPlane manages the L2TP tunnel and session establishment.
type ControlPlane struct {
	mu sync.Mutex

	// Send function — wraps data in ESP and sends to server
	sendFunc func([]byte) error
	// Receive function — receives decrypted L2TP data from ESP
	recvFunc func() ([]byte, error)
	debug    bool

	// Tunnel state
	ourTunnelID   uint16
	peerTunnelID  uint16
	ourSessionID  uint16
	peerSessionID uint16

	// Sequence numbers
	ns uint16 // our send sequence
	nr uint16 // expected receive sequence

	// Window
	rxWindowSize uint16
	txWindowSize uint16

	// State
	tunnelEstablished  bool
	sessionEstablished bool

	// Channels
	pppFrameCh   chan []byte    // PPP frames from data plane
	controlCh    chan []byte    // control messages from receive loop
	DisconnectCh chan struct{}  // closed when server tears down the tunnel (StopCCN/CDN)

	done chan struct{}
}

// ControlPlaneConfig holds configuration for the L2TP control plane.
type ControlPlaneConfig struct {
	SendFunc func([]byte) error
	RecvFunc func() ([]byte, error)
	Debug    bool
}

// NewControlPlane creates a new L2TP control plane.
func NewControlPlane(cfg ControlPlaneConfig) *ControlPlane {
	return &ControlPlane{
		sendFunc:     cfg.SendFunc,
		recvFunc:     cfg.RecvFunc,
		debug:        cfg.Debug,
		rxWindowSize: 4,
		txWindowSize: 4,
		pppFrameCh:   make(chan []byte, 64),
		controlCh:    make(chan []byte, 16),
		DisconnectCh: make(chan struct{}),
		done:         make(chan struct{}),
	}
}

// Run executes the full L2TP handshake: SCCRQ → SCCRP → SCCCN → ICRQ → ICRP → ICCN.
func (c *ControlPlane) Run() error {
	// Start receive loop
	go c.recvLoop()

	// SCCRQ
	if err := c.sendSCCRQ(); err != nil {
		return fmt.Errorf("sending SCCRQ: %w", err)
	}

	// Wait for SCCRP
	if err := c.waitForMessage(MsgTypeSCCRP, 5*time.Second); err != nil {
		return fmt.Errorf("waiting for SCCRP: %w", err)
	}

	// SCCCN
	if err := c.sendSCCCN(); err != nil {
		return fmt.Errorf("sending SCCCN: %w", err)
	}

	c.tunnelEstablished = true
	if c.debug {
		log.Printf("[L2TP] tunnel established: ourTID=%d peerTID=%d", c.ourTunnelID, c.peerTunnelID)
	}

	// ICRQ
	if err := c.sendICRQ(); err != nil {
		return fmt.Errorf("sending ICRQ: %w", err)
	}

	// Wait for ICRP
	if err := c.waitForMessage(MsgTypeICRP, 5*time.Second); err != nil {
		return fmt.Errorf("waiting for ICRP: %w", err)
	}

	// ICCN
	if err := c.sendICCN(); err != nil {
		return fmt.Errorf("sending ICCN: %w", err)
	}

	c.sessionEstablished = true
	if c.debug {
		log.Printf("[L2TP] session established: ourSID=%d peerSID=%d", c.ourSessionID, c.peerSessionID)
	}

	return nil
}

// GetPPPFrameChannel returns the channel for receiving PPP data frames.
func (c *ControlPlane) GetPPPFrameChannel() <-chan []byte {
	return c.pppFrameCh
}

// SendDataFrame sends a PPP frame as an L2TP data message.
func (c *ControlPlane) SendDataFrame(pppFrame []byte) error {
	c.mu.Lock()
	ns := c.ns
	c.ns++
	c.mu.Unlock()

	frame := EncodeDataFrame(c.peerTunnelID, c.peerSessionID, ns, 0, pppFrame)
	return c.sendFunc(frame)
}

// Shutdown closes the control plane.
func (c *ControlPlane) Shutdown() {
	select {
	case <-c.done:
	default:
		close(c.done)
	}
}

// --- Send helpers ---

func (c *ControlPlane) sendSCCRQ() error {
	c.ourTunnelID = generateTunnelID()
	c.ourSessionID = 0

	avps := []*AVP{
		NewMessageTypeAVP(MsgTypeSCCRQ),
		NewProtocolVersionAVP(0x0100), // version 1.0
		NewFramingCapAVP(true, true),
		NewBearerCapAVP(true, true),
		NewHostNameAVP("l2tpproxy"),
		NewAssignedTunnelIDAVP(c.ourTunnelID),
		NewRxWindowSizeAVP(c.rxWindowSize),
	}

	return c.sendControlMessage(avps)
}

func (c *ControlPlane) sendSCCCN() error {
	avps := []*AVP{
		NewMessageTypeAVP(MsgTypeSCCCN),
	}

	return c.sendControlMessage(avps)
}

func (c *ControlPlane) sendICRQ() error {
	c.ourSessionID = generateSessionID()

	avps := []*AVP{
		NewMessageTypeAVP(MsgTypeICRQ),
		NewAssignedSessionIDAVP(c.ourSessionID),
		NewCallSerialNumberAVP(1),
		NewMinimumBPSAVP(300),
		NewMaximumBPSAVP(100000000),
		NewBearerTypeAVP(true, true),
		NewFramingTypeAVP(true, true),
	}

	return c.sendControlMessage(avps)
}

func (c *ControlPlane) sendICCN() error {
	avps := []*AVP{
		NewMessageTypeAVP(MsgTypeICCN),
		NewConnectSpeedAVP(100000000),
		NewFramingTypeAVP(true, false), // sync
	}

	return c.sendControlMessage(avps)
}

func (c *ControlPlane) sendZLB() error {
	// Zero-Length Body ACK
	header := L2TPControlHeader{
		Length:     0, // will be set
		TunnelID:   c.peerTunnelID,
		SessionID:  0,
		Ns:         c.ns,
		Nr:         c.nr,
	}

	data := header.Marshal()
	// ZLB has no AVPs, length = header size (12 bytes with L=1, S=1)
	binary.BigEndian.PutUint16(data[2:4], uint16(len(data)))

	return c.sendFunc(data)
}

func (c *ControlPlane) sendControlMessage(avps []*AVP) error {
	c.mu.Lock()
	ns := c.ns
	c.ns++
	c.mu.Unlock()

	// Marshal AVPs
	var avpData []byte
	for _, avp := range avps {
		raw, err := avp.Marshal()
		if err != nil {
			return fmt.Errorf("marshaling AVP: %w", err)
		}
		avpData = append(avpData, raw...)
	}

	header := L2TPControlHeader{
		Length:    uint16(12 + len(avpData)), // 12 = header with L=1, S=1
		TunnelID:  c.peerTunnelID,
		SessionID: 0,
		Ns:        ns,
		Nr:        c.nr,
	}

	data := header.Marshal()
	data = append(data, avpData...)

	// Update length
	binary.BigEndian.PutUint16(data[2:4], header.Length)

	if c.debug {
		msgType := uint16(0)
		if len(avps) > 0 && avps[0].AttrType == AVPTypeMessageType {
			msgType = avps[0].GetUint16()
		}
		log.Printf("[L2TP] sending message type=%d ns=%d nr=%d len=%d", msgType, ns, c.nr, len(data))
	}

	// Retransmit logic
	return c.sendWithRetransmit(data)
}

func (c *ControlPlane) sendWithRetransmit(data []byte) error {
	interval := 1 * time.Second
	maxRetries := 5

	for attempt := 0; attempt <= maxRetries; attempt++ {
		if err := c.sendFunc(data); err != nil {
			return err
		}

		if attempt < maxRetries {
			// Wait for response or timeout
			select {
			case <-time.After(interval):
				interval *= 2
				if interval > 5*time.Second {
					interval = 5 * time.Second
				}
			case <-c.done:
				return fmt.Errorf("control plane closed")
			}
		}
	}

	return fmt.Errorf("max retransmits exceeded")
}

// --- Receive loop ---

func (c *ControlPlane) recvLoop() {
	for {
		select {
		case <-c.done:
			return
		default:
		}

		data, err := c.recvFunc()
		if err != nil {
			select {
			case <-c.done:
				return
			default:
				if c.debug {
					log.Printf("[L2TP] recv error: %v", err)
				}
				continue
			}
		}

		if len(data) < 6 {
			continue
		}

		// Check if control message (T bit set)
		if data[0]&0x80 != 0 {
			c.handleControlMessage(data)
		} else {
			c.handleDataMessage(data)
		}
	}
}

func (c *ControlPlane) handleControlMessage(data []byte) {
	hdr, err := UnmarshalControlHeader(data)
	if err != nil {
		if c.debug {
			log.Printf("[L2TP] error parsing control header: %v", err)
		}
		return
	}

	// Update peer's tunnel ID if we don't have it yet
	if c.peerTunnelID == 0 && hdr.TunnelID != 0 {
		c.peerTunnelID = hdr.TunnelID
	}

	// Update Nr (peer's expected receive sequence)
	c.mu.Lock()
	c.nr = hdr.Ns + 1
	c.mu.Unlock()

	// Parse AVPs
	avpData := data[hdr.HeaderLen():]
	avps, err := ParseAVPs(avpData)
	if err != nil {
		if c.debug {
			log.Printf("[L2TP] error parsing AVPs: %v", err)
		}
		return
	}

	// Find message type
	msgTypeAVP := FindAVP(avps, AVPTypeMessageType)
	if msgTypeAVP == nil {
		if c.debug {
			log.Printf("[L2TP] control message without message type")
		}
		return
	}

	msgType := msgTypeAVP.GetUint16()

	if c.debug {
		log.Printf("[L2TP] received message type=%d ns=%d nr=%d", msgType, hdr.Ns, hdr.Nr)
	}

	switch msgType {
	case MsgTypeSCCRP:
		c.handleSCCRP(avps)
	case MsgTypeICRP:
		c.handleICRP(avps)
	case MsgTypeStopCCN:
		c.handleStopCCN(avps)
	case MsgTypeHello:
		// Send ZLB ack
		c.sendZLB()
	case MsgTypeCDN:
		c.handleCDN(avps)
	default:
		// Send ZLB ack for unknown messages
		c.sendZLB()
	}
}

func (c *ControlPlane) handleSCCRP(avps []*AVP) {
	if tid := FindAVP(avps, AVPTypeAssignedTunnelID); tid != nil {
		c.peerTunnelID = tid.GetUint16()
	}
	if ws := FindAVP(avps, AVPTypeRxWindowSize); ws != nil {
		c.txWindowSize = ws.GetUint16()
	}

	c.sendZLB()

	select {
	case c.controlCh <- []byte{MsgTypeSCCRP}:
	default:
	}
}

func (c *ControlPlane) handleICRP(avps []*AVP) {
	if sid := FindAVP(avps, AVPTypeAssignedSessionID); sid != nil {
		c.peerSessionID = sid.GetUint16()
	}

	c.sendZLB()

	select {
	case c.controlCh <- []byte{MsgTypeICRP}:
	default:
	}
}

func (c *ControlPlane) handleStopCCN(avps []*AVP) {
	if c.debug {
		rc := FindAVP(avps, AVPTypeResultCode)
		if rc != nil {
			log.Printf("[L2TP] StopCCN: result=%d", rc.GetUint16())
		}
	}
	c.tunnelEstablished = false
	c.sessionEstablished = false
	select {
	case <-c.DisconnectCh:
	default:
		close(c.DisconnectCh)
	}
	c.Shutdown()
}

func (c *ControlPlane) handleCDN(avps []*AVP) {
	if c.debug {
		rc := FindAVP(avps, AVPTypeResultCode)
		if rc != nil {
			log.Printf("[L2TP] CDN: result=%d", rc.GetUint16())
		}
	}
	c.sessionEstablished = false
	// CDN tears down the session but not the tunnel. Signal disconnect so
	// manager can reconnect; a new ICRQ would be needed to reuse the tunnel.
	select {
	case <-c.DisconnectCh:
	default:
		close(c.DisconnectCh)
	}
}

func (c *ControlPlane) handleDataMessage(data []byte) {
	// Parse data frame header
	_, _, _, _, payload, err := DecodeDataFrame(data)
	if err != nil {
		if c.debug {
			log.Printf("[L2TP] error decoding data frame: %v", err)
		}
		return
	}

	// Send PPP frame to PPP layer
	select {
	case c.pppFrameCh <- payload:
	default:
		if c.debug {
			log.Printf("[L2TP] PPP frame channel full, dropping")
		}
	}
}

func (c *ControlPlane) waitForMessage(msgType uint16, timeout time.Duration) error {
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	for {
		select {
		case msg := <-c.controlCh:
			if len(msg) > 0 && msg[0] == byte(msgType) {
				return nil
			}
		case <-timer.C:
			return fmt.Errorf("timeout waiting for message type %d", msgType)
		case <-c.done:
			return fmt.Errorf("control plane closed")
		}
	}
}

// --- L2TP Control Header ---

// L2TPControlHeader represents an L2TP control message header.
type L2TPControlHeader struct {
	Length    uint16
	TunnelID  uint16
	SessionID uint16
	Ns        uint16
	Nr        uint16
}

// Marshal serializes the control header.
func (h *L2TPControlHeader) Marshal() []byte {
	// T=1, L=1, S=1, Ver=2 → 0xC802
	// Wait, let me re-check the bit layout:
	// Bit 0: T (1 = control)
	// Bit 1: L (1 = length present)
	// Bit 2: reserved
	// Bit 3: reserved
	// Bit 4: S (1 = sequence present)
	// Bit 5: reserved
	// Bits 6-7: Ver (2)
	flags := uint16(0xC802) // T=1, L=1, S=1, Ver=2

	buf := make([]byte, 12)
	binary.BigEndian.PutUint16(buf[0:2], flags)
	binary.BigEndian.PutUint16(buf[2:4], h.Length)
	binary.BigEndian.PutUint16(buf[4:6], h.TunnelID)
	binary.BigEndian.PutUint16(buf[6:8], h.SessionID)
	binary.BigEndian.PutUint16(buf[8:10], h.Ns)
	binary.BigEndian.PutUint16(buf[10:12], h.Nr)
	return buf
}

// HeaderLen returns the header length based on flags.
func (h *L2TPControlHeader) HeaderLen() int {
	return 12 // with L=1, S=1
}

// UnmarshalControlHeader parses an L2TP control header.
func UnmarshalControlHeader(data []byte) (*L2TPControlHeader, error) {
	if len(data) < 12 {
		return nil, fmt.Errorf("L2TP control header too short: %d", len(data))
	}

	flags := binary.BigEndian.Uint16(data[0:2])

	// Check T bit (must be 1 for control)
	if flags&0x8000 == 0 {
		return nil, fmt.Errorf("not a control message")
	}

	h := &L2TPControlHeader{
		Length:    binary.BigEndian.Uint16(data[2:4]),
		TunnelID:  binary.BigEndian.Uint16(data[4:6]),
		SessionID: binary.BigEndian.Uint16(data[6:8]),
	}

	// Check S bit for sequence numbers
	if flags&0x0800 != 0 {
		if len(data) >= 12 {
			h.Ns = binary.BigEndian.Uint16(data[8:10])
			h.Nr = binary.BigEndian.Uint16(data[10:12])
		}
	}

	return h, nil
}

// --- ID generation ---

var (
	tunnelIDCounter  uint16
	sessionIDCounter uint16
	idMu             sync.Mutex
)

func generateTunnelID() uint16 {
	idMu.Lock()
	defer idMu.Unlock()
	tunnelIDCounter++
	if tunnelIDCounter == 0 {
		tunnelIDCounter = 1
	}
	return tunnelIDCounter
}

func generateSessionID() uint16 {
	idMu.Lock()
	defer idMu.Unlock()
	sessionIDCounter++
	if sessionIDCounter == 0 {
		sessionIDCounter = 1
	}
	return sessionIDCounter
}
