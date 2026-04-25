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
	pppFrameCh   chan []byte   // PPP frames from data plane
	controlCh    chan []byte   // control messages from receive loop
	DisconnectCh chan struct{} // closed when server tears down the tunnel (StopCCN/CDN)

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

	// SCCRQ → SCCRP
	if err := c.sendAndAwait(c.sccrqAVPs(), MsgTypeSCCRP, 10*time.Second); err != nil {
		return fmt.Errorf("SCCRQ/SCCRP: %w", err)
	}

	// SCCCN (no response expected)
	if err := c.sendControlMessage(c.scccnAVPs()); err != nil {
		return fmt.Errorf("sending SCCCN: %w", err)
	}

	c.tunnelEstablished = true
	if c.debug {
		log.Printf("[L2TP] tunnel established: ourTID=%d peerTID=%d", c.ourTunnelID, c.peerTunnelID)
	}

	// ICRQ → ICRP
	if err := c.sendAndAwait(c.icrqAVPs(), MsgTypeICRP, 10*time.Second); err != nil {
		return fmt.Errorf("ICRQ/ICRP: %w", err)
	}

	// ICCN (no response expected)
	if err := c.sendControlMessage(c.iccnAVPs()); err != nil {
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

func (c *ControlPlane) sccrqAVPs() []*AVP {
	c.ourTunnelID = generateTunnelID()
	c.ourSessionID = 0
	return []*AVP{
		NewMessageTypeAVP(MsgTypeSCCRQ),
		NewProtocolVersionAVP(0x0100),
		NewFramingCapAVP(true, true),
		NewBearerCapAVP(true, true),
		NewTieBreakerAVP(),
		NewHostNameAVP("l2tpproxy"),
		NewVendorNameAVP("l2tpproxy"),
		NewFirmwareRevisionAVP(0),
		NewAssignedTunnelIDAVP(c.ourTunnelID),
		NewRxWindowSizeAVP(c.rxWindowSize),
	}
}

func (c *ControlPlane) scccnAVPs() []*AVP {
	return []*AVP{NewMessageTypeAVP(MsgTypeSCCCN)}
}

func (c *ControlPlane) icrqAVPs() []*AVP {
	c.ourSessionID = generateSessionID()
	return []*AVP{
		NewMessageTypeAVP(MsgTypeICRQ),
		NewAssignedSessionIDAVP(c.ourSessionID),
		NewCallSerialNumberAVP(1),
		NewMinimumBPSAVP(300),
		NewMaximumBPSAVP(100000000),
		NewBearerTypeAVP(true, true),
		NewFramingTypeAVP(true, true),
	}
}

func (c *ControlPlane) iccnAVPs() []*AVP {
	return []*AVP{
		NewMessageTypeAVP(MsgTypeICCN),
		NewConnectSpeedAVP(100000000),
		NewFramingTypeAVP(true, false),
	}
}

// sendAndAwait sends a control message, retransmits on a backoff timer, and
// returns as soon as the expected response arrives on controlCh, or errors on timeout.
func (c *ControlPlane) sendAndAwait(avps []*AVP, expectMsg uint16, timeout time.Duration) error {
	data, err := c.marshalControl(avps)
	if err != nil {
		return err
	}
	if err := c.sendFunc(data); err != nil {
		return err
	}

	stop := make(chan struct{})
	defer close(stop)
	go func() {
		interval := 1 * time.Second
		for {
			select {
			case <-time.After(interval):
				_ = c.sendFunc(data)
				interval *= 2
				if interval > 5*time.Second {
					interval = 5 * time.Second
				}
			case <-stop:
				return
			case <-c.done:
				return
			}
		}
	}()

	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		select {
		case msg := <-c.controlCh:
			if len(msg) > 0 && msg[0] == byte(expectMsg) {
				return nil
			}
		case <-deadline.C:
			return fmt.Errorf("timeout waiting for message type %d", expectMsg)
		case <-c.done:
			return fmt.Errorf("control plane closed")
		}
	}
}

func (c *ControlPlane) sendZLB() error {
	// Zero-Length Body ACK
	header := L2TPControlHeader{
		Length:    11, // header only (no AVPs)
		TunnelID:  c.peerTunnelID,
		SessionID: 0,
		Ns:        c.ns,
		Nr:        c.nr,
	}

	data := header.Marshal()
	return c.sendFunc(data)
}

func (c *ControlPlane) sendControlMessage(avps []*AVP) error {
	data, err := c.marshalControl(avps)
	if err != nil {
		return err
	}
	return c.sendFunc(data)
}

func (c *ControlPlane) marshalControl(avps []*AVP) ([]byte, error) {
	c.mu.Lock()
	ns := c.ns
	c.ns++
	c.mu.Unlock()

	var avpData []byte
	for _, avp := range avps {
		raw, err := avp.Marshal()
		if err != nil {
			return nil, fmt.Errorf("marshaling AVP: %w", err)
		}
		avpData = append(avpData, raw...)
	}

	header := L2TPControlHeader{
		Length:    uint16(11 + len(avpData)), // 11-byte header + AVPs
		TunnelID:  c.peerTunnelID,
		SessionID: 0,
		Ns:        ns,
		Nr:        c.nr,
	}

	data := header.Marshal()
	data = append(data, avpData...)

	if c.debug {
		msgType := uint16(0)
		if len(avps) > 0 && avps[0].AttrType == AVPTypeMessageType {
			msgType = avps[0].GetUint16()
		}
		log.Printf("[L2TP] sending message type=%d ns=%d nr=%d len=%d", msgType, ns, c.nr, len(data))
	}
	return data, nil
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
// RFC 2661 §4.1: flags are 8 bits, then Length is 16 bits, then Tunnel ID, Session ID, Ns, Nr.
func (h *L2TPControlHeader) Marshal() []byte {
	// Byte 0: T=1, L=1, x=0, x=0, S=1, x=0, Ver=2 → 1100_1010 = 0xCA
	// Byte 1-2: Length (big-endian 16 bits)
	// Byte 3-4: Tunnel ID
	// Byte 5-6: Session ID
	// Byte 7-8: Ns
	// Byte 9-10: Nr
	buf := make([]byte, 11)
	buf[0] = 0xCA // T=1, L=1, S=1, Ver=2
	binary.BigEndian.PutUint16(buf[1:3], h.Length)
	binary.BigEndian.PutUint16(buf[3:5], h.TunnelID)
	binary.BigEndian.PutUint16(buf[5:7], h.SessionID)
	binary.BigEndian.PutUint16(buf[7:9], h.Ns)
	binary.BigEndian.PutUint16(buf[9:11], h.Nr)
	return buf
}

// HeaderLen returns the header length based on flags.
func (h *L2TPControlHeader) HeaderLen() int {
	return 11 // flags(1) + length(2) + tunnelID(2) + sessionID(2) + ns(2) + nr(2)
}

// UnmarshalControlHeader parses an L2TP control header.
func UnmarshalControlHeader(data []byte) (*L2TPControlHeader, error) {
	if len(data) < 11 {
		return nil, fmt.Errorf("L2TP control header too short: %d", len(data))
	}

	// Byte 0: flags (T, L, S, Ver)
	flags := data[0]

	// Check T bit (must be 1 for control)
	if flags&0x80 == 0 {
		return nil, fmt.Errorf("not a control message")
	}

	h := &L2TPControlHeader{
		Length:    binary.BigEndian.Uint16(data[1:3]),
		TunnelID:  binary.BigEndian.Uint16(data[3:5]),
		SessionID: binary.BigEndian.Uint16(data[5:7]),
	}

	// Check S bit for sequence numbers (bit 4 of flags byte)
	if flags&0x08 != 0 {
		if len(data) >= 11 {
			h.Ns = binary.BigEndian.Uint16(data[7:9])
			h.Nr = binary.BigEndian.Uint16(data[9:11])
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
