package l2tp

import (
	"crypto/rand"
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

	// Small delay to allow server to initialize L2TP after IKE Phase 2
	time.Sleep(100 * time.Millisecond)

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
	if err := c.sendSessionControlMessage(c.iccnAVPs()); err != nil {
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
	// Data frames are unsequenced (S=0) and must not consume the control
	// channel's Ns space.
	frame := EncodeDataFrame(c.peerTunnelID, c.peerSessionID, pppFrame)
	return c.sendFunc(frame)
}

// Disconnect gracefully tears down the session and tunnel by sending CDN then
// StopCCN, so the server releases our session immediately instead of waiting for
// a keepalive timeout (which otherwise leaves stale sessions and can exhaust an
// account's concurrent-session limit). Then it closes the control plane.
func (c *ControlPlane) Disconnect() {
	c.mu.Lock()
	sessionUp := c.sessionEstablished
	tunnelUp := c.tunnelEstablished
	c.mu.Unlock()

	if sessionUp {
		if err := c.sendSessionControlMessage(c.cdnAVPs()); err != nil && c.debug {
			log.Printf("[L2TP] CDN send error: %v", err)
		}
	}
	if tunnelUp {
		if err := c.sendControlMessage(c.stopCCNAVPs()); err != nil && c.debug {
			log.Printf("[L2TP] StopCCN send error: %v", err)
		}
	}
	c.Shutdown()
}

// Shutdown closes the control plane.
func (c *ControlPlane) Shutdown() {
	select {
	case <-c.done:
	default:
		close(c.done)
	}
}

// cdnAVPs builds a Call-Disconnect-Notify (RFC 2661 §6.11): Message Type,
// Result Code (1 = general request to clear), and our Assigned Session ID.
func (c *ControlPlane) cdnAVPs() []*AVP {
	return []*AVP{
		NewMessageTypeAVP(MsgTypeCDN),
		NewResultCodeAVP(1, 0, ""),
		NewAssignedSessionIDAVP(c.ourSessionID),
	}
}

// stopCCNAVPs builds a Stop-Control-Connection-Notification (RFC 2661 §6.7):
// Message Type, Result Code (1), and our Assigned Tunnel ID.
func (c *ControlPlane) stopCCNAVPs() []*AVP {
	return []*AVP{
		NewMessageTypeAVP(MsgTypeStopCCN),
		NewResultCodeAVP(1, 0, ""),
		NewAssignedTunnelIDAVP(c.ourTunnelID),
	}
}

// --- Send helpers ---

func (c *ControlPlane) sccrqAVPs() []*AVP {
	c.ourTunnelID = generateTunnelID()
	c.ourSessionID = 0
	// AVP order per RFC 2661 §6.1 (numerical by attribute type).
	// Tie Breaker (5) omitted: optional, Windows L2TP/IPsec client doesn't send it.
	avps := []*AVP{
		NewMessageTypeAVP(MsgTypeSCCRQ),
		NewProtocolVersionAVP(0x0100),
		NewFramingCapAVP(true, true),
		NewBearerCapAVP(true, true),
		NewFirmwareRevisionAVP(0x0100),
		NewHostNameAVP("l2tpproxy"),
		NewVendorNameAVP("Microsoft"),
		NewAssignedTunnelIDAVP(c.ourTunnelID),
		NewRxWindowSizeAVP(c.rxWindowSize),
	}
	if c.debug {
		log.Printf("[L2TP] SCCRQ AVPs:")
		for _, avp := range avps {
			log.Printf("[L2TP]   type=%d mandatory=%v len=%d", avp.AttrType, avp.Mandatory, len(avp.Value))
		}
	}
	return avps
}

func (c *ControlPlane) scccnAVPs() []*AVP {
	return []*AVP{NewMessageTypeAVP(MsgTypeSCCCN)}
}

func (c *ControlPlane) icrqAVPs() []*AVP {
	c.ourSessionID = generateSessionID()
	return []*AVP{
		// RFC 2661: ICRQ requires only Message Type, Assigned Session ID, and
		// Call Serial Number. Minimum/Maximum BPS are OCRQ AVPs and don't belong
		// here; sent Mandatory they make strict servers (non-MikroTik) reply
		// StopCCN "no handler for attr 16 (Minimum BPS)".
		NewMessageTypeAVP(MsgTypeICRQ),
		NewAssignedSessionIDAVP(c.ourSessionID),
		NewCallSerialNumberAVP(1),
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
	data, err := c.marshalControl(avps, 0)
	if err != nil {
		return err
	}
	if c.debug {
		log.Printf("[L2TP] sendAndAwait: waiting for message type %d, timeout=%v", expectMsg, timeout)
	}
	if err := c.sendFunc(data); err != nil {
		return err
	}

	stop := make(chan struct{})
	defer close(stop)
	retxCount := 0
	go func() {
		interval := 1 * time.Second
		for {
			select {
			case <-time.After(interval):
				retxCount++
				if c.debug {
					log.Printf("[L2TP] retransmitting (attempt %d) interval=%v", retxCount, interval)
				}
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
			if len(msg) > 0 {
				if c.debug {
					log.Printf("[L2TP] received message type %d (expected %d)", msg[0], expectMsg)
				}
				if msg[0] == byte(expectMsg) {
					return nil
				}
			}
		case <-deadline.C:
			if c.debug {
				log.Printf("[L2TP] timeout after %d retransmissions", retxCount)
			}
			return fmt.Errorf("timeout waiting for message type %d", expectMsg)
		case <-c.done:
			return fmt.Errorf("control plane closed")
		}
	}
}

func (c *ControlPlane) sendZLB() error {
	// Zero-Length Body ACK
	header := L2TPControlHeader{
		Length:    12, // header only (no AVPs)
		TunnelID:  c.peerTunnelID,
		SessionID: 0,
		Ns:        c.ns,
		Nr:        c.nr,
	}

	data := header.Marshal()
	return c.sendFunc(data)
}

func (c *ControlPlane) sendControlMessage(avps []*AVP) error {
	data, err := c.marshalControl(avps, 0)
	if err != nil {
		return err
	}
	return c.sendFunc(data)
}

// sendSessionControlMessage sends a control message addressed to the peer's
// session (RFC 2661 §3.1: ICCN and CDN carry the peer's Session ID in the header).
func (c *ControlPlane) sendSessionControlMessage(avps []*AVP) error {
	data, err := c.marshalControl(avps, c.peerSessionID)
	if err != nil {
		return err
	}
	return c.sendFunc(data)
}

func (c *ControlPlane) marshalControl(avps []*AVP, sessionID uint16) ([]byte, error) {
	c.mu.Lock()
	ns := c.ns
	c.ns++
	c.mu.Unlock()

	var avpData []byte
	for i, avp := range avps {
		raw, err := avp.Marshal()
		if err != nil {
			return nil, fmt.Errorf("marshaling AVP %d: %w", i, err)
		}
		avpData = append(avpData, raw...)
	}

	header := L2TPControlHeader{
		Length:    uint16(12 + len(avpData)), // 12-byte header + AVPs
		TunnelID:  c.peerTunnelID,
		SessionID: sessionID,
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
		log.Printf("[L2TP] sending message type=%d ns=%d nr=%d len=%d avpCount=%d peerTID=%d", msgType, ns, c.nr, len(data), len(avps), c.peerTunnelID)
		for i, avp := range avps {
			log.Printf("[L2TP]   avp[%d]: type=%d mandatory=%v len=%d", i, avp.AttrType, avp.Mandatory, len(avp.Value))
		}
	}
	return data, nil
}

// --- Receive loop ---

func (c *ControlPlane) recvLoop() {
	if c.debug {
		log.Printf("[L2TP] recvLoop started")
	}
	for {
		select {
		case <-c.done:
			if c.debug {
				log.Printf("[L2TP] recvLoop closing")
			}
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
			if c.debug {
				log.Printf("[L2TP] received short packet: %d bytes", len(data))
			}
			continue
		}

		// Check if control message (T bit set)
		if data[0]&0x80 != 0 {
			if c.debug {
				log.Printf("[L2TP] received control message: %d bytes, flags=0x%02x", len(data), data[0])
			}
			c.handleControlMessage(data)
		} else {
			if c.debug {
				log.Printf("[L2TP] received data message: %d bytes", len(data))
			}
			c.handleDataMessage(data)
		}
	}
}

func (c *ControlPlane) handleControlMessage(data []byte) {
	if c.debug {
		log.Printf("[L2TP] handleControlMessage: received %d bytes, T=1 (control)", len(data))
	}
	hdr, err := UnmarshalControlHeader(data)
	if err != nil {
		if c.debug {
			log.Printf("[L2TP] error parsing control header: %v", err)
		}
		return
	}

	if c.debug {
		log.Printf("[L2TP] control header: len=%d tunnelID=%d sessionID=%d ns=%d nr=%d", hdr.Length, hdr.TunnelID, hdr.SessionID, hdr.Ns, hdr.Nr)
	}

	// Update peer's tunnel ID if we don't have it yet
	if c.peerTunnelID == 0 && hdr.TunnelID != 0 {
		c.peerTunnelID = hdr.TunnelID
		if c.debug {
			log.Printf("[L2TP] discovered peer tunnel ID: %d", c.peerTunnelID)
		}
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

	if c.debug {
		log.Printf("[L2TP] parsed %d AVPs", len(avps))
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
		log.Printf("[L2TP] received message type=%d ns=%d nr=%d avpCount=%d", msgType, hdr.Ns, hdr.Nr, len(avps))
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
	if c.debug {
		log.Printf("[L2TP] SCCRP received with %d AVPs:", len(avps))
		for _, avp := range avps {
			switch avp.AttrType {
			case AVPTypeAssignedTunnelID:
				log.Printf("[L2TP]   type=%d (AssignedTunnelID) value=%d", avp.AttrType, avp.GetUint16())
			case AVPTypeRxWindowSize:
				log.Printf("[L2TP]   type=%d (RxWindowSize) value=%d", avp.AttrType, avp.GetUint16())
			case AVPTypeResultCode:
				log.Printf("[L2TP]   type=%d (ResultCode) len=%d", avp.AttrType, len(avp.Value))
			default:
				log.Printf("[L2TP]   type=%d len=%d", avp.AttrType, len(avp.Value))
			}
		}
	}
	if tid := FindAVP(avps, AVPTypeAssignedTunnelID); tid != nil {
		c.peerTunnelID = tid.GetUint16()
		if c.debug {
			log.Printf("[L2TP] Peer tunnel ID set to %d", c.peerTunnelID)
		}
	}
	if ws := FindAVP(avps, AVPTypeRxWindowSize); ws != nil {
		c.txWindowSize = ws.GetUint16()
		if c.debug {
			log.Printf("[L2TP] Peer RxWindowSize set to %d", c.txWindowSize)
		}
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
// RFC 2661 §3.1: flags/ver is 2 bytes, then Length(2), TunnelID(2), SessionID(2), Ns(2), Nr(2).
func (h *L2TPControlHeader) Marshal() []byte {
	buf := make([]byte, 12)
	buf[0] = 0xC8 // T=1, L=1, S=1, O=0, P=0
	buf[1] = 0x02 // reserved(4) + Ver=2
	binary.BigEndian.PutUint16(buf[2:4], h.Length)
	binary.BigEndian.PutUint16(buf[4:6], h.TunnelID)
	binary.BigEndian.PutUint16(buf[6:8], h.SessionID)
	binary.BigEndian.PutUint16(buf[8:10], h.Ns)
	binary.BigEndian.PutUint16(buf[10:12], h.Nr)
	return buf
}

// HeaderLen returns the header length based on flags.
func (h *L2TPControlHeader) HeaderLen() int {
	return 12 // flags/ver(2) + length(2) + tunnelID(2) + sessionID(2) + ns(2) + nr(2)
}

// UnmarshalControlHeader parses an L2TP control header.
func UnmarshalControlHeader(data []byte) (*L2TPControlHeader, error) {
	if len(data) < 12 {
		return nil, fmt.Errorf("L2TP control header too short: %d", len(data))
	}

	flags := data[0]

	if flags&0x80 == 0 {
		return nil, fmt.Errorf("not a control message")
	}

	h := &L2TPControlHeader{
		Length:    binary.BigEndian.Uint16(data[2:4]),
		TunnelID:  binary.BigEndian.Uint16(data[4:6]),
		SessionID: binary.BigEndian.Uint16(data[6:8]),
	}

	if flags&0x08 != 0 {
		h.Ns = binary.BigEndian.Uint16(data[8:10])
		h.Nr = binary.BigEndian.Uint16(data[10:12])
	}

	return h, nil
}

// --- ID generation ---

func generateTunnelID() uint16 {
	var b [2]byte
	rand.Read(b[:])
	id := binary.BigEndian.Uint16(b[:])
	if id == 0 {
		id = 1
	}
	return id
}

func generateSessionID() uint16 {
	var b [2]byte
	rand.Read(b[:])
	id := binary.BigEndian.Uint16(b[:])
	if id == 0 {
		id = 1
	}
	return id
}
