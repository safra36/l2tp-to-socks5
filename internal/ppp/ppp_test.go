package ppp

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
)

func TestFrameEncodeDecode(t *testing.T) {
	data := []byte{0x01, 0x02, 0x03, 0x04}
	frame := EncodeFrame(ProtoLCP, data)

	if frame[0] != 0xFF || frame[1] != 0x03 {
		t.Errorf("header = %02x %02x, want ff 03", frame[0], frame[1])
	}

	proto := binary.BigEndian.Uint16(frame[2:4])
	if proto != ProtoLCP {
		t.Errorf("protocol = 0x%04x, want 0x%04x", proto, ProtoLCP)
	}

	decoded, payload, err := DecodeFrame(frame)
	if err != nil {
		t.Fatalf("DecodeFrame: %v", err)
	}
	if decoded != ProtoLCP {
		t.Errorf("decoded protocol = 0x%04x, want 0x%04x", decoded, ProtoLCP)
	}
	if !bytes.Equal(payload, data) {
		t.Errorf("payload = %x, want %x", payload, data)
	}
}

func TestLCPMessageMarshalUnmarshal(t *testing.T) {
	msg := &LCPMessage{
		Code: LCPCodeConfigureRequest,
		ID:   42,
		Data: []byte{0x01, 0x04, 0x05, 0x78}, // MRU option: type=1, len=4, value=1400
	}

	data := msg.Marshal()

	parsed, err := UnmarshalLCPMessage(data)
	if err != nil {
		t.Fatalf("UnmarshalLCPMessage: %v", err)
	}

	if parsed.Code != LCPCodeConfigureRequest {
		t.Errorf("code = %d, want %d", parsed.Code, LCPCodeConfigureRequest)
	}
	if parsed.ID != 42 {
		t.Errorf("id = %d, want 42", parsed.ID)
	}
}

func TestLCPOptionsParse(t *testing.T) {
	opts := []LCPOption{
		{Type: LCPOptMRU, Data: []byte{0x05, 0x78}}, // 1400
		{Type: LCPOptMagicNumber, Data: []byte{0xDE, 0xAD, 0xBE, 0xEF}},
	}

	data := BuildLCPOptions(opts)
	parsed, err := ParseLCPOptions(data)
	if err != nil {
		t.Fatalf("ParseLCPOptions: %v", err)
	}

	if len(parsed) != 2 {
		t.Fatalf("parsed %d options, want 2", len(parsed))
	}

	if parsed[0].Type != LCPOptMRU {
		t.Errorf("option 0 type = %d, want %d", parsed[0].Type, LCPOptMRU)
	}

	mru := binary.BigEndian.Uint16(parsed[0].Data)
	if mru != 1400 {
		t.Errorf("MRU = %d, want 1400", mru)
	}
}

func TestCHAPResponse(t *testing.T) {
	// Known CHAP response computation
	id := byte(42)
	password := "testpass"
	challenge := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}

	// MD5(id | password | challenge)
	// We can verify the response is 16 bytes (MD5 output)
	auth := NewAuthNegotiator("user", password, false)
	challengeData := make([]byte, 1+len(challenge))
	challengeData[0] = byte(len(challenge))
	copy(challengeData[1:], challenge)

	resp, err := auth.handleCHAPChallenge(id, challengeData)
	if err != nil {
		t.Fatalf("handleCHAPChallenge: %v", err)
	}

	// Response should be a PPP frame with ProtoCHAP
	proto := binary.BigEndian.Uint16(resp[2:4])
	if proto != ProtoCHAP {
		t.Errorf("protocol = 0x%04x, want 0x%04x", proto, ProtoCHAP)
	}

	// Inner message: code=2 (response), id=42
	inner := resp[4:]
	if inner[0] != CHAPCodeResponse {
		t.Errorf("code = %d, want %d", inner[0], CHAPCodeResponse)
	}
	if inner[1] != id {
		t.Errorf("id = %d, want %d", inner[1], id)
	}
}

func TestPAPRequest(t *testing.T) {
	auth := NewAuthNegotiator("myuser", "mypass", false)
	req := auth.BuildPAPRequest(1)

	proto := binary.BigEndian.Uint16(req[2:4])
	if proto != ProtoPAP {
		t.Errorf("protocol = 0x%04x, want 0x%04x", proto, ProtoPAP)
	}

	inner := req[4:]
	if inner[0] != PAPCodeAuthenticateRequest {
		t.Errorf("code = %d, want %d", inner[0], PAPCodeAuthenticateRequest)
	}

	// Parse: peer-id-len + peer-id + passwd-len + passwd
	idLen := int(inner[4])
	username := string(inner[5 : 5+idLen])
	if username != "myuser" {
		t.Errorf("username = %q, want %q", username, "myuser")
	}
}

func TestIPCPConfigureRequest(t *testing.T) {
	n := NewIPCPNegotiator(false)
	req := n.BuildConfigureRequest(1)

	proto := binary.BigEndian.Uint16(req[2:4])
	if proto != ProtoIPCP {
		t.Errorf("protocol = 0x%04x, want 0x%04x", proto, ProtoIPCP)
	}

	inner := req[4:]
	if inner[0] != IPCPCodeConfigureRequest {
		t.Errorf("code = %d, want %d", inner[0], IPCPCodeConfigureRequest)
	}
}

func TestIPCPNak(t *testing.T) {
	n := NewIPCPNegotiator(false)

	// Build a Nak with assigned IP
	nakOpts := []LCPOption{
		{Type: IPCPoptIPAddress, Data: net.ParseIP("10.0.0.5").To4()},
		{Type: IPCPoptPrimaryDNS, Data: net.ParseIP("8.8.8.8").To4()},
		{Type: IPCPoptSecondaryDNS, Data: net.ParseIP("1.1.1.1").To4()},
	}

	nakMsg := &LCPMessage{
		Code: IPCPCodeConfigureNak,
		ID:   1,
		Data: BuildLCPOptions(nakOpts),
	}

	// HandleMessage expects inner IPCP data, not a PPP frame
	resp, err := n.HandleMessage(nakMsg.Marshal())
	if err != nil {
		t.Fatalf("HandleMessage: %v", err)
	}

	// Should return a new Configure-Request with the assigned values
	if resp == nil {
		t.Fatal("expected response, got nil")
	}

	proto := binary.BigEndian.Uint16(resp[2:4])
	if proto != ProtoIPCP {
		t.Errorf("response protocol = 0x%04x, want 0x%04x", proto, ProtoIPCP)
	}

	// Verify the requested IP was updated
	if !n.requestedIP.Equal(net.ParseIP("10.0.0.5")) {
		t.Errorf("requestedIP = %s, want 10.0.0.5", n.requestedIP)
	}
}
