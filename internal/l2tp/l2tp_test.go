package l2tp

import (
	"encoding/binary"
	"bytes"
	"testing"
)

func TestAVPMarshalUnmarshal(t *testing.T) {
	avp := &AVP{
		Mandatory: true,
		AttrType:  AVPTypeMessageType,
		Value:     []byte{0x00, 0x01}, // SCCRQ
	}

	data, err := avp.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}

	parsed, size, err := UnmarshalAVP(data)
	if err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}

	if size != len(data) {
		t.Errorf("size = %d, want %d", size, len(data))
	}

	if parsed.AttrType != AVPTypeMessageType {
		t.Errorf("AttrType = %d, want %d", parsed.AttrType, AVPTypeMessageType)
	}

	if !parsed.Mandatory {
		t.Error("Mandatory should be true")
	}

	if parsed.GetUint16() != MsgTypeSCCRQ {
		t.Errorf("value = %d, want %d", parsed.GetUint16(), MsgTypeSCCRQ)
	}
}

func TestAVPHostName(t *testing.T) {
	avp := NewHostNameAVP("testhost")
	data, err := avp.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	parsed, _, err := UnmarshalAVP(data)
	if err != nil {
		t.Fatal(err)
	}

	if parsed.GetString() != "testhost" {
		t.Errorf("HostName = %q, want %q", parsed.GetString(), "testhost")
	}
}

func TestParseAVPs(t *testing.T) {
	avps := []*AVP{
		NewMessageTypeAVP(MsgTypeSCCRQ),
		NewProtocolVersionAVP(0x0100),
		NewHostNameAVP("l2tpproxy"),
	}

	var data []byte
	for _, avp := range avps {
		raw, err := avp.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		data = append(data, raw...)
	}

	parsed, err := ParseAVPs(data)
	if err != nil {
		t.Fatalf("ParseAVPs: %v", err)
	}

	if len(parsed) != 3 {
		t.Fatalf("parsed %d AVPs, want 3", len(parsed))
	}

	if parsed[0].AttrType != AVPTypeMessageType {
		t.Errorf("first AVP type = %d, want %d", parsed[0].AttrType, AVPTypeMessageType)
	}
	if parsed[2].GetString() != "l2tpproxy" {
		t.Errorf("third AVP value = %q, want %q", parsed[2].GetString(), "l2tpproxy")
	}
}

func TestFindAVP(t *testing.T) {
	avps := []*AVP{
		NewMessageTypeAVP(MsgTypeSCCRP),
		NewHostNameAVP("server"),
		NewAssignedTunnelIDAVP(42),
	}

	found := FindAVP(avps, AVPTypeAssignedTunnelID)
	if found == nil {
		t.Fatal("FindAVP returned nil")
	}
	if found.GetUint16() != 42 {
		t.Errorf("TunnelID = %d, want 42", found.GetUint16())
	}

	if FindAVP(avps, AVPTypeChallenge) != nil {
		t.Error("FindAVP should return nil for missing type")
	}
}

func TestDataFrameEncodeDecode(t *testing.T) {
	pppFrame := []byte{0xFF, 0x03, 0x00, 0x21, 0x45, 0x00, 0x00, 0x1C}

	frame := EncodeDataFrame(100, 200, pppFrame)

	if got := binary.BigEndian.Uint16(frame[0:2]); got != 0x4002 {
		t.Errorf("flags = %#04x, want 0x4002", got)
	}

	tid, sid, _, _, payload, err := DecodeDataFrame(frame)
	if err != nil {
		t.Fatalf("DecodeDataFrame: %v", err)
	}

	if tid != 100 {
		t.Errorf("tunnelID = %d, want 100", tid)
	}
	if sid != 200 {
		t.Errorf("sessionID = %d, want 200", sid)
	}
	if !bytes.Equal(payload, pppFrame) {
		t.Errorf("payload = %x, want %x", payload, pppFrame)
	}
}

func TestControlHeaderMarshalUnmarshal(t *testing.T) {
	hdr := &L2TPControlHeader{
		Length:    20,
		TunnelID:  42,
		SessionID: 1,
		Ns:        5,
		Nr:        3,
	}

	data := hdr.Marshal()

	parsed, err := UnmarshalControlHeader(data)
	if err != nil {
		t.Fatalf("UnmarshalControlHeader: %v", err)
	}

	if parsed.TunnelID != 42 {
		t.Errorf("TunnelID = %d, want 42", parsed.TunnelID)
	}
	if parsed.SessionID != 1 {
		t.Errorf("SessionID = %d, want 1", parsed.SessionID)
	}
	if parsed.Ns != 5 {
		t.Errorf("Ns = %d, want 5", parsed.Ns)
	}
	if parsed.Nr != 3 {
		t.Errorf("Nr = %d, want 3", parsed.Nr)
	}
}

func TestIDGeneration(t *testing.T) {
	id1 := generateTunnelID()
	id2 := generateTunnelID()
	if id1 == id2 {
		t.Errorf("tunnel IDs should be unique: %d == %d", id1, id2)
	}

	sid1 := generateSessionID()
	sid2 := generateSessionID()
	if sid1 == sid2 {
		t.Errorf("session IDs should be unique: %d == %d", sid1, sid2)
	}
}
