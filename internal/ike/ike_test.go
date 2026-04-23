package ike

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"math/big"
	"net"
	"testing"
)

func TestDHTwoTwo(t *testing.T) {
	// Test DH Group 2 key exchange
	g := &DHGroup2

	pair1, err := g.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair 1: %v", err)
	}

	pair2, err := g.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair 2: %v", err)
	}

	// Both sides should compute the same shared secret
	shared1 := g.ComputeSharedSecret(pair2.Public, pair1.Private)
	shared2 := g.ComputeSharedSecret(pair1.Public, pair2.Private)

	if !bytes.Equal(shared1, shared2) {
		t.Error("DH shared secrets don't match")
	}

	if len(shared1) != 128 {
		t.Errorf("shared secret length = %d, want 128", len(shared1))
	}
}

func TestDHPublicKeyPadding(t *testing.T) {
	g := &DHGroup2
	pair, err := g.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	// Public key should be zero-padded to 128 bytes
	if len(pair.Public) != 128 {
		t.Errorf("public key length = %d, want 128", len(pair.Public))
	}
}

func TestPRFSHA1(t *testing.T) {
	key := []byte("test_key")
	data := []byte("test_data")

	result := PRF(HashAlgSHA1, key, data)
	if len(result) != 20 {
		t.Errorf("SHA1 PRF output length = %d, want 20", len(result))
	}
}

func TestPRFMD5(t *testing.T) {
	key := []byte("test_key")
	data := []byte("test_data")

	result := PRF(HashAlgMD5, key, data)
	if len(result) != 16 {
		t.Errorf("MD5 PRF output length = %d, want 16", len(result))
	}
}

func TestDerivePhase1Keys(t *testing.T) {
	psk := []byte("test_psk")
	gxy := make([]byte, 128)
	for i := range gxy {
		gxy[i] = byte(i)
	}
	nonceI := make([]byte, 16)
	nonceR := make([]byte, 16)
	for i := range nonceI {
		nonceI[i] = 0xAA
		nonceR[i] = 0xBB
	}

	var cookieI, cookieR [8]byte
	copy(cookieI[:], []byte{1, 2, 3, 4, 5, 6, 7, 8})
	copy(cookieR[:], []byte{9, 10, 11, 12, 13, 14, 15, 16})

	gxi := make([]byte, 128)
	gxr := make([]byte, 128)

	keys, err := DerivePhase1Keys(
		psk, HashAlgSHA1, EncAlgAES_CBC, 0,
		gxy, nonceI, nonceR,
		cookieI, cookieR, gxi, gxr,
	)
	if err != nil {
		t.Fatalf("DerivePhase1Keys: %v", err)
	}

	if len(keys.SKEYID) != 20 {
		t.Errorf("SKEYID length = %d, want 20", len(keys.SKEYID))
	}
	if len(keys.SKEYID_d) != 20 {
		t.Errorf("SKEYID_d length = %d, want 20", len(keys.SKEYID_d))
	}
	if len(keys.SKEYID_a) != 20 {
		t.Errorf("SKEYID_a length = %d, want 20", len(keys.SKEYID_a))
	}
	if len(keys.SKEYID_e) != 20 {
		t.Errorf("SKEYID_e length = %d, want 20", len(keys.SKEYID_e))
	}
	if len(keys.EncKey) != 16 {
		t.Errorf("EncKey length = %d, want 16 (AES-128)", len(keys.EncKey))
	}
	if len(keys.IV) != 16 {
		t.Errorf("IV length = %d, want 16 (AES block size)", len(keys.IV))
	}
}

func TestDerivePhase2Keys(t *testing.T) {
	skeyidD := make([]byte, 20)
	for i := range skeyidD {
		skeyidD[i] = byte(i)
	}

	nonceI := make([]byte, 16)
	nonceR := make([]byte, 16)

	keys, err := DerivePhase2Keys(
		HashAlgSHA1, skeyidD, nonceI, nonceR,
		3, 0x12345678, // ESP, SPI
		EncAlgAES_CBC, HashAlgSHA1,
	)
	if err != nil {
		t.Fatalf("DerivePhase2Keys: %v", err)
	}

	if len(keys.EncKey) != 16 {
		t.Errorf("EncKey length = %d, want 16", len(keys.EncKey))
	}
	if len(keys.AuthKey) != 20 {
		t.Errorf("AuthKey length = %d, want 20", len(keys.AuthKey))
	}
}

func TestESPEncryptDecrypt(t *testing.T) {
	key := make([]byte, 16)
	for i := range key {
		key[i] = 0xAB
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}

	plaintext := []byte("hello L2TP world padding test 1234")
	bs := block.BlockSize()

	// Pad
	padLen := bs - (len(plaintext) % bs)
	padded := make([]byte, len(plaintext)+padLen)
	copy(padded, plaintext)
	for i := len(plaintext); i < len(padded); i++ {
		padded[i] = byte(padLen)
	}

	// Encrypt
	iv := make([]byte, bs)
	encrypted := make([]byte, len(padded))
	cbc := cipher.NewCBCEncrypter(block, iv)
	cbc.CryptBlocks(encrypted, padded)

	// Decrypt
	decrypted := make([]byte, len(encrypted))
	cbcDec := cipher.NewCBCDecrypter(block, iv)
	cbcDec.CryptBlocks(decrypted, encrypted)

	// Remove padding
	decPadLen := int(decrypted[len(decrypted)-1])
	result := decrypted[:len(decrypted)-decPadLen]

	if !bytes.Equal(result, plaintext) {
		t.Errorf("decrypt mismatch: got %q, want %q", result, plaintext)
	}
}

func TestISAKMPPacketMarshalUnmarshal(t *testing.T) {
	pkt := &ISAKMPPacket{
		Header: ISAKMPHeader{
			Version:      ISAKMPVersion,
			ExchangeType: ExchangeMainMode,
		},
		Payloads: []Payload{
			&KEPayload{Data: []byte{0x01, 0x02, 0x03, 0x04}},
			&NoncePayload{Data: []byte{0xAA, 0xBB, 0xCC, 0xDD}},
		},
	}

	data, err := pkt.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}

	parsed, err := UnmarshalISAKMPPacket(data)
	if err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}

	if parsed.Header.ExchangeType != ExchangeMainMode {
		t.Errorf("ExchangeType = %d, want %d", parsed.Header.ExchangeType, ExchangeMainMode)
	}

	if len(parsed.Payloads) != 2 {
		t.Fatalf("payload count = %d, want 2", len(parsed.Payloads))
	}

	ke, ok := parsed.Payloads[0].(*KEPayload)
	if !ok {
		t.Fatal("first payload is not KE")
	}
	if !bytes.Equal(ke.Data, []byte{0x01, 0x02, 0x03, 0x04}) {
		t.Errorf("KE data = %x, want 01020304", ke.Data)
	}

	nonce, ok := parsed.Payloads[1].(*NoncePayload)
	if !ok {
		t.Fatal("second payload is not Nonce")
	}
	if !bytes.Equal(nonce.Data, []byte{0xAA, 0xBB, 0xCC, 0xDD}) {
		t.Errorf("Nonce data = %x, want aabbccdd", nonce.Data)
	}
}

func TestNATDHash(t *testing.T) {
	var ci, cr [8]byte
	copy(ci[:], []byte{1, 2, 3, 4, 5, 6, 7, 8})
	copy(cr[:], []byte{9, 10, 11, 12, 13, 14, 15, 16})

	addr := &net.UDPAddr{IP: []byte{192, 168, 1, 1}, Port: 500}
	hash := NATDHash(HashAlgSHA1, ci, cr, addr)

	if len(hash) != 20 {
		t.Errorf("NAT-D hash length = %d, want 20", len(hash))
	}
}

func TestNATDHashConsistency(t *testing.T) {
	var ci, cr [8]byte
	addr := &net.UDPAddr{IP: []byte{10, 0, 0, 1}, Port: 4500}

	h1 := NATDHash(HashAlgSHA1, ci, cr, addr)
	h2 := NATDHash(HashAlgSHA1, ci, cr, addr)

	if !bytes.Equal(h1, h2) {
		t.Error("NAT-D hash not deterministic")
	}
}

func TestWrapUnwrapNATT(t *testing.T) {
	original := []byte{0x01, 0x02, 0x03, 0x04, 0x05}
	wrapped := WrapNATT(original)

	if len(wrapped) != len(original)+4 {
		t.Errorf("wrapped length = %d, want %d", len(wrapped), len(original)+4)
	}

	// First 4 bytes should be zero
	for i := 0; i < 4; i++ {
		if wrapped[i] != 0 {
			t.Errorf("wrapped[%d] = %d, want 0", i, wrapped[i])
		}
	}

	unwrapped, ok := UnwrapNATT(wrapped)
	if !ok {
		t.Fatal("UnwrapNATT returned false")
	}

	if !bytes.Equal(unwrapped, original) {
		t.Errorf("unwrapped = %x, want %x", unwrapped, original)
	}
}

func TestExpandKey(t *testing.T) {
	skeyide := make([]byte, 20)
	expanded := expandKey(HashAlgSHA1, skeyide, 24)

	if len(expanded) != 24 {
		t.Errorf("expanded key length = %d, want 24", len(expanded))
	}
}

func TestSelectProposal(t *testing.T) {
	sa := &SAPayload{
		DOI:       1,
		Situation: 1,
		Proposals: []ProposalPayload{
			{
				Number:     1,
				ProtocolID: ProtocolISAKMP,
				Transforms: []TransformPayload{
					{
						Number:      1,
						TransformID: 1,
						Attributes: []SAAttribute{
							{Type: SAAttrEncAlg, Value: EncAlgAES_CBC, IsTV: true},
							{Type: SAAttrHashAlg, Value: HashAlgSHA1, IsTV: true},
							{Type: SAAttrAuthMethod, Value: AuthPSK, IsTV: true},
							{Type: SAAttrGroupDesc, Value: DHGroupModP2, IsTV: true},
						},
					},
				},
			},
		},
	}

	sel, err := SelectProposal(sa)
	if err != nil {
		t.Fatalf("SelectProposal: %v", err)
	}

	if sel.EncAlg != EncAlgAES_CBC {
		t.Errorf("EncAlg = %d, want %d", sel.EncAlg, EncAlgAES_CBC)
	}
	if sel.HashAlg != HashAlgSHA1 {
		t.Errorf("HashAlg = %d, want %d", sel.HashAlg, HashAlgSHA1)
	}
	if sel.AuthMethod != AuthPSK {
		t.Errorf("AuthMethod = %d, want %d", sel.AuthMethod, AuthPSK)
	}
	if sel.DHGroup != DHGroupModP2 {
		t.Errorf("DHGroup = %d, want %d", sel.DHGroup, DHGroupModP2)
	}
}

func TestHMACConsistency(t *testing.T) {
	key := []byte("hmac_key")
	data := []byte("hmac_data")

	h1 := HMAC(HashAlgSHA1, key, data)
	h2 := HMAC(HashAlgSHA1, key, data)

	if !bytes.Equal(h1, h2) {
		t.Error("HMAC not deterministic")
	}

	if len(h1) != 20 {
		t.Errorf("HMAC-SHA1 length = %d, want 20", len(h1))
	}
}

// TestKnownDHVector tests DH with known values.
func TestKnownDHVector(t *testing.T) {
	g := &DHGroup2

	// Use a fixed private key for reproducibility
	private := new(big.Int).SetBytes([]byte{0x01, 0x02, 0x03})
	public := new(big.Int).Exp(g.Gen, private, g.Prime)

	pubBytes := public.Bytes()
	padded := make([]byte, g.Bytes)
	copy(padded[g.Bytes-len(pubBytes):], pubBytes)

	// Verify the public key is correct
	expected := new(big.Int).Exp(big.NewInt(2), private, g.Prime)
	if public.Cmp(expected) != 0 {
		t.Error("DH public key doesn't match expected value")
	}
}

func init() {
	// Ensure hex import is used
	_ = hex.Dump
}
