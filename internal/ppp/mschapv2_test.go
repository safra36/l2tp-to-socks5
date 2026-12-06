package ppp

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// Test vectors from RFC 2759 §D ("Examples").
func TestMD4NTHash(t *testing.T) {
	// MD4(UTF-16LE("clientPass")) per RFC 2759 §D.
	got := ntPasswordHash("clientPass")
	want, _ := hex.DecodeString("44ebba8d5312b8d611474411f56989ae")
	if !bytes.Equal(got[:], want) {
		t.Fatalf("ntPasswordHash = %x, want %x", got, want)
	}
}

func TestMD4Empty(t *testing.T) {
	// MD4("") = 31d6cfe0d16ae931b73c59d7e0c089c0 (RFC 1320).
	got := md4Sum(nil)
	want, _ := hex.DecodeString("31d6cfe0d16ae931b73c59d7e0c089c0")
	if !bytes.Equal(got[:], want) {
		t.Fatalf("md4('') = %x, want %x", got, want)
	}
}

func TestMD4Abc(t *testing.T) {
	// MD4("abc") = a448017aaf21d8525fc10ae87aa6729d (RFC 1320).
	got := md4Sum([]byte("abc"))
	want, _ := hex.DecodeString("a448017aaf21d8525fc10ae87aa6729d")
	if !bytes.Equal(got[:], want) {
		t.Fatalf("md4('abc') = %x, want %x", got, want)
	}
}

func TestChallengeHash(t *testing.T) {
	var peer, auth [16]byte
	copy(peer[:], mustHex("21402324255e262a28295f2b3a337c7e"))
	copy(auth[:], mustHex("5b5d7c7d7b3f2f3e3c2c602132262628"))
	got := challengeHash(peer, auth, "User")
	want := mustHex("d02e4386bce91226")
	if !bytes.Equal(got[:], want) {
		t.Fatalf("challengeHash = %x, want %x", got, want)
	}
}

func TestGenerateNTResponse(t *testing.T) {
	var peer, auth [16]byte
	copy(peer[:], mustHex("21402324255e262a28295f2b3a337c7e"))
	copy(auth[:], mustHex("5b5d7c7d7b3f2f3e3c2c602132262628"))
	got := generateNTResponse(auth, peer, "User", "clientPass")
	want := mustHex("82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df")
	if !bytes.Equal(got[:], want) {
		t.Fatalf("generateNTResponse = %x, want %x", got, want)
	}
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}
