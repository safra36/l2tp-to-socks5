package ike

import (
	"crypto/rand"
	"math/big"
)

// Oakley Group 2 — 1024-bit MODP (RFC 2409 Appendix E)
var group2Prime, _ = new(big.Int).SetString(
	"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"+
		"29024E088A67CC74020BBEA63B139B22514A08798E3404DD"+
		"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"+
		"E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"+
		"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381"+
		"FFFFFFFFFFFFFFFF", 16)

// Oakley Group 5 — 1536-bit MODP (RFC 3526)
var group5Prime, _ = new(big.Int).SetString(
	"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"+
		"29024E088A67CC74020BBEA63B139B22514A08798E3404DD"+
		"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"+
		"E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"+
		"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"+
		"C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"+
		"83655D23DCA3AD961C62F356208552BB9ED529077096966D"+
		"670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"+
		"E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"+
		"DE2BCBF6955817183995497CEA956AE515D2261898FA0510"+
		"15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)

// Oakley Group 14 — 2048-bit MODP (RFC 3526)
var group14Prime, _ = new(big.Int).SetString(
	"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"+
		"29024E088A67CC74020BBEA63B139B22514A08798E3404DD"+
		"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"+
		"E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"+
		"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"+
		"C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"+
		"83655D23DCA3AD961C62F356208552BB9ED529077096966D"+
		"670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"+
		"E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"+
		"DE2BCBF6955817183995497CEA956AE515D2261898FA0510"+
		"15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64"+
		"ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"+
		"ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B"+
		"F12FFA06D98A0864D87602733EC86A64521F2B18177B200C"+
		"BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31"+
		"43DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF", 16)

var groupGenerator = big.NewInt(2)

// DHGroup represents a Diffie-Hellman group.
type DHGroup struct {
	ID    uint16
	Prime *big.Int
	Gen   *big.Int
	Bytes int // size of the prime in bytes
}

// Available DH groups.
var (
	DHGroup2  = DHGroup{ID: 2, Prime: group2Prime, Gen: groupGenerator, Bytes: 128}
	DHGroup5  = DHGroup{ID: 5, Prime: group5Prime, Gen: groupGenerator, Bytes: 192}
	DHGroup14 = DHGroup{ID: 14, Prime: group14Prime, Gen: groupGenerator, Bytes: 256}
)

func dhGroupByID(id uint16) *DHGroup {
	switch id {
	case 2:
		return &DHGroup2
	case 5:
		return &DHGroup5
	case 14:
		return &DHGroup14
	default:
		return nil
	}
}

// DHKeyPair holds a DH private/public key pair.
type DHKeyPair struct {
	Private *big.Int
	Public  []byte // g^x mod p, zero-padded to group.Bytes
}

// GenerateKeyPair generates a new DH key pair for the given group.
func (g *DHGroup) GenerateKeyPair() (*DHKeyPair, error) {
	// Generate random private key: 256 bits for Group 2, larger for bigger groups
	privBits := 256
	if g.ID == 14 {
		privBits = 320
	}
	privBytes := make([]byte, privBits/8)
	if _, err := rand.Read(privBytes); err != nil {
		return nil, err
	}
	private := new(big.Int).SetBytes(privBytes)

	public := new(big.Int).Exp(g.Gen, private, g.Prime)

	pubBytes := public.Bytes()
	padded := make([]byte, g.Bytes)
	copy(padded[g.Bytes-len(pubBytes):], pubBytes)

	return &DHKeyPair{
		Private: private,
		Public:  padded,
	}, nil
}

// ComputeSharedSecret computes g^xy mod p from the peer's public value and our private key.
// Returns the shared secret zero-padded to group.Bytes.
func (g *DHGroup) ComputeSharedSecret(peerPublic []byte, ourPrivate *big.Int) []byte {
	peer := new(big.Int).SetBytes(peerPublic)
	shared := new(big.Int).Exp(peer, ourPrivate, g.Prime)

	b := shared.Bytes()
	out := make([]byte, g.Bytes)
	copy(out[g.Bytes-len(b):], b)
	return out
}
