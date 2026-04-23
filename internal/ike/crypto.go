package ike

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"fmt"
)

// PRF computes the Pseudo-Random Function as used in IKEv1.
// For PSK with SHA1: PRF = HMAC-SHA1
// For PSK with MD5:  PRF = HMAC-MD5
func PRF(hashAlg uint16, key, data []byte) []byte {
	switch hashAlg {
	case HashAlgMD5:
		h := hmac.New(md5.New, key)
		h.Write(data)
		return h.Sum(nil)
	case HashAlgSHA1:
		h := hmac.New(sha1.New, key)
		h.Write(data)
		return h.Sum(nil)
	case HashAlgSHA256:
		h := hmac.New(sha256.New, key)
		h.Write(data)
		return h.Sum(nil)
	default:
		// Fallback to SHA1
		h := hmac.New(sha1.New, key)
		h.Write(data)
		return h.Sum(nil)
	}
}

// PRFOutputSize returns the output length of the PRF for the given hash algorithm.
func PRFOutputSize(hashAlg uint16) int {
	switch hashAlg {
	case HashAlgMD5:
		return md5.Size // 16
	case HashAlgSHA1:
		return sha1.Size // 20
	case HashAlgSHA256:
		return sha256.Size // 32
	default:
		return sha1.Size
	}
}

// Phase1KeyMaterial holds all derived keys from IKE Phase 1.
type Phase1KeyMaterial struct {
	SKEYID   []byte
	SKEYID_d []byte
	SKEYID_a []byte
	SKEYID_e []byte
	EncKey   []byte // expanded from SKEYID_e
	IV       []byte // initial IV for Phase 1 encrypted messages
}

// DerivePhase1Keys computes all Phase 1 key material (RFC 2409 §5.1, PSK auth).
//
// Inputs:
//   - psk: pre-shared key
//   - hashAlg: negotiated hash algorithm
//   - encAlg: negotiated encryption algorithm
//   - keyLength: negotiated key length (0 = use algorithm default)
//   - gxy: DH shared secret (g^xy mod p, zero-padded)
//   - nonceI: initiator nonce
//   - nonceR: responder nonce
//   - cookieI: initiator cookie (8 bytes)
//   - cookieR: responder cookie (8 bytes)
//   - gxi: initiator DH public value
//   - gxr: responder DH public value
func DerivePhase1Keys(psk []byte, hashAlg, encAlg uint16, keyLength int,
	gxy, nonceI, nonceR []byte, cookieI, cookieR [8]byte,
	gxi, gxr []byte) (*Phase1KeyMaterial, error) {

	km := &Phase1KeyMaterial{}

	// SKEYID = PRF(PSK, Ni | Nr)
	niNr := make([]byte, 0, len(nonceI)+len(nonceR))
	niNr = append(niNr, nonceI...)
	niNr = append(niNr, nonceR...)
	km.SKEYID = PRF(hashAlg, psk, niNr)

	// SKEYID_d = PRF(SKEYID, g^xy | CKY_I | CKY_R | 0x00)
	buf := makeGxyCookieBuf(gxy, cookieI, cookieR, 0x00)
	km.SKEYID_d = PRF(hashAlg, km.SKEYID, buf)

	// SKEYID_a = PRF(SKEYID, SKEYID_d | g^xy | CKY_I | CKY_R | 0x01)
	buf = makeGxyCookieBuf2(km.SKEYID_d, gxy, cookieI, cookieR, 0x01)
	km.SKEYID_a = PRF(hashAlg, km.SKEYID, buf)

	// SKEYID_e = PRF(SKEYID, SKEYID_a | g^xy | CKY_I | CKY_R | 0x02)
	buf = makeGxyCookieBuf2(km.SKEYID_a, gxy, cookieI, cookieR, 0x02)
	km.SKEYID_e = PRF(hashAlg, km.SKEYID, buf)

	// Expand encryption key from SKEYID_e
	needed := encKeyLength(encAlg, keyLength)
	km.EncKey = expandKey(hashAlg, km.SKEYID_e, needed)

	// IV = hash(g^xi | g^xr) — first block_size bytes
	ivInput := make([]byte, 0, len(gxi)+len(gxr))
	ivInput = append(ivInput, gxi...)
	ivInput = append(ivInput, gxr...)
	ivHash := sha1.Sum(ivInput)
	blockSize := encBlockSize(encAlg)
	km.IV = ivHash[:blockSize]

	return km, nil
}

// DeriveHashI computes HASH_I for Main Mode message 5 (RFC 2409 §5.1).
// HASH_I = PRF(SKEYID, g^xi | g^xr | CKY_I | CKY_R | SA_b | ID_b)
func DeriveHashI(hashAlg uint16, skeyid, gxi, gxr []byte, cookieI, cookieR [8]byte, saBody, idBody []byte) []byte {
	buf := make([]byte, 0, len(gxi)+len(gxr)+16+len(saBody)+len(idBody))
	buf = append(buf, gxi...)
	buf = append(buf, gxr...)
	buf = append(buf, cookieI[:]...)
	buf = append(buf, cookieR[:]...)
	buf = append(buf, saBody...)
	buf = append(buf, idBody...)
	return PRF(hashAlg, skeyid, buf)
}

// DeriveHashR computes HASH_R for Main Mode message 6 (RFC 2409 §5.1).
// HASH_R = PRF(SKEYID, g^xr | g^xi | CKY_R | CKY_I | SA_b | ID_b)
func DeriveHashR(hashAlg uint16, skeyid, gxi, gxr []byte, cookieI, cookieR [8]byte, saBody, idBody []byte) []byte {
	buf := make([]byte, 0, len(gxr)+len(gxi)+16+len(saBody)+len(idBody))
	buf = append(buf, gxr...)
	buf = append(buf, gxi...)
	buf = append(buf, cookieR[:]...)
	buf = append(buf, cookieI[:]...)
	buf = append(buf, saBody...)
	buf = append(buf, idBody...)
	return PRF(hashAlg, skeyid, buf)
}

// DeriveHashQM computes HASH for Quick Mode messages (RFC 2409 §5.5).
// HASH(1) = PRF(SKEYID_a, M-ID | SA | Ni [| IDi | IDr])
func DeriveHashQM(hashAlg uint16, skeyidA []byte, messageID [4]byte, bodies ...[]byte) []byte {
	buf := make([]byte, 4)
	copy(buf, messageID[:])
	for _, b := range bodies {
		buf = append(buf, b...)
	}
	return PRF(hashAlg, skeyidA, buf)
}

// Phase2KeyMaterial holds derived keys for IPsec ESP SA.
type Phase2KeyMaterial struct {
	EncKey  []byte
	AuthKey []byte
}

// DerivePhase2Keys computes ESP SA key material (RFC 2409 §5.5).
func DerivePhase2Keys(hashAlg uint16, skeyidD, nonceI, nonceR []byte,
	protocol uint8, spi uint32, encAlg uint16, authAlg uint16) (*Phase2KeyMaterial, error) {

	// KEYMAT = PRF(SKEYID_d, protocol | SPI | Ni_b | Nr_b)
	buf := make([]byte, 0, 1+4+len(nonceI)+len(nonceR))
	buf = append(buf, protocol)
	spiBytes := make([]byte, 4)
	spiBytes[0] = byte(spi >> 24)
	spiBytes[1] = byte(spi >> 16)
	spiBytes[2] = byte(spi >> 8)
	spiBytes[3] = byte(spi)
	buf = append(buf, spiBytes...)
	buf = append(buf, nonceI...)
	buf = append(buf, nonceR...)

	encNeeded := espEncKeyLength(encAlg)
	authNeeded := espAuthKeyLength(authAlg)
	totalNeeded := encNeeded + authNeeded

	prfOut := PRFOutputSize(hashAlg)
	var keymat []byte

	// K1 = PRF(SKEYID_d, protocol | SPI | Ni_b | Nr_b)
	k := PRF(hashAlg, skeyidD, buf)
	keymat = append(keymat, k...)

	// Extend if needed
	for len(keymat) < totalNeeded {
		// K(n+1) = PRF(SKEYID_d, K(n) | protocol | SPI | Ni_b | Nr_b)
		nextBuf := make([]byte, 0, len(k)+len(buf))
		nextBuf = append(nextBuf, k...)
		nextBuf = append(nextBuf, buf...)
		k = PRF(hashAlg, skeyidD, nextBuf)
		keymat = append(keymat, k...)
	}

	km := &Phase2KeyMaterial{
		EncKey:  keymat[:encNeeded],
		AuthKey: keymat[encNeeded : encNeeded+authNeeded],
	}

	_ = prfOut // used for clarity
	return km, nil
}

// --- Helper functions ---

func makeGxyCookieBuf(gxy []byte, ci, cr [8]byte, suffix byte) []byte {
	buf := make([]byte, 0, len(gxy)+16+1)
	buf = append(buf, gxy...)
	buf = append(buf, ci[:]...)
	buf = append(buf, cr[:]...)
	buf = append(buf, suffix)
	return buf
}

func makeGxyCookieBuf2(prefix, gxy []byte, ci, cr [8]byte, suffix byte) []byte {
	buf := make([]byte, 0, len(prefix)+len(gxy)+16+1)
	buf = append(buf, prefix...)
	buf = append(buf, gxy...)
	buf = append(buf, ci[:]...)
	buf = append(buf, cr[:]...)
	buf = append(buf, suffix)
	return buf
}

// encKeyLength returns the default key length in bytes for an encryption algorithm.
func encKeyLength(alg uint16, negotiated int) int {
	if negotiated > 0 {
		return negotiated / 8
	}
	switch alg {
	case EncAlgDES_CBC:
		return 8
	case EncAlg3DES_CBC:
		return 24
	case EncAlgAES_CBC:
		return 16 // AES-128 default
	case EncAlgBlowfish:
		return 16
	default:
		return 16
	}
}

// encBlockSize returns the block size in bytes for an encryption algorithm.
func encBlockSize(alg uint16) int {
	switch alg {
	case EncAlgDES_CBC, EncAlg3DES_CBC:
		return 8
	case EncAlgAES_CBC:
		return 16
	case EncAlgBlowfish:
		return 8
	case EncAlgIDEA_CBC:
		return 8
	case EncAlgCAST_CBC:
		return 8
	default:
		return 8
	}
}

// espEncKeyLength returns the ESP encryption key length in bytes.
func espEncKeyLength(alg uint16) int {
	switch alg {
	case EncAlgDES_CBC:
		return 8
	case EncAlg3DES_CBC:
		return 24
	case EncAlgAES_CBC:
		return 16
	default:
		return 16
	}
}

// espAuthKeyLength returns the ESP authentication key length in bytes.
func espAuthKeyLength(alg uint16) int {
	switch alg {
	case HashAlgMD5:
		return 16
	case HashAlgSHA1:
		return 20
	case HashAlgSHA256:
		return 32
	default:
		return 20
	}
}

// expandKey expands SKEYID_e to the needed key length using PRF iterations.
func expandKey(hashAlg uint16, skeyide []byte, needed int) []byte {
	if len(skeyide) >= needed {
		return skeyide[:needed]
	}

	var result []byte
	prev := []byte{0x00}
	for len(result) < needed {
		buf := make([]byte, 0, len(skeyide)+len(prev))
		buf = append(buf, skeyide...)
		buf = append(buf, prev...)
		prev = PRF(hashAlg, skeyide, buf)
		result = append(result, prev...)
	}
	return result[:needed]
}

// NewCipher creates a block cipher for IKE/ESP encryption.
func NewCipher(encAlg uint16, key []byte) (cipher.Block, error) {
	switch encAlg {
	case EncAlgAES_CBC:
		return aes.NewCipher(key)
	case EncAlg3DES_CBC:
		return des.NewTripleDESCipher(key)
	case EncAlgDES_CBC:
		return des.NewCipher(key)
	default:
		return nil, fmt.Errorf("unsupported encryption algorithm: %d", encAlg)
	}
}

// NewCBCEncrypter creates a CBC encrypter.
func NewCBCEncrypter(block cipher.Block, iv []byte) cipher.BlockMode {
	return cipher.NewCBCEncrypter(block, iv)
}

// NewCBCDecrypter creates a CBC decrypter.
func NewCBCDecrypter(block cipher.Block, iv []byte) cipher.BlockMode {
	return cipher.NewCBCDecrypter(block, iv)
}

// HMAC computes an HMAC for the given hash algorithm.
func HMAC(hashAlg uint16, key, data []byte) []byte {
	switch hashAlg {
	case HashAlgMD5:
		h := hmac.New(md5.New, key)
		h.Write(data)
		return h.Sum(nil)
	case HashAlgSHA1:
		h := hmac.New(sha1.New, key)
		h.Write(data)
		return h.Sum(nil)
	case HashAlgSHA256:
		h := hmac.New(sha256.New, key)
		h.Write(data)
		return h.Sum(nil)
	default:
		h := hmac.New(sha1.New, key)
		h.Write(data)
		return h.Sum(nil)
	}
}
