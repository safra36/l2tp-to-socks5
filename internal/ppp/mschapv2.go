package ppp

import (
	"crypto/des"
	"crypto/sha1"
	"encoding/binary"
)

// MS-CHAP-v2 (RFC 2759). The server negotiates it via LCP as CHAP with
// algorithm byte 0x81.
const CHAPAlgorithmMSCHAPv2 = 0x81

// generateNTResponse builds the 24-byte MS-CHAP-v2 NT-Response (RFC 2759 §8.1–8.5).
func generateNTResponse(authenticatorChallenge, peerChallenge [16]byte, username, password string) [24]byte {
	challenge := challengeHash(peerChallenge, authenticatorChallenge, username)
	hash := ntPasswordHash(password)
	return challengeResponse(challenge, hash)
}

// challengeHash = first 8 bytes of SHA1(PeerChallenge || AuthenticatorChallenge || UserName).
// UserName is the account name without any domain, as sent on the wire (RFC 2759 §8.2).
func challengeHash(peerChallenge, authenticatorChallenge [16]byte, username string) [8]byte {
	h := sha1.New()
	h.Write(peerChallenge[:])
	h.Write(authenticatorChallenge[:])
	h.Write([]byte(username))
	sum := h.Sum(nil)
	var out [8]byte
	copy(out[:], sum[:8])
	return out
}

// ntPasswordHash = MD4(UTF-16LE(password)) (RFC 2759 §8.3).
func ntPasswordHash(password string) [16]byte {
	var buf []byte
	for _, r := range password {
		// MS-CHAP uses UCS-2LE; the BMP covers every character valid in a
		// Windows password, so a 16-bit little-endian unit per rune matches.
		buf = append(buf, byte(r), byte(r>>8))
	}
	return md4Sum(buf)
}

// challengeResponse DES-encrypts the 8-byte challenge under three keys derived
// from the 16-byte password hash padded to 21 bytes (RFC 2759 §8.5).
func challengeResponse(challenge [8]byte, passwordHash [16]byte) [24]byte {
	var zPasswordHash [21]byte
	copy(zPasswordHash[:], passwordHash[:])

	var response [24]byte
	desEncrypt(challenge, zPasswordHash[0:7], response[0:8])
	desEncrypt(challenge, zPasswordHash[7:14], response[8:16])
	desEncrypt(challenge, zPasswordHash[14:21], response[16:24])
	return response
}

// desEncrypt encrypts the 8-byte block under a 7-byte key expanded to a
// parity-adjusted 8-byte DES key, writing 8 bytes to out.
func desEncrypt(clear [8]byte, key7 []byte, out []byte) {
	block, err := des.NewCipher(expandDESKey(key7))
	if err != nil {
		// des.NewCipher only errors on wrong key length; expandDESKey is always 8.
		panic(err)
	}
	block.Encrypt(out, clear[:])
}

// expandDESKey turns a 7-byte key into an 8-byte DES key by inserting a (here
// unused) parity bit after every 7 bits, as MS-CHAP specifies.
func expandDESKey(key7 []byte) []byte {
	var k [8]byte
	k[0] = key7[0]
	k[1] = key7[0]<<7 | key7[1]>>1
	k[2] = key7[1]<<6 | key7[2]>>2
	k[3] = key7[2]<<5 | key7[3]>>3
	k[4] = key7[3]<<4 | key7[4]>>4
	k[5] = key7[4]<<3 | key7[5]>>5
	k[6] = key7[5]<<2 | key7[6]>>6
	k[7] = key7[6] << 1
	return k[:]
}

// --- MD4 (RFC 1320), inline to avoid a dependency; only used for the NT hash. ---

func md4Sum(data []byte) [16]byte {
	var s [4]uint32 = [4]uint32{0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476}

	msg := make([]byte, len(data))
	copy(msg, data)
	bitLen := uint64(len(data)) * 8
	msg = append(msg, 0x80)
	for len(msg)%64 != 56 {
		msg = append(msg, 0)
	}
	var lenbuf [8]byte
	binary.LittleEndian.PutUint64(lenbuf[:], bitLen)
	msg = append(msg, lenbuf[:]...)

	var x [16]uint32
	rol := func(v uint32, n uint) uint32 { return v<<n | v>>(32-n) }

	for i := 0; i < len(msg); i += 64 {
		for j := 0; j < 16; j++ {
			x[j] = binary.LittleEndian.Uint32(msg[i+j*4:])
		}
		a, b, c, d := s[0], s[1], s[2], s[3]

		ff := func(a, b, c, d, xk uint32, sh uint) uint32 {
			return rol(a+(b&c|^b&d)+xk, sh)
		}
		gg := func(a, b, c, d, xk uint32, sh uint) uint32 {
			return rol(a+(b&c|b&d|c&d)+xk+0x5a827999, sh)
		}
		hh := func(a, b, c, d, xk uint32, sh uint) uint32 {
			return rol(a+(b^c^d)+xk+0x6ed9eba1, sh)
		}

		a = ff(a, b, c, d, x[0], 3)
		d = ff(d, a, b, c, x[1], 7)
		c = ff(c, d, a, b, x[2], 11)
		b = ff(b, c, d, a, x[3], 19)
		a = ff(a, b, c, d, x[4], 3)
		d = ff(d, a, b, c, x[5], 7)
		c = ff(c, d, a, b, x[6], 11)
		b = ff(b, c, d, a, x[7], 19)
		a = ff(a, b, c, d, x[8], 3)
		d = ff(d, a, b, c, x[9], 7)
		c = ff(c, d, a, b, x[10], 11)
		b = ff(b, c, d, a, x[11], 19)
		a = ff(a, b, c, d, x[12], 3)
		d = ff(d, a, b, c, x[13], 7)
		c = ff(c, d, a, b, x[14], 11)
		b = ff(b, c, d, a, x[15], 19)

		a = gg(a, b, c, d, x[0], 3)
		d = gg(d, a, b, c, x[4], 5)
		c = gg(c, d, a, b, x[8], 9)
		b = gg(b, c, d, a, x[12], 13)
		a = gg(a, b, c, d, x[1], 3)
		d = gg(d, a, b, c, x[5], 5)
		c = gg(c, d, a, b, x[9], 9)
		b = gg(b, c, d, a, x[13], 13)
		a = gg(a, b, c, d, x[2], 3)
		d = gg(d, a, b, c, x[6], 5)
		c = gg(c, d, a, b, x[10], 9)
		b = gg(b, c, d, a, x[14], 13)
		a = gg(a, b, c, d, x[3], 3)
		d = gg(d, a, b, c, x[7], 5)
		c = gg(c, d, a, b, x[11], 9)
		b = gg(b, c, d, a, x[15], 13)

		a = hh(a, b, c, d, x[0], 3)
		d = hh(d, a, b, c, x[8], 9)
		c = hh(c, d, a, b, x[4], 11)
		b = hh(b, c, d, a, x[12], 15)
		a = hh(a, b, c, d, x[2], 3)
		d = hh(d, a, b, c, x[10], 9)
		c = hh(c, d, a, b, x[6], 11)
		b = hh(b, c, d, a, x[14], 15)
		a = hh(a, b, c, d, x[1], 3)
		d = hh(d, a, b, c, x[9], 9)
		c = hh(c, d, a, b, x[5], 11)
		b = hh(b, c, d, a, x[13], 15)
		a = hh(a, b, c, d, x[3], 3)
		d = hh(d, a, b, c, x[11], 9)
		c = hh(c, d, a, b, x[7], 11)
		b = hh(b, c, d, a, x[15], 15)

		s[0] += a
		s[1] += b
		s[2] += c
		s[3] += d
	}

	var out [16]byte
	for i := 0; i < 4; i++ {
		binary.LittleEndian.PutUint32(out[i*4:], s[i])
	}
	return out
}
