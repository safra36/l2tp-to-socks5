package ike

import (
	"crypto/md5"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"net"
)

// NAT-T constants (RFC 3947, RFC 3948)
const (
	NATTKeepaliveByte = 0xFF

	// NonESPMarker is the 4-byte zero prefix that distinguishes IKE/ESP on port 4500.
	NonESPMarker = 4
)

// Vendor-ID byte payloads (precomputed, sent in MM#1 so servers can identify capabilities).
var (
	// NATTVendorIDBytes: MD5("RFC 3947") — NAT-T per RFC 3947.
	NATTVendorIDBytes = []byte{
		0x4a, 0x13, 0x1c, 0x81, 0x07, 0x03, 0x58, 0x45,
		0x5c, 0x57, 0x28, 0xf2, 0x0e, 0x95, 0x45, 0x2f,
	}

	// DPDVendorIDBytes: MD5("IETF Standards Track dead peer detection") — RFC 3706.
	DPDVendorIDBytes = []byte{
		0xaf, 0xca, 0xd7, 0x13, 0x68, 0xa1, 0xf1, 0xc9,
		0x6b, 0x86, 0x96, 0xfc, 0x77, 0x57, 0x01, 0x00,
	}

	// XAUTHVendorIDBytes signals XAUTH capability (draft-beaulieu-ike-xauth).
	XAUTHVendorIDBytes = []byte{
		0x09, 0x00, 0x26, 0x89, 0xdf, 0xd6, 0xb7, 0x12,
	}

	// MSNTVendorIDBytes: MS-NT5-ISAKMPOAKLEY — required for Windows RRAS L2TP/IPsec.
	// Windows RRAS checks for this VendorID to associate the IKE SA with L2TP.
	MSNTVendorIDBytes = []byte{
		0x1e, 0x2b, 0x51, 0x69, 0x05, 0x99, 0x1c, 0x7d,
		0x7c, 0x96, 0xfc, 0xbf, 0xb5, 0x87, 0xe4, 0x61,
		0x00, 0x00, 0x00, 0x04,
	}
)

// NATDHash computes the NAT Discovery hash (RFC 3947 §3.2).
// HASH(CKY-I | CKY-R | IP | Port)
func NATDHash(hashAlg uint16, cookieI, cookieR [8]byte, addr *net.UDPAddr) []byte {
	buf := make([]byte, 0, 16+4+2)
	buf = append(buf, cookieI[:]...)
	buf = append(buf, cookieR[:]...)
	buf = append(buf, addr.IP.To4()...)
	portBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(portBytes, uint16(addr.Port))
	buf = append(buf, portBytes...)

	switch hashAlg {
	case HashAlgMD5:
		h := md5.Sum(buf)
		return h[:]
	default:
		h := sha1.Sum(buf)
		return h[:]
	}
}

// CheckNAT compares NAT-D hashes from both sides to detect NAT.
// Returns true if NAT is detected (hashes don't match).
func CheckNAT(ourHashes, peerHashes [][]byte) bool {
	if len(ourHashes) != len(peerHashes) {
		return true
	}
	for i := range ourHashes {
		if !bytesEqual(ourHashes[i], peerHashes[i]) {
			return true
		}
	}
	return false
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// WrapNATT wraps an IKE or ESP packet with the NAT-T non-ESP marker.
// For IKE on port 4500: prepend 4 zero bytes.
// For ESP on port 4500: prepend 4 zero bytes (same wrapper).
func WrapNATT(packet []byte) []byte {
	wrapped := make([]byte, NonESPMarker+len(packet))
	// First 4 bytes are zero (non-ESP marker)
	copy(wrapped[NonESPMarker:], packet)
	return wrapped
}

// UnwrapNATT strips the 4-byte non-ESP marker if present.
// Returns the inner packet and true if unwrapped, or the original packet and false.
func UnwrapNATT(data []byte) ([]byte, bool) {
	if len(data) < NonESPMarker+1 {
		return data, false
	}
	// Check if first 4 bytes are all zero (non-ESP marker)
	for i := 0; i < NonESPMarker; i++ {
		if data[i] != 0 {
			return data, false
		}
	}
	return data[NonESPMarker:], true
}

// IsESPHeader checks if the data starts with a valid ESP header
// (non-zero SPI, which distinguishes it from a non-ESP marker).
func IsESPHeader(data []byte) bool {
	if len(data) < 8 {
		return false
	}
	// ESP header starts with SPI (4 bytes) which should be non-zero
	for i := 0; i < 4; i++ {
		if data[i] != 0 {
			return true
		}
	}
	return false
}

// SendNATTKeepalive sends a NAT-T keepalive packet (single 0xFF byte).
func SendNATTKeepalive(conn *net.UDPConn, addr *net.UDPAddr) error {
	_, err := conn.WriteToUDP([]byte{NATTKeepaliveByte}, addr)
	if err != nil {
		return fmt.Errorf("sending NAT-T keepalive: %w", err)
	}
	return nil
}
