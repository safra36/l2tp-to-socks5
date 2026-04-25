package ike

import (
	"encoding/binary"
	"os"
	"sync"
	"time"
)

// PcapWriter writes raw packets to a pcap file for Wireshark analysis.
type PcapWriter struct {
	mu   sync.Mutex
	file *os.File
}

// NewPcapWriter creates a new pcap writer that writes to the specified file.
func NewPcapWriter(path string) (*PcapWriter, error) {
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}

	// Write pcap global header (UDP link type = 1)
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr[0:4], 0xa1b2c3d4) // magic number
	binary.LittleEndian.PutUint16(hdr[4:6], 2)          // version major
	binary.LittleEndian.PutUint16(hdr[6:8], 4)          // version minor
	binary.LittleEndian.PutUint32(hdr[8:12], 0)         // timezone offset
	binary.LittleEndian.PutUint32(hdr[12:16], 0)        // timestamp accuracy
	binary.LittleEndian.PutUint32(hdr[16:20], 65535)    // snaplen
	binary.LittleEndian.PutUint32(hdr[20:24], 1)        // link type (LINKTYPE_NULL)
	if _, err := f.Write(hdr); err != nil {
		f.Close()
		return nil, err
	}

	return &PcapWriter{file: f}, nil
}

// WritePacket writes a single packet to the pcap file.
func (w *PcapWriter) WritePacket(data []byte, inbound bool) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.file == nil {
		return
	}

	now := time.Now()
	sec := uint32(now.Unix())
	usec := uint32(now.Nanosecond() / 1000)

	// For LINKTYPE_NULL, prepend a 4-byte header indicating the protocol family.
	// AF_INET = 2, but inbound vs outbound is indicated by direction.
	linkType := uint32(2) // AF_INET
	if !inbound {
		linkType = 2 | 0x80000000 // AF_INET with outbound flag (some pcap readers use this)
	}

	// pcap packet header: ts_sec(4) + ts_usec(4) + incl_len(4) + orig_len(4) = 16 bytes
	inclLen := uint32(4 + len(data)) // 4 bytes link header + packet data
	pktHdr := make([]byte, 16)
	binary.LittleEndian.PutUint32(pktHdr[0:4], sec)
	binary.LittleEndian.PutUint32(pktHdr[4:8], usec)
	binary.LittleEndian.PutUint32(pktHdr[8:12], inclLen)
	binary.LittleEndian.PutUint32(pktHdr[12:16], inclLen)

	w.file.Write(pktHdr)

	// Write link-layer header (4 bytes for NULL/Loopback)
	linkHdr := make([]byte, 4)
	binary.LittleEndian.PutUint32(linkHdr, linkType)
	w.file.Write(linkHdr)

	// Write packet data
	w.file.Write(data)
}

// Close closes the pcap file.
func (w *PcapWriter) Close() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file != nil {
		w.file.Close()
		w.file = nil
	}
}
