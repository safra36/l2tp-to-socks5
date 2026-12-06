package proxy

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"

	"github.com/l2tpproxy/l2tpproxy/internal/netstack"
)

// SOCKS5 constants (RFC 1928)
const (
	socks5Version = 0x05

	// Auth methods
	socks5AuthNone     = 0x00
	socks5AuthUserPass = 0x02
	socks5AuthNoAccept = 0xFF

	// Commands
	socks5CmdConnect = 0x01

	// Address types
	socks5AtypIPv4   = 0x01
	socks5AtypDomain = 0x03
	socks5AtypIPv6   = 0x04

	// Reply codes
	socks5RepSuccess        = 0x00
	socks5RepGeneralFailure = 0x01
	socks5RepNotAllowed     = 0x02
	socks5RepNetUnreachable = 0x03
	socks5RepHostUnreach    = 0x04
	socks5RepConnRefused    = 0x05
	socks5RepCmdNotSupport  = 0x07
	socks5RepAtypNotSupport = 0x08
)

// SOCKS5Server implements a SOCKS5 proxy server (RFC 1928).
type SOCKS5Server struct {
	bindAddr string
	dialer   *netstack.Dialer
	username string
	password string
	debug    bool

	listener net.Listener
	wg       sync.WaitGroup
}

// SOCKS5Config holds configuration for the SOCKS5 server.
type SOCKS5Config struct {
	BindAddr string
	Dialer   *netstack.Dialer
	Username string // optional
	Password string // optional
	Debug    bool
}

// NewSOCKS5Server creates a new SOCKS5 proxy server.
func NewSOCKS5Server(cfg SOCKS5Config) *SOCKS5Server {
	return &SOCKS5Server{
		bindAddr: cfg.BindAddr,
		dialer:   cfg.Dialer,
		username: cfg.Username,
		password: cfg.Password,
		debug:    cfg.Debug,
	}
}

// ListenAndServe starts the SOCKS5 server and blocks.
func (s *SOCKS5Server) ListenAndServe() error {
	ln, err := net.Listen("tcp", s.bindAddr)
	if err != nil {
		return fmt.Errorf("SOCKS5 listen on %s: %w", s.bindAddr, err)
	}
	s.listener = ln

	if s.debug {
		log.Printf("[SOCKS5] listening on %s", s.bindAddr)
	}

	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			default:
				return fmt.Errorf("SOCKS5 accept: %w", err)
			}
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handleConn(conn)
		}()
	}
}

// Shutdown stops the SOCKS5 server.
func (s *SOCKS5Server) Shutdown() {
	if s.listener != nil {
		s.listener.Close()
	}
	s.wg.Wait()
}

func (s *SOCKS5Server) handleConn(client net.Conn) {
	defer client.Close()

	// --- Auth negotiation ---
	// Client greeting: version(1) + nmethods(1) + methods(nmethods)
	header := make([]byte, 2)
	if _, err := io.ReadFull(client, header); err != nil {
		return
	}
	if header[0] != socks5Version {
		return
	}
	nMethods := int(header[1])
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(client, methods); err != nil {
		return
	}

	// Select auth method. With no credentials configured, prefer no-auth but
	// also accept user/pass (and allow any credentials): clients like Telegram
	// Desktop offer ONLY user/pass when their proxy dialog has credentials
	// filled in, and rejecting the greeting leaves them stuck "connecting".
	hasAuth := s.username != ""
	selectedMethod := byte(socks5AuthNoAccept)
	if !hasAuth {
		for _, m := range methods {
			if m == socks5AuthNone {
				selectedMethod = socks5AuthNone
				break
			}
		}
		if selectedMethod == socks5AuthNoAccept {
			for _, m := range methods {
				if m == socks5AuthUserPass {
					selectedMethod = socks5AuthUserPass
					break
				}
			}
		}
	} else {
		// Require user/pass auth
		for _, m := range methods {
			if m == socks5AuthUserPass {
				selectedMethod = socks5AuthUserPass
				break
			}
		}
	}

	// Send method selection
	if _, err := client.Write([]byte{socks5Version, selectedMethod}); err != nil {
		return
	}
	if selectedMethod == socks5AuthNoAccept {
		return
	}

	// --- User/Pass auth (RFC 1929) ---
	if selectedMethod == socks5AuthUserPass {
		if !s.handleUserPassAuth(client) {
			return
		}
	}

	// --- Request ---
	// version(1) + cmd(1) + rsv(1) + atyp(1) + addr(var) + port(2)
	reqHeader := make([]byte, 4)
	if _, err := io.ReadFull(client, reqHeader); err != nil {
		return
	}
	if reqHeader[0] != socks5Version {
		return
	}
	cmd := reqHeader[1]
	atyp := reqHeader[3]

	if cmd != socks5CmdConnect {
		s.sendReply(client, socks5RepCmdNotSupport, nil, 0)
		return
	}

	// Read address
	var targetHost string
	switch atyp {
	case socks5AtypIPv4:
		addr := make([]byte, 4)
		if _, err := io.ReadFull(client, addr); err != nil {
			return
		}
		targetHost = net.IP(addr).String()
	case socks5AtypDomain:
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(client, lenBuf); err != nil {
			return
		}
		domain := make([]byte, lenBuf[0])
		if _, err := io.ReadFull(client, domain); err != nil {
			return
		}
		targetHost = string(domain)
	case socks5AtypIPv6:
		addr := make([]byte, 16)
		if _, err := io.ReadFull(client, addr); err != nil {
			return
		}
		targetHost = net.IP(addr).String()
	default:
		s.sendReply(client, socks5RepAtypNotSupport, nil, 0)
		return
	}

	// Read port
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(client, portBuf); err != nil {
		return
	}
	targetPort := binary.BigEndian.Uint16(portBuf)
	targetAddr := fmt.Sprintf("%s:%d", targetHost, targetPort)

	if s.debug {
		log.Printf("[SOCKS5] CONNECT %s", targetAddr)
	}

	// Dial through VPN
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	remote, err := s.dialer.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		if s.debug {
			log.Printf("[SOCKS5] dial %s failed: %v", targetAddr, err)
		}
		s.sendReply(client, socks5RepHostUnreach, nil, 0)
		return
	}
	defer remote.Close()

	// Send success reply
	s.sendReply(client, socks5RepSuccess, nil, 0)

	// Relay bidirectional
	relay(client, remote)
}

func (s *SOCKS5Server) handleUserPassAuth(client net.Conn) bool {
	// RFC 1929: version(1) + ulen(1) + uname(ulen) + plen(1) + passwd(plen)
	authHeader := make([]byte, 2)
	if _, err := io.ReadFull(client, authHeader); err != nil {
		return false
	}
	if authHeader[0] != 0x01 { // auth version
		return false
	}

	ulen := int(authHeader[1])
	uname := make([]byte, ulen)
	if _, err := io.ReadFull(client, uname); err != nil {
		return false
	}

	plenBuf := make([]byte, 1)
	if _, err := io.ReadFull(client, plenBuf); err != nil {
		return false
	}
	plen := int(plenBuf[0])
	passwd := make([]byte, plen)
	if _, err := io.ReadFull(client, passwd); err != nil {
		return false
	}

	// With no credentials configured, accept whatever the client sent (it only
	// negotiated user/pass because that's all it offered). Otherwise verify.
	if s.username == "" || (string(uname) == s.username && string(passwd) == s.password) {
		client.Write([]byte{0x01, 0x00}) // success
		return true
	}

	client.Write([]byte{0x01, 0x01}) // failure
	return false
}

func (s *SOCKS5Server) sendReply(client net.Conn, rep byte, bindAddr net.IP, bindPort uint16) {
	// version(1) + rep(1) + rsv(1) + atyp(1) + bind_addr(4) + bind_port(2)
	reply := make([]byte, 10)
	reply[0] = socks5Version
	reply[1] = rep
	reply[2] = 0x00 // rsv
	reply[3] = socks5AtypIPv4
	if bindAddr != nil {
		copy(reply[4:8], bindAddr.To4())
	}
	binary.BigEndian.PutUint16(reply[8:10], bindPort)
	client.Write(reply)
}

// relay copies data bidirectional between two connections.
func relay(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		io.Copy(b, a)
		// Signal the other direction to stop
		if tc, ok := b.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
	}()

	go func() {
		defer wg.Done()
		io.Copy(a, b)
		if tc, ok := a.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
	}()

	wg.Wait()
}
