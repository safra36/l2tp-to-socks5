package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/l2tpproxy/l2tpproxy/internal/netstack"
)

// HTTPProxy implements an HTTP CONNECT proxy server.
type HTTPProxy struct {
	bindAddr string
	dialer   *netstack.Dialer
	username string
	password string
	debug    bool

	listener net.Listener
	wg       sync.WaitGroup
}

// HTTPProxyConfig holds configuration for the HTTP proxy.
type HTTPProxyConfig struct {
	BindAddr string
	Dialer   *netstack.Dialer
	Username string // optional Basic auth
	Password string // optional Basic auth
	Debug    bool
}

// NewHTTPProxy creates a new HTTP CONNECT proxy server.
func NewHTTPProxy(cfg HTTPProxyConfig) *HTTPProxy {
	return &HTTPProxy{
		bindAddr: cfg.BindAddr,
		dialer:   cfg.Dialer,
		username: cfg.Username,
		password: cfg.Password,
		debug:    cfg.Debug,
	}
}

// ListenAndServe starts the HTTP proxy server and blocks.
func (h *HTTPProxy) ListenAndServe() error {
	ln, err := net.Listen("tcp", h.bindAddr)
	if err != nil {
		return fmt.Errorf("HTTP proxy listen on %s: %w", h.bindAddr, err)
	}
	h.listener = ln

	if h.debug {
		log.Printf("[HTTP] proxy listening on %s", h.bindAddr)
	}

	for {
		conn, err := ln.Accept()
		if err != nil {
			return fmt.Errorf("HTTP proxy accept: %w", err)
		}
		h.wg.Add(1)
		go func() {
			defer h.wg.Done()
			h.handleConn(conn)
		}()
	}
}

// Shutdown stops the HTTP proxy server.
func (h *HTTPProxy) Shutdown() {
	if h.listener != nil {
		h.listener.Close()
	}
	h.wg.Wait()
}

func (h *HTTPProxy) handleConn(client net.Conn) {
	defer client.Close()

	br := bufio.NewReader(client)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}

	// Check Basic auth if configured
	if h.username != "" {
		if !h.checkAuth(req) {
			resp := &http.Response{
				StatusCode: 407,
				ProtoMajor: 1,
				ProtoMinor: 1,
				Header:     make(http.Header),
			}
			resp.Header.Set("Proxy-Authenticate", `Basic realm="l2tpproxy"`)
			resp.Write(client)
			return
		}
	}

	if req.Method != http.MethodConnect {
		// Absolute-form request (GET http://host/path): forward it over the VPN.
		h.handlePlainHTTP(client, req)
		return
	}

	targetAddr := req.Host
	if !strings.Contains(targetAddr, ":") {
		targetAddr += ":80"
	}

	if h.debug {
		log.Printf("[HTTP] CONNECT %s", targetAddr)
	}

	// Dial through VPN
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	remote, err := h.dialer.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		if h.debug {
			log.Printf("[HTTP] dial %s failed: %v", targetAddr, err)
		}
		resp := &http.Response{
			StatusCode: 502,
			ProtoMajor: 1,
			ProtoMinor: 1,
			Header:     make(http.Header),
		}
		resp.Write(client)
		return
	}
	defer remote.Close()

	// Send 200 Connection Established
	_, err = client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	if err != nil {
		return
	}

	// Relay bidirectional
	relay(client, remote)
}

// handlePlainHTTP forwards a non-CONNECT (plain HTTP) proxy request to the
// origin server through the VPN and streams the response back. One request per
// connection: hop-by-hop headers are stripped and Connection: close is forced,
// which every HTTP client handles.
func (h *HTTPProxy) handlePlainHTTP(client net.Conn, req *http.Request) {
	targetAddr := req.Host
	if targetAddr == "" && req.URL != nil {
		targetAddr = req.URL.Host
	}
	if targetAddr == "" {
		resp := &http.Response{StatusCode: 400, ProtoMajor: 1, ProtoMinor: 1, Header: make(http.Header)}
		resp.Write(client)
		return
	}
	if !strings.Contains(targetAddr, ":") {
		targetAddr += ":80"
	}

	if h.debug {
		log.Printf("[HTTP] %s %s", req.Method, req.URL)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	remote, err := h.dialer.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		if h.debug {
			log.Printf("[HTTP] dial %s failed: %v", targetAddr, err)
		}
		resp := &http.Response{StatusCode: 502, ProtoMajor: 1, ProtoMinor: 1, Header: make(http.Header)}
		resp.Write(client)
		return
	}
	defer remote.Close()

	// Strip proxy/hop-by-hop headers before forwarding to the origin.
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	req.Header.Set("Connection", "close")
	req.Close = true
	req.RequestURI = "" // Write uses req.URL (origin-form) + Host header

	if err := req.Write(remote); err != nil {
		return
	}
	io.Copy(client, remote)
}

func (h *HTTPProxy) checkAuth(req *http.Request) bool {
	authHeader := req.Header.Get("Proxy-Authorization")
	if authHeader == "" {
		return false
	}

	if !strings.HasPrefix(authHeader, "Basic ") {
		return false
	}

	decoded, err := base64.StdEncoding.DecodeString(authHeader[6:])
	if err != nil {
		return false
	}

	parts := strings.SplitN(string(decoded), ":", 2)
	if len(parts) != 2 {
		return false
	}

	return parts[0] == h.username && parts[1] == h.password
}
