package health

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/l2tpproxy/l2tpproxy/internal/netstack"
)

// Server provides HTTP health and metrics endpoints.
type Server struct {
	bindAddr string
	dialer   *netstack.Dialer
	debug    bool

	// Health check config
	checkAddr    string
	checkInterval time.Duration

	// State
	ready    atomic.Bool
	healthy  atomic.Bool
	started  time.Time

	// Metrics
	bytesSent     atomic.Uint64
	bytesReceived atomic.Uint64
	connCount     atomic.Uint64
	errCount      atomic.Uint64

	httpServer *http.Server
}

// Config holds health server configuration.
type Config struct {
	BindAddr      string
	Dialer        *netstack.Dialer
	Debug         bool
	CheckAddr     string        // IP to ping through VPN (e.g. "8.8.8.8:80")
	CheckInterval time.Duration // default 5s
}

// NewServer creates a new health server.
func NewServer(cfg Config) *Server {
	if cfg.CheckInterval == 0 {
		cfg.CheckInterval = 5 * time.Second
	}
	return &Server{
		bindAddr:      cfg.BindAddr,
		dialer:        cfg.Dialer,
		debug:         cfg.Debug,
		checkAddr:     cfg.CheckAddr,
		checkInterval: cfg.CheckInterval,
		started:       time.Now(),
	}
}

// SetReady marks the server as ready to serve traffic.
func (s *Server) SetReady(ready bool) {
	s.ready.Store(ready)
}

// Start starts the health check loop and HTTP server.
func (s *Server) Start() {
	if s.bindAddr == "" {
		return
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/readyz", s.handleReadyz)
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/metrics", s.handleMetrics)

	s.httpServer = &http.Server{
		Addr:    s.bindAddr,
		Handler: mux,
	}

	go func() {
		if s.debug {
			log.Printf("[health] listening on %s", s.bindAddr)
		}
		if err := s.httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			if s.debug {
				log.Printf("[health] server error: %v", err)
			}
		}
	}()

	// Start health check loop
	go s.checkLoop()
}

// Stop stops the health server.
func (s *Server) Stop() {
	if s.httpServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		s.httpServer.Shutdown(ctx)
	}
}

// IncBytesSent increments the bytes-sent counter.
func (s *Server) IncBytesSent(n uint64) { s.bytesSent.Add(n) }

// IncBytesReceived increments the bytes-received counter.
func (s *Server) IncBytesReceived(n uint64) { s.bytesReceived.Add(n) }

// IncConnCount increments the connection counter.
func (s *Server) IncConnCount() { s.connCount.Add(1) }

// IncErrCount increments the error counter.
func (s *Server) IncErrCount() { s.errCount.Add(1) }

func (s *Server) checkLoop() {
	ticker := time.NewTicker(s.checkInterval)
	defer ticker.Stop()

	for range ticker.C {
		if s.dialer == nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		conn, err := s.dialer.DialContext(ctx, "tcp", s.checkAddr)
		cancel()
		if err != nil {
			s.healthy.Store(false)
			if s.debug {
				log.Printf("[health] check failed: %v", err)
			}
		} else {
			conn.Close()
			s.healthy.Store(true)
		}
	}
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if s.ready.Load() {
		w.WriteHeader(http.StatusOK)
		fmt.Fprintln(w, "ready")
	} else {
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprintln(w, "not ready")
	}
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if s.healthy.Load() {
		w.WriteHeader(http.StatusOK)
		fmt.Fprintln(w, "healthy")
	} else {
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprintln(w, "unhealthy")
	}
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	metrics := map[string]interface{}{
		"uptime_seconds":  time.Since(s.started).Seconds(),
		"ready":           s.ready.Load(),
		"healthy":         s.healthy.Load(),
		"bytes_sent":      s.bytesSent.Load(),
		"bytes_received":  s.bytesReceived.Load(),
		"connections":     s.connCount.Load(),
		"errors":          s.errCount.Load(),
	}
	json.NewEncoder(w).Encode(metrics)
}

// Ensure net is used.
var _ net.Addr = (*net.TCPAddr)(nil)
