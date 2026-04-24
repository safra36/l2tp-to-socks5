package manager

import (
	"fmt"
	"log"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/l2tpproxy/l2tpproxy/internal/config"
	"github.com/l2tpproxy/l2tpproxy/internal/health"
	ikePkg "github.com/l2tpproxy/l2tpproxy/internal/ike"
	"github.com/l2tpproxy/l2tpproxy/internal/l2tp"
	"github.com/l2tpproxy/l2tpproxy/internal/netstack"
	"github.com/l2tpproxy/l2tpproxy/internal/ppp"
	"github.com/l2tpproxy/l2tpproxy/internal/proxy"
)

// Manager orchestrates the full VPN connection lifecycle:
// IKE Phase 1 → IKE Phase 2 → L2TP → PPP → netstack → proxy serving → reconnect.
type Manager struct {
	cfg   *config.Config
	debug bool

	// Channels
	done       chan struct{}
	shutdownWg sync.WaitGroup

	// Connection state (protected by mu)
	mu       sync.RWMutex
	conn     *net.UDPConn
	vpnStack *netstack.VPNStack

	// Phase 1 state for rekey
	initiatorCookie [8]byte
	responderCookie  [8]byte
	encKey          []byte
	hashAlg         uint16
	encAlg          uint16
	iv              []byte
	natDetected     bool

	// PPP negotiation result
	pppConfig *ppp.IPCPConfig

	// Subsystems
	espCh          *ikePkg.ESPChannel
	l2tp           *l2tp.ControlPlane
	l2tpKeepalive  *l2tp.KeepaliveManager
	dpd            *ikePkg.DPDHandler
	socks5Server   *proxy.SOCKS5Server
	httpProxy       *proxy.HTTPProxy
	healthServer    *health.Server
	reconnectState  *ReconnectState

	// Proxy dialer (set after PPP negotiation)
	dialer *netstack.Dialer

	// Rekey timers
	ikeRekeyTimer  *time.Timer
	espRekeyTimer   *time.Timer

	// Connection status
	established atomic.Bool
	phase1Time time.Time
}

// New creates a new Manager.
func New(cfg *config.Config, debug bool) (*Manager, error) {
	return &Manager{
		cfg:   cfg,
		debug: debug,
		done:  make(chan struct{}),
		reconnectState: NewReconnectState(
			time.Duration(cfg.VPN.ReconnectDelay) * time.Second),
	}, nil
}

// Run starts the manager and blocks until shutdown.
// It handles reconnection automatically if AutoReconnect is enabled.
func (m *Manager) Run() error {
	log.Printf("l2tpproxy starting, connecting to %s", m.cfg.VPN.Server)

	for {
		if err := m.connect(); err != nil {
			if m.cfg.VPN.AutoReconnect {
				log.Printf("[manager] connection failed: %v", err)
				if !m.reconnectState.Wait(m.done) {
					return nil
				}
				continue
			}
			return fmt.Errorf("connection failed: %w", err)
		}

		// Connected successfully — reset backoff
		m.reconnectState.Reset()

		// Block until disconnected or shutdown
		select {
		case <-m.done:
			return m.shutdown()
		}
	}
}

// connect establishes the full VPN tunnel. Returns when the tunnel drops.
func (m *Manager) connect() error {
	// --- 1. Create UDP connection ---
	port := 500
	if m.natDetected {
		port = 4500
	}

	serverAddr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("%s:%d", m.cfg.VPN.Server, port))
	if err != nil {
		return fmt.Errorf("resolving VPN server: %w", err)
	}

	// Detect real outbound local IP before binding (needed for NAT-D + ID).
	var localIP net.IP
	if dc, derr := net.Dial("udp4", serverAddr.String()); derr == nil {
		localIP = dc.LocalAddr().(*net.UDPAddr).IP
		dc.Close()
	}

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{Port: m.cfg.VPN.SourcePort})
	if err != nil {
		return fmt.Errorf("listening UDP: %w", err)
	}
	m.mu.Lock()
	m.conn = conn
	m.mu.Unlock()

	localAddr := &net.UDPAddr{IP: localIP, Port: m.cfg.VPN.SourcePort}

	if m.debug {
		log.Printf("[manager] local IP: %s", localAddr.IP)
	}

	// --- 2. IKE Phase 1 (Main Mode) ---
	psk := []byte(m.cfg.VPN.PSK)
	mmCfg := ikePkg.MainModeConfig{
		Server:      m.cfg.VPN.Server,
		Port:        port,
		PSK:         psk,
		LocalIP:     localAddr.IP,
		Conn:        conn,
		IKELifetime: m.cfg.VPN.IKELifetime,
		Debug:       m.debug,
	}

	mm, err := ikePkg.NewMainModeSession(mmCfg)
	if err != nil {
		conn.Close()
		return fmt.Errorf("creating IKE session: %w", err)
	}
	if _, err := mm.Run(); err != nil {
		conn.Close()
		return fmt.Errorf("IKE Phase 1: %w", err)
	}

	// If main mode floated to :4500, pick up the new conn/addr.
	conn = mm.GetConn()
	serverAddr = mm.GetServerAddr()
	m.mu.Lock()
	m.conn = conn
	m.mu.Unlock()

	iCookie, rCookie := mm.GetCookies()
	m.mu.Lock()
	m.initiatorCookie = iCookie
	m.encAlg = mm.GetEncAlg()
	m.hashAlg = mm.GetHashAlg()
	m.natDetected = mm.IsNATDetected()
	m.mu.Unlock()

	if m.natDetected {
		if m.debug {
			log.Printf("[manager] NAT detected, using NAT-T")
		}
	}

	keys := mm.GetKeys()
	m.mu.Lock()
	m.encKey = keys.EncKey
	m.iv = keys.IV
	m.phase1Time = time.Now()
	m.mu.Unlock()

	// Close Phase 1 session (keeps conn open)
	mm.Close()

	if m.debug {
		log.Printf("[manager] IKE Phase 1 established")
	}

	// --- 3. IKE Phase 2 (Quick Mode) ---
	qmCfg := ikePkg.QuickModeConfig{
		Conn:            conn,
		ServerAddr:      serverAddr,
		Debug:           m.debug,
		InitiatorCookie: iCookie,
		ResponderCookie: rCookie,
		SKEYIDd:         keys.SKEYID_d,
		SKEYIDa:         keys.SKEYID_a,
		EncAlg:          m.encAlg,
		HashAlg:         m.hashAlg,
		EncKey:          m.encKey,
		IV:              m.iv,
		LocalIP:         localAddr.IP,
		RemoteIP:        serverAddr.IP,
		NATT:            m.natDetected,
	}

	qm, err := ikePkg.NewQuickModeSession(qmCfg)
	if err != nil {
		conn.Close()
		return fmt.Errorf("creating QM session: %w", err)
	}
	espCfg, err := qm.Run()
	if err != nil {
		conn.Close()
		return fmt.Errorf("IKE Phase 2: %w", err)
	}

	if m.debug {
		log.Printf("[manager] IKE Phase 2 established: SPI=0x%08x", espCfg.OutSPI)
	}

	// --- 4. ESP channel ---
	espCh, err := ikePkg.NewESPChannel(*espCfg, conn, serverAddr, m.natDetected, m.debug)
	if err != nil {
		conn.Close()
		return fmt.Errorf("creating ESP channel: %w", err)
	}
	m.mu.Lock()
	m.espCh = espCh
	m.mu.Unlock()

	// Start NAT-T keepalive
	espCh.StartNATTKeepalive(20*time.Second, m.done)

	// --- 5. L2TP Control Plane ---
	// Build send/recv functions that wrap/unwraps L2TP in ESP
	l2tpSendFunc := func(data []byte) error {
		return espCh.Send(data)
	}

	l2tpRecvFunc := func() ([]byte, error) {
		return espCh.Receive()
	}

	l2tpCP := l2tp.NewControlPlane(l2tp.ControlPlaneConfig{
		SendFunc: l2tpSendFunc,
		RecvFunc: l2tpRecvFunc,
		Debug:    m.debug,
	})

	// Start L2TP keepalive
	keepalive := l2tp.NewKeepaliveManager(l2tpCP, 60*time.Second, m.debug)
	keepalive.Start()

	m.mu.Lock()
	m.l2tp = l2tpCP
	m.l2tpKeepalive = keepalive
	m.mu.Unlock()

	// Run L2TP handshake in background
	l2tpErrCh := make(chan error, 1)
	go func() {
		l2tpErrCh <- l2tpCP.Run()
	}()

	// Wait for L2TP tunnel + session to establish (SCCRP or timeout)
	select {
	case err := <-l2tpErrCh:
		if err != nil {
			keepalive.Stop()
			espCh.Close()
			conn.Close()
			return fmt.Errorf("L2TP: %w", err)
		}
	case <-time.After(15 * time.Second):
		keepalive.Stop()
		espCh.Close()
		conn.Close()
		return fmt.Errorf("L2TP handshake timeout")
	case <-m.done:
		keepalive.Stop()
		espCh.Close()
		conn.Close()
		return fmt.Errorf("shutdown")
	}

	if m.debug {
		log.Printf("[manager] L2TP tunnel established")
	}

	// --- 6. PPP negotiation ---
	pppCfg, err := m.negotiatePPP(l2tpCP)
	if err != nil {
		keepalive.Stop()
		espCh.Close()
		l2tpCP.Shutdown()
		conn.Close()
		return fmt.Errorf("PPP negotiation: %w", err)
	}

	if m.debug {
		log.Printf("[manager] PPP established: local=%s remote=%s DNS=%s",
			pppCfg.LocalIP, pppCfg.RemoteIP, pppCfg.PrimaryDNS)
	}

	m.mu.Lock()
	m.pppConfig = pppCfg
	m.mu.Unlock()

	// --- 7. gVisor netstack ---
	vpnStack, err := netstack.NewStack(netstack.StackConfig{
		InnerIP:     pppCfg.LocalIP,
		MTU:         uint32(m.cfg.VPN.MTU),
		SendFunc:    m.encapsulateAndSend,
		VPNServerIP: serverAddr.IP,
		Debug:       m.debug,
	})
	if err != nil {
		keepalive.Stop()
		espCh.Close()
		l2tpCP.Shutdown()
		conn.Close()
		return fmt.Errorf("creating netstack: %w", err)
	}

	m.mu.Lock()
	m.vpnStack = vpnStack
	m.mu.Unlock()

	// Set DNS servers
	if !pppCfg.PrimaryDNS.Equal(net.IPv4zero) {
		// Configure DNS on the netstack
		// (netstack uses system DNS by default; this is informational)
		if m.debug {
			log.Printf("[manager] DNS servers: %s, %s", pppCfg.PrimaryDNS, pppCfg.SecondaryDNS)
		}
	}

	// Start ESP → netstack packet injection loop
	// This runs in a goroutine to continuously drain ESP and inject into netstack
	espRecvDone := make(chan struct{})
	m.shutdownWg.Add(1)
	go func() {
		defer m.shutdownWg.Done()
		m.espReceiveLoop(espCh, vpnStack)
		close(espRecvDone)
	}()

	// --- 8. Start proxies ---
	dialer := netstack.NewDialer(vpnStack)
	m.mu.Lock()
	m.dialer = dialer
	m.mu.Unlock()

	// Start health server
	if m.cfg.Health.BindAddress != "" {
		hs := health.NewServer(health.Config{
			BindAddr:      m.cfg.Health.BindAddress,
			Dialer:        dialer,
			Debug:         m.debug,
			CheckAddr:     m.cfg.Health.CheckAlive + ":80",
			CheckInterval: time.Duration(m.cfg.Health.CheckAliveInterval) * time.Second,
		})
		hs.Start()
		m.mu.Lock()
		m.healthServer = hs
		m.mu.Unlock()
	}

	// Start SOCKS5 proxy
	if m.cfg.Proxy.Socks5Bind != "" {
		s5 := proxy.NewSOCKS5Server(proxy.SOCKS5Config{
			BindAddr: m.cfg.Proxy.Socks5Bind,
			Dialer:   dialer,
			Username: m.cfg.Proxy.Socks5User,
			Password: m.cfg.Proxy.Socks5Pass,
			Debug:    m.debug,
		})
		m.shutdownWg.Add(1)
		go func() {
			defer m.shutdownWg.Done()
			s5.ListenAndServe()
		}()
		m.mu.Lock()
		m.socks5Server = s5
		m.mu.Unlock()
	}

	// Start HTTP proxy
	if m.cfg.Proxy.HTTPBind != "" {
		hp := proxy.NewHTTPProxy(proxy.HTTPProxyConfig{
			BindAddr: m.cfg.Proxy.HTTPBind,
			Dialer:   dialer,
			Username: m.cfg.Proxy.HTTPUser,
			Password: m.cfg.Proxy.HTTPPass,
			Debug:   m.debug,
		})
		m.shutdownWg.Add(1)
		go func() {
			defer m.shutdownWg.Done()
			hp.ListenAndServe()
		}()
		m.mu.Lock()
		m.httpProxy = hp
		m.mu.Unlock()
	}

	// --- 9. DPD handler ---
	m.mu.RLock()
	dpdCfg := ikePkg.DPDConfig{
		Conn:            conn,
		ServerAddr:      serverAddr,
		Debug:           m.debug,
		InitiatorCookie: m.initiatorCookie,
		ResponderCookie: rCookie,
		EncAlg:          m.encAlg,
		HashAlg:         m.hashAlg,
		EncKey:          m.encKey,
		AuthKey:         keys.SKEYID_a,
		IV:              m.iv,
		Interval:        30 * time.Second,
		Timeout:         5 * time.Second,
		MaxRetries:      3,
	}
	m.mu.RUnlock()

	dpdH := ikePkg.NewDPDHandler(dpdCfg)
	m.mu.Lock()
	m.dpd = dpdH
	m.mu.Unlock()

	// Start DPD goroutine
	m.shutdownWg.Add(1)
	go func() {
		defer m.shutdownWg.Done()
		dpdH.Run(30*time.Second, 5*time.Second, 3)
	}()

	// Start rekey timers
	m.scheduleRekey()

	// Mark as established
	m.established.Store(true)
	log.Printf("[manager] VPN tunnel established")
	log.Printf("  SOCKS5 proxy: %s", m.cfg.Proxy.Socks5Bind)
	log.Printf("  HTTP proxy:   %s", m.cfg.Proxy.HTTPBind)
	log.Printf("  Health:       %s", m.cfg.Health.BindAddress)

	// Wait for disconnect
	select {
	case <-m.done:
		// Shutdown signal
	case <-l2tpCP.DisconnectCh:
		log.Printf("[manager] L2TP tunnel disconnected by server")
	case <-dpdH.DeadCh:
		log.Printf("[manager] DPD: peer declared dead")
	}

	// Connection dropped
	m.established.Store(false)

	// Cancel rekey timers
	m.mu.Lock()
	if m.ikeRekeyTimer != nil {
		m.ikeRekeyTimer.Stop()
	}
	if m.espRekeyTimer != nil {
		m.espRekeyTimer.Stop()
	}
	m.mu.Unlock()

	// Stop DPD
	dpdH.Stop()

	// Stop ESP receive loop
	close(espRecvDone)

	// Drain ESP
	m.mu.RLock()
	espCh.Close()
	m.mu.RUnlock()

	// Stop L2TP keepalive
	keepalive.Stop()
	l2tpCP.Shutdown()

	// Stop proxies
	m.mu.RLock()
	if m.socks5Server != nil {
		m.socks5Server.Shutdown()
	}
	if m.httpProxy != nil {
		m.httpProxy.Shutdown()
	}
	if m.healthServer != nil {
		m.healthServer.Stop()
	}
	m.mu.RUnlock()

	// Close netstack
	vpnStack.Close()

	// Close UDP conn
	conn.Close()

	log.Printf("[manager] tunnel closed")

	return nil
}

// espReceiveLoop continuously receives ESP packets and injects into netstack.
func (m *Manager) espReceiveLoop(espCh *ikePkg.ESPChannel, vs *netstack.VPNStack) {
	for {
		select {
		case <-m.done:
			return
		default:
		}

		// Set a short timeout so we can check m.done periodically
		m.mu.RLock()
		conn := m.conn
		m.mu.RUnlock()

		if conn == nil {
			return
		}

		// Non-blocking receive using SetReadDeadline
		conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))

		plaintext, err := espCh.Receive()
		if err != nil {
			// Timeout is expected; check for shutdown
			if os.IsTimeout(err) {
				continue
			}
			if m.debug {
				log.Printf("[manager] ESP receive error: %v", err)
			}
			// Disconnection — signal via done channel
			select {
			case <-m.done:
			default:
				// Notify shutdown
				select {
				case <-m.done:
				default:
					// Don't block
				}
			}
			return
		}

		// Decode L2TP data frame
		_, _, _, _, payload, err := l2tp.DecodeDataFrame(plaintext)
		if err != nil {
			if m.debug {
				log.Printf("[manager] L2TP decode error: %v", err)
			}
			continue
		}

		// Check if this is a PPP data frame
		if len(payload) < 2 {
			continue
		}

		// Check for PPP frame header (0xFF 0x03)
		if payload[0] == 0xFF && payload[1] == 0x03 {
			// Extract IP packet from PPP frame
			ipPacket, err := ppp.ExtractIPPacket(payload)
			if err != nil {
				if m.debug {
					log.Printf("[manager] PPP extract error: %v", err)
				}
				continue
			}
			if len(ipPacket) > 0 {
				vs.InjectPacket(ipPacket)
			}
		}
	}
}

// encapsulateAndSend receives IP packets from netstack and sends them through the tunnel.
// This is the sendFunc passed to NewStack.
func (m *Manager) encapsulateAndSend(ipPacket []byte) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.l2tp == nil || m.espCh == nil {
		return
	}

	// Encode as PPP frame: 0xFF 0x03 0x00 0x21 + IP packet
	pppFrame := ppp.EncodeIPFrame(ipPacket)

	// Encode as L2TP data frame and send through ESP
	if err := m.l2tp.SendDataFrame(pppFrame); err != nil {
		if m.debug {
			log.Printf("[manager] L2TP send error: %v", err)
		}
	}
}

// negotiatePPP runs the full PPP negotiation: LCP → Auth → IPCP.
func (m *Manager) negotiatePPP(l2tpCP *l2tp.ControlPlane) (*ppp.IPCPConfig, error) {
	pppFrameCh := l2tpCP.GetPPPFrameChannel()

	// Build LCP negotiator
	lcp := ppp.NewLCPNegotiator(uint16(m.cfg.VPN.MTU), m.debug)
	lcpID := uint8(1)

	// Build auth negotiator
	auth := ppp.NewAuthNegotiator(m.cfg.VPN.Username, m.cfg.VPN.Password, m.debug)

	// Build IPCP negotiator
	ipcp := ppp.NewIPCPNegotiator(m.debug)

	// Send initial LCP Configure-Request
	lcpReq := lcp.BuildConfigureRequest(lcpID)
	if err := l2tpCP.SendDataFrame(lcpReq); err != nil {
		return nil, fmt.Errorf("sending initial LCP req: %w", err)
	}
	lcpID++

	// PPP negotiation state
	lcpDone := false
	authDone := false
	ipcpDone := false

	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()

	for {
		select {
		case frame, ok := <-pppFrameCh:
			if !ok {
				return nil, fmt.Errorf("PPP frame channel closed")
			}

			// Parse PPP frame
			proto, payload, err := ppp.DecodeFrame(frame)
			if err != nil {
				if m.debug {
					log.Printf("[manager] PPP decode error: %v", err)
				}
				continue
			}

			// Handle by protocol
			switch proto {
			case ppp.ProtoLCP:
				response, err := lcp.HandleMessage(payload)
				if err != nil {
					return nil, fmt.Errorf("LCP error: %w", err)
				}
				if response != nil {
					if err := l2tpCP.SendDataFrame(response); err != nil {
						return nil, err
					}
				}
				// Check if LCP is done (both sides acked)
				if lcp.GetAuthProto() != 0 {
					lcpDone = true
				}

			case ppp.ProtoCHAP, ppp.ProtoPAP:
				if !authDone {
					response, err := auth.HandleMessage(proto, payload)
					if err != nil {
						return nil, fmt.Errorf("auth error: %w", err)
					}
					if response != nil {
						if err := l2tpCP.SendDataFrame(response); err != nil {
							return nil, err
						}
					}
					if auth.IsAuthenticated() {
						authDone = true
						if m.debug {
							log.Printf("[manager] PPP authentication complete")
						}
					}
				}

			case ppp.ProtoIPCP:
				if authDone && !ipcpDone {
					response, err := ipcp.HandleMessage(payload)
					if err != nil {
						return nil, fmt.Errorf("IPCP error: %w", err)
					}
					if response != nil {
						if err := l2tpCP.SendDataFrame(response); err != nil {
							return nil, err
						}
					}
					if ipcp.IsComplete() {
						ipcpDone = true
					}
				}
			}

			// Check if we're done
			if lcpDone && authDone && ipcpDone {
				cfg := ipcp.GetConfig()
				if cfg == nil {
					return nil, fmt.Errorf("IPCP config is nil after negotiation")
				}
				return cfg, nil
			}

		case <-timer.C:
			return nil, fmt.Errorf("PPP negotiation timeout")

		case <-m.done:
			return nil, fmt.Errorf("shutdown during PPP negotiation")
		}
	}
}

// scheduleRekey sets up Phase 1 and Phase 2 rekey timers.
func (m *Manager) scheduleRekey() {
	// Phase 1 rekey at 75% of lifetime
	ikeRekeyIn := time.Duration(float64(m.cfg.VPN.IKELifetime) * 0.75 * float64(time.Second))
	m.mu.Lock()
	m.ikeRekeyTimer = time.AfterFunc(ikeRekeyIn, func() {
		log.Printf("[manager] Phase 1 SA rekey due")
		// TODO: implement Phase 1 rekey
		// For now, trigger reconnect
		select {
		case <-m.done:
		default:
			m.Shutdown()
		}
	})
	m.mu.Unlock()

	// Phase 2 rekey at 75% of lifetime
	espRekeyIn := time.Duration(float64(m.cfg.VPN.IPSecLifetime) * 0.75 * float64(time.Second))
	m.mu.Lock()
	m.espRekeyTimer = time.AfterFunc(espRekeyIn, func() {
		log.Printf("[manager] Phase 2 SA rekey due")
		// TODO: implement Phase 2 rekey
	})
	m.mu.Unlock()
}

// shutdown performs graceful shutdown.
func (m *Manager) shutdown() error {
	log.Printf("[manager] shutting down gracefully")

	// TODO: send L2TP StopCCN and IKE DELETE notifications
	// These require the active conn, espCh, and l2tp references

	m.shutdownWg.Wait()
	log.Printf("[manager] shutdown complete")
	return nil
}

// Shutdown triggers graceful shutdown.
func (m *Manager) Shutdown() {
	select {
	case <-m.done:
		return
	default:
		close(m.done)
	}
}

// IsEstablished returns whether the tunnel is currently active.
func (m *Manager) IsEstablished() bool {
	return m.established.Load()
}
