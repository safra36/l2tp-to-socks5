package manager

import (
	"fmt"
	"log"

	"github.com/l2tpproxy/l2tpproxy/internal/config"
)

// Manager orchestrates the full VPN connection lifecycle:
// IKE Phase 1 → IKE Phase 2 → L2TP → PPP → proxy serving → reconnect.
type Manager struct {
	cfg   *config.Config
	debug bool
	done  chan struct{}
}

func New(cfg *config.Config, debug bool) (*Manager, error) {
	return &Manager{
		cfg:   cfg,
		debug: debug,
		done:  make(chan struct{}),
	}, nil
}

func (m *Manager) Run() error {
	log.Printf("connecting to %s", m.cfg.VPN.Server)

	// TODO: implement full lifecycle
	// 1. IKE Phase 1 (Main Mode)
	// 2. IKE Phase 2 (Quick Mode)
	// 3. L2TP handshake
	// 4. PPP negotiation
	// 5. Start netstack + proxies

	return fmt.Errorf("not yet implemented")
}

func (m *Manager) Shutdown() {
	close(m.done)
}
