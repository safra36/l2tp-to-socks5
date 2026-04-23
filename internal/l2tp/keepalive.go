package l2tp

import (
	"log"
	"time"
)

// KeepaliveManager sends periodic L2TP Hello messages to keep the tunnel alive.
type KeepaliveManager struct {
	controlPlane *ControlPlane
	interval     time.Duration
	debug        bool
	stopCh       chan struct{}
}

// NewKeepaliveManager creates a new keepalive manager.
func NewKeepaliveManager(cp *ControlPlane, interval time.Duration, debug bool) *KeepaliveManager {
	if interval == 0 {
		interval = 60 * time.Second
	}
	return &KeepaliveManager{
		controlPlane: cp,
		interval:     interval,
		debug:        debug,
		stopCh:       make(chan struct{}),
	}
}

// Start begins sending periodic Hello messages.
func (k *KeepaliveManager) Start() {
	go func() {
		ticker := time.NewTicker(k.interval)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				k.sendHello()
			case <-k.stopCh:
				return
			}
		}
	}()
}

// Stop stops the keepalive manager.
func (k *KeepaliveManager) Stop() {
	select {
	case <-k.stopCh:
	default:
		close(k.stopCh)
	}
}

func (k *KeepaliveManager) sendHello() {
	avps := []*AVP{
		NewMessageTypeAVP(MsgTypeHello),
	}

	if err := k.controlPlane.sendControlMessage(avps); err != nil {
		if k.debug {
			log.Printf("[L2TP] keepalive send error: %v", err)
		}
	}
}
