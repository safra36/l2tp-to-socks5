package manager

import (
	"log"
	"math"
	"sync/atomic"
	"time"
)

// ReconnectState tracks reconnection attempts with exponential backoff.
type ReconnectState struct {
	baseDelay  time.Duration
	maxDelay   time.Duration
	multiplier float64
	attempt    atomic.Uint32
}

// NewReconnectState creates a new reconnect state tracker.
func NewReconnectState(baseDelay time.Duration) *ReconnectState {
	return &ReconnectState{
		baseDelay:  baseDelay,
		maxDelay:   5 * time.Minute,
		multiplier: 2.0,
	}
}

// Reset resets the backoff counter after a successful connection.
func (r *ReconnectState) Reset() {
	r.attempt.Store(0)
}

// Wait blocks for the appropriate backoff duration.
// Returns immediately if the stop channel is closed.
func (r *ReconnectState) Wait(stop <-chan struct{}) bool {
	attempt := r.attempt.Add(1) - 1
	delay := r.computeDelay(attempt)

	log.Printf("[manager] reconnecting in %v (attempt %d)", delay, attempt+1)

	timer := time.NewTimer(delay)
	defer timer.Stop()

	select {
	case <-timer.C:
		return true
	case <-stop:
		return false
	}
}

func (r *ReconnectState) computeDelay(attempt uint32) time.Duration {
	delay := float64(r.baseDelay) * math.Pow(r.multiplier, float64(attempt))
	if delay > float64(r.maxDelay) {
		delay = float64(r.maxDelay)
	}
	return time.Duration(delay)
}
