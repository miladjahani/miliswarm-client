package fastpath

import (
	"sync"
	"time"
)

// EdgeTracker maintains a thread-safe cooldown table for Cloudflare Edge IPs.
// When a carrier (such as MCI / Hamrah-e-Aval) silently drops post-TLS packets
// on a specific Anycast IP (causing "fastpath ack read failed: i/o timeout"),
// Penalize puts that edge into cooldown so subsequent streams immediately rotate
// to healthy edges without repeatedly hitting the stalled IP.
type EdgeTracker struct {
	mu      sync.RWMutex
	blocked map[string]time.Time
}

func NewEdgeTracker() *EdgeTracker {
	return &EdgeTracker{
		blocked: make(map[string]time.Time),
	}
}

// Penalize marks an edge IP as unhealthy for the given cooldown duration.
func (t *EdgeTracker) Penalize(edge string, cooldown time.Duration) {
	if t == nil || edge == "" || cooldown <= 0 {
		return
	}
	t.mu.Lock()
	t.blocked[edge] = time.Now().Add(cooldown)
	t.mu.Unlock()
}

// Reward clears any active penalty on an edge IP after a successful handshake + ACK.
func (t *EdgeTracker) Reward(edge string) {
	if t == nil || edge == "" {
		return
	}
	t.mu.Lock()
	delete(t.blocked, edge)
	t.mu.Unlock()
}

// IsBlocked reports whether edge is currently in cooldown.
func (t *EdgeTracker) IsBlocked(edge string) bool {
	if t == nil || edge == "" {
		return false
	}
	now := time.Now()
	t.mu.RLock()
	until, ok := t.blocked[edge]
	t.mu.RUnlock()
	if !ok {
		return false
	}
	if now.After(until) {
		t.mu.Lock()
		if u2, exists := t.blocked[edge]; exists && now.After(u2) {
			delete(t.blocked, edge)
		}
		t.mu.Unlock()
		return false
	}
	return true
}

// Pick selects the `offset`-th healthy edge starting from `baseIdx`.
// If every edge is currently penalized, it gracefully falls back to plain round-robin
// so connectivity never deadlocks.
func (t *EdgeTracker) Pick(edges []string, baseIdx uint64, offset int) string {
	n := len(edges)
	if n == 0 {
		return ""
	}
	if t == nil {
		return edges[(baseIdx+uint64(offset))%uint64(n)]
	}

	healthy := make([]string, 0, n)
	for i := 0; i < n; i++ {
		cand := edges[(baseIdx+uint64(i))%uint64(n)]
		if !t.IsBlocked(cand) {
			healthy = append(healthy, cand)
		}
	}
	if len(healthy) == 0 {
		return edges[(baseIdx+uint64(offset))%uint64(n)]
	}
	return healthy[offset%len(healthy)]
}
