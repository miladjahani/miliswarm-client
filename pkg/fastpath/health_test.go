package fastpath

import (
	"testing"
	"time"
)

func TestEdgeTrackerCooldownAndFallback(t *testing.T) {
	tr := NewEdgeTracker()
	edges := []string{"188.114.96.0:443", "104.18.0.6:443", "104.24.4.6:443"}

	tr.Penalize("188.114.96.0:443", 5*time.Second)
	if !tr.IsBlocked("188.114.96.0:443") {
		t.Fatal("expected penalized edge to be blocked")
	}

	got0 := tr.Pick(edges, 0, 0)
	got1 := tr.Pick(edges, 0, 1)
	if got0 != "104.18.0.6:443" || got1 != "104.24.4.6:443" {
		t.Fatalf("unexpected healthy picks: got0=%q got1=%q", got0, got1)
	}

	// Penalize all -> must fall back gracefully instead of returning empty
	tr.Penalize("104.18.0.6:443", 5*time.Second)
	tr.Penalize("104.24.4.6:443", 5*time.Second)
	if fb := tr.Pick(edges, 0, 0); fb != "188.114.96.0:443" {
		t.Fatalf("expected round-robin fallback when all blocked, got %q", fb)
	}

	// Reward clears block immediately
	tr.Reward("104.24.4.6:443")
	if tr.IsBlocked("104.24.4.6:443") {
		t.Fatal("expected rewarded edge to be unblocked")
	}
	if p := tr.Pick(edges, 0, 0); p != "104.24.4.6:443" {
		t.Fatalf("expected rewarded edge to be picked first, got %q", p)
	}
}
