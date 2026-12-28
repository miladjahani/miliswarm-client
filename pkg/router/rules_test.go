package router

import "testing"

func TestRouterDecisions(t *testing.T) {
	r := New(true, true, []string{"custom-ai.dev"})

	cases := []struct {
		host string
		want Action
	}{
		{"chatgpt.com", ActionForceRelay},
		{"api.openai.com", ActionForceRelay},
		{"claude.ai", ActionForceRelay},
		{"gemini.google.com", ActionForceRelay},
		{"aistudio.google.com", ActionForceRelay},
		{"sub.custom-ai.dev", ActionForceRelay},
		{"shaparak.ir", ActionBypass},
		{"www.digikala.com", ActionBypass},
		{"192.168.1.1", ActionBypass},
		{"localhost", ActionBypass},
		{"149.154.167.92", ActionAuto},
		{"www.youtube.com", ActionAuto},
	}

	for _, tc := range cases {
		if got := r.Decide(tc.host); got != tc.want {
			t.Fatalf("Decide(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}
