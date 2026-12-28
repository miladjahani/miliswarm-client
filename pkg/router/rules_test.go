package router

import "testing"

func TestRouterDecisions(t *testing.T) {
	r := New(true, true, []string{"custom-cf.dev"})

	cases := []struct {
		host string
		want Action
	}{
		// Cloudflare-fronted AI -> ForceRelay
		{"chatgpt.com", ActionForceRelay},
		{"api.openai.com", ActionForceRelay},
		{"claude.ai", ActionForceRelay},
		{"assets-proxy.anthropic.com", ActionForceRelay},
		{"sub.custom-cf.dev", ActionForceRelay},
		// Non-Cloudflare Google AI -> Direct-First (prevents ERR_SSL_VERSION_OR_CIPHER_MISMATCH)
		{"gemini.google.com", ActionAuto},
		{"aistudio.google.com", ActionAuto},
		{"notebooklm.google.com", ActionAuto},
		// Local / Iran -> Bypass
		{"shaparak.ir", ActionBypass},
		{"www.digikala.com", ActionBypass},
		{"192.168.1.1", ActionBypass},
		{"localhost", ActionBypass},
		// General traffic -> Direct-First
		{"149.154.167.92", ActionAuto},
		{"www.youtube.com", ActionAuto},
	}

	for _, tc := range cases {
		if got := r.Decide(tc.host); got != tc.want {
			t.Fatalf("Decide(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}
