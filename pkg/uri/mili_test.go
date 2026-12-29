package uri

import "testing"

func TestParseAndFormatDialMode(t *testing.T) {
	raw := "mili://550e8400-e29b-41d4-a716-446655440000@example.workers.dev:443?mode=fast&frag=1&dialMode=Decoy222.auto.chatgpt.com#TestSwarm"
	cfg, err := ParseMiliURI(raw)
	if err != nil {
		t.Fatalf("ParseMiliURI failed: %v", err)
	}
	if cfg.DialMode != "Decoy222.auto.chatgpt.com" {
		t.Fatalf("expected DialMode=Decoy222.auto.chatgpt.com, got %q", cfg.DialMode)
	}

	formatted := FormatMiliURI(*cfg)
	cfg2, err := ParseMiliURI(formatted)
	if err != nil {
		t.Fatalf("re-parse failed: %v", err)
	}
	if cfg2.DialMode != cfg.DialMode {
		t.Fatalf("round-trip DialMode mismatch: %q != %q", cfg2.DialMode, cfg.DialMode)
	}

	// Verify dm= alias
	rawAlias := "mili://550e8400-e29b-41d4-a716-446655440000@example.workers.dev:443?dm=mili.auto.cf#Alias"
	cfg3, err := ParseMiliURI(rawAlias)
	if err != nil {
		t.Fatalf("ParseMiliURI alias failed: %v", err)
	}
	if cfg3.DialMode != "mili.auto.cf" {
		t.Fatalf("expected DialMode=mili.auto.cf from dm=, got %q", cfg3.DialMode)
	}
}
