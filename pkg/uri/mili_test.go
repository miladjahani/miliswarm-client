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

func TestParseAndFormatXHTTPAndNonTLS(t *testing.T) {
	raw := "mili://550e8400-e29b-41d4-a716-446655440000@example.workers.dev:443?mode=xhttp&path=%2Fxhttp%2F550e8400&xpad=100-1000&frag=1&fmin=10&fmax=20&edge=104.18.0.6#XHTTPTest"
	cfg, err := ParseMiliURI(raw)
	if err != nil {
		t.Fatalf("ParseMiliURI xhttp failed: %v", err)
	}
	if cfg.Mode != "xhttp" || cfg.Path != "/xhttp/550e8400" || cfg.XPadding != "100-1000" || cfg.FragMin != 10 || cfg.FragMax != 20 {
		t.Fatalf("unexpected xhttp config: %+v", cfg)
	}
	if cfg.Security != "tls" {
		t.Fatalf("expected tls security, got %q", cfg.Security)
	}
	rt, err := ParseMiliURI(FormatMiliURI(*cfg))
	if err != nil {
		t.Fatalf("round-trip xhttp parse failed: %v", err)
	}
	if rt.Mode != "xhttp" || rt.Path != "/xhttp/550e8400" || rt.XPadding != "100-1000" {
		t.Fatalf("round-trip xhttp mismatch: %+v", rt)
	}

	rawPlain := "mili://550e8400-e29b-41d4-a716-446655440000@example.workers.dev:80?edge=104.18.0.6#Plain80"
	cfgPlain, err := ParseMiliURI(rawPlain)
	if err != nil {
		t.Fatalf("ParseMiliURI plain failed: %v", err)
	}
	if cfgPlain.Security != "none" || cfgPlain.Mode != "fast" {
		t.Fatalf("expected security=none & mode=fast on port 80, got %+v", cfgPlain)
	}
}

func TestParseAndFormatALPNAndFastDefaults(t *testing.T) {
	raw := "mili://550e8400-e29b-41d4-a716-446655440000@example.workers.dev:2083?alpn=none#FastTest"
	cfg, err := ParseMiliURI(raw)
	if err != nil {
		t.Fatalf("ParseMiliURI failed: %v", err)
	}
	if cfg.Mode != "fast" || cfg.FragMin != 20 || cfg.FragMax != 60 || cfg.ALPN != "none" {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	rt, err := ParseMiliURI(FormatMiliURI(*cfg))
	if err != nil {
		t.Fatalf("re-parse failed: %v", err)
	}
	if rt.Mode != "fast" || rt.ALPN != "none" {
		t.Fatalf("round-trip mismatch: %+v", rt)
	}
}
