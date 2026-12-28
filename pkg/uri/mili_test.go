package uri

import (
	"testing"
)

func TestMiliURIRoundTrip(t *testing.T) {
	in := Config{
		UUID:       "570eaafe-9dc4-4901-9ebc-07f8d3c310ba",
		Host:       "miliswarm-worker.s8x3h0bhga.workers.dev",
		Port:       443,
		Mode:       "fast",
		Frag:       true,
		FragMin:    20,
		FragMax:    60,
		FragDelay:  10,
		EdgeIPs:    []string{"45.67.202.173:443"},
		RelayHints: []string{"1.2.3.4:443", "5.6.7.8:443"},
		Name:       "MiLi-Swarm Direct",
	}

	link := FormatMiliURI(in)
	out, err := ParseMiliURI(link)
	if err != nil {
		t.Fatalf("ParseMiliURI failed: %v (link=%s)", err, link)
	}
	if out.UUID != in.UUID || out.Host != in.Host || out.Port != 443 || out.Mode != "fast" || !out.Frag {
		t.Fatalf("parsed mismatch: %+v", out)
	}
	if len(out.EdgeIPs) != 1 || out.EdgeIPs[0] != "45.67.202.173:443" {
		t.Fatalf("edge mismatch: %v", out.EdgeIPs)
	}
	if len(out.RelayHints) != 2 || out.RelayHints[0] != "1.2.3.4:443" || out.RelayHints[1] != "5.6.7.8:443" {
		t.Fatalf("relay mismatch: %v", out.RelayHints)
	}
	if out.Name != "MiLi-Swarm Direct" {
		t.Fatalf("name mismatch: %q", out.Name)
	}
}

func TestMiliURIMinimalDefaults(t *testing.T) {
	raw := "mili://570eaafe-9dc4-4901-9ebc-07f8d3c310ba@miliswarm-worker.s8x3h0bhga.workers.dev:443#Default"
	cfg, err := ParseMiliURI(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Mode != "fast" || !cfg.Frag || cfg.FragMin != 20 || cfg.FragMax != 60 || cfg.FragDelay != 10 {
		t.Fatalf("defaults mismatch: %+v", cfg)
	}
	if cfg.Name != "Default" {
		t.Fatalf("name mismatch: %q", cfg.Name)
	}
}

func TestMiliURIRejectsInvalid(t *testing.T) {
	cases := []string{
		"vless://570eaafe-9dc4-4901-9ebc-07f8d3c310ba@example.com:443",
		"mili://not-a-uuid@example.com:443",
		"mili://570eaafe-9dc4-4901-9ebc-07f8d3c310ba@",
	}
	for _, tc := range cases {
		if _, err := ParseMiliURI(tc); err == nil {
			t.Fatalf("expected error for %q", tc)
		}
	}
}
