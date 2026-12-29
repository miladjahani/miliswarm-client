package uri

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/miladjahani/miliswarm-client/pkg/proto"
)

// Config represents a parsed mili:// share link for MiLi-Swarm.
type Config struct {
	UUID       string
	Host       string
	Port       int
	Mode       string // "fast" (default), "h2", "auto", or "mux"
	Morph      bool   // Head-of-Flow Morphing
	RaceMs     int    // Speculative Racing hedge delay in ms (default 900)
	Frag       bool   // default true
	FragMin    int    // default 20
	FragMax    int    // default 60
	FragDelay  int    // default 10 (ms)
	EdgeIPs    []string
	SNI        string
	RelayHints []string // fallback ProxyIPs for Cloudflare-proxied destinations
	DialMode   string   // optional anti-DPI dialMode (e.g. Decoy222.auto.chatgpt.com, mili.auto.cf, dual)
	Name       string
}

func splitList(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if t := strings.TrimSpace(part); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// ParseMiliURI parses a mili://<uuid>@<host>[:port]?mode=fast&frag=1...#<name> URI.
func ParseMiliURI(raw string) (*Config, error) {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, "mili://") {
		return nil, errors.New("URI must start with mili://")
	}

	u, err := url.Parse("https://" + strings.TrimPrefix(trimmed, "mili://"))
	if err != nil {
		return nil, fmt.Errorf("invalid mili URI: %w", err)
	}

	uuidStr := ""
	if u.User != nil {
		uuidStr = strings.TrimSpace(u.User.Username())
	}
	if uuidStr == "" {
		return nil, errors.New("missing UUID in mili:// URI")
	}
	if _, err := proto.ParseUUID(uuidStr); err != nil {
		return nil, fmt.Errorf("invalid UUID in mili:// URI: %w", err)
	}

	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return nil, errors.New("missing host in mili:// URI")
	}

	port := 443
	if pStr := u.Port(); pStr != "" {
		p, err := strconv.Atoi(pStr)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid port %q in mili:// URI", pStr)
		}
		port = p
	}

	q := u.Query()
	mode := strings.ToLower(strings.TrimSpace(q.Get("mode")))
	if mode == "" {
		mode = "fast"
	}
	if mode != "fast" && mode != "mux" && mode != "h2" && mode != "auto" {
		return nil, fmt.Errorf("unsupported mode %q (expected fast, h2, auto, or mux)", mode)
	}

	frag := true
	if fv := strings.TrimSpace(q.Get("frag")); fv != "" {
		low := strings.ToLower(fv)
		frag = low == "1" || low == "true" || low == "yes" || low == "on"
	}

	fmin := 20
	if v, err := strconv.Atoi(q.Get("fmin")); err == nil && v > 0 {
		fmin = v
	}
	fmax := 60
	if v, err := strconv.Atoi(q.Get("fmax")); err == nil && v >= fmin {
		fmax = v
	}
	fdelay := 10
	if v, err := strconv.Atoi(q.Get("fdelay")); err == nil && v >= 0 {
		fdelay = v
	}

	// Accept relay=, proxy=, or fb= for fallback ProxyIPs
	relayRaw := q.Get("relay")
	if relayRaw == "" {
		relayRaw = q.Get("proxy")
	}
	if relayRaw == "" {
		relayRaw = q.Get("fb")
	}

	morph := false
	if mv := strings.TrimSpace(q.Get("morph")); mv != "" {
		low := strings.ToLower(mv)
		morph = low == "1" || low == "true" || low == "on"
	}
	raceMs := 900
	if rv, err := strconv.Atoi(q.Get("race")); err == nil && rv >= 0 {
		raceMs = rv
	}

	dialMode := strings.TrimSpace(q.Get("dialMode"))
	if dialMode == "" {
		dialMode = strings.TrimSpace(q.Get("dialmode"))
	}
	if dialMode == "" {
		dialMode = strings.TrimSpace(q.Get("dm"))
	}

	name := strings.TrimSpace(u.Fragment)
	if name == "" {
		name = "MiLi-Swarm"
	}

	return &Config{
		UUID:       uuidStr,
		Host:       host,
		Port:       port,
		Mode:       mode,
		Morph:      morph,
		RaceMs:     raceMs,
		Frag:       frag,
		FragMin:    fmin,
		FragMax:    fmax,
		FragDelay:  fdelay,
		EdgeIPs:    splitList(q.Get("edge")),
		SNI:        strings.TrimSpace(q.Get("sni")),
		RelayHints: splitList(relayRaw),
		DialMode:   dialMode,
		Name:       name,
	}, nil
}

// FormatMiliURI builds a canonical mili:// share link from Config.
func FormatMiliURI(cfg Config) string {
	port := cfg.Port
	if port <= 0 {
		port = 443
	}
	mode := cfg.Mode
	if mode == "" {
		mode = "fast"
	}
	q := url.Values{}
	q.Set("mode", mode)
	if cfg.Frag {
		q.Set("frag", "1")
		if cfg.FragMin > 0 {
			q.Set("fmin", strconv.Itoa(cfg.FragMin))
		}
		if cfg.FragMax > 0 {
			q.Set("fmax", strconv.Itoa(cfg.FragMax))
		}
		if cfg.FragDelay >= 0 {
			q.Set("fdelay", strconv.Itoa(cfg.FragDelay))
		}
	} else {
		q.Set("frag", "0")
	}
	if len(cfg.EdgeIPs) > 0 {
		q.Set("edge", strings.Join(cfg.EdgeIPs, ","))
	}
	if cfg.SNI != "" && cfg.SNI != cfg.Host {
		q.Set("sni", cfg.SNI)
	}
	if len(cfg.RelayHints) > 0 {
		q.Set("relay", strings.Join(cfg.RelayHints, ","))
	}
	if cfg.Morph {
		q.Set("morph", "1")
	}
	if cfg.RaceMs > 0 && cfg.RaceMs != 900 {
		q.Set("race", strconv.Itoa(cfg.RaceMs))
	}
	if strings.TrimSpace(cfg.DialMode) != "" {
		q.Set("dialMode", strings.TrimSpace(cfg.DialMode))
	}

	name := cfg.Name
	if name == "" {
		name = "MiLi-Swarm"
	}
	return fmt.Sprintf("mili://%s@%s:%d?%s#%s", cfg.UUID, cfg.Host, port, q.Encode(), url.PathEscape(name))
}
