package uri

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/miladjahani/miliswarm-client/pkg/proto"
	"github.com/miladjahani/miliswarm-client/pkg/transport"
)

// Config represents a parsed mili:// share link for MiLi-Swarm.
type Config struct {
	UUID       string
	Host       string
	Port       int
	Mode       string // "auto" (default: XHTTP H2 -> WS 0-RTT), "xhttp", "h2", "fast", or "mux"
	Path       string // optional XHTTP/WS path (e.g. /xhttp/<prefix>)
	Security   string // "tls" (default) or "none" (zero-SNI non-TLS WS)
	ALPN       string // optional ALPN hint
	XPadding   string // optional X-Padding byte range (e.g. "100-1000")
	Morph      bool   // Head-of-Flow Morphing
	RaceMs     int    // Speculative Racing hedge delay in ms (default 900)
	Frag       bool   // default true
	FragMin    int    // default 10 (matches MiLi-Panel XHTTP)
	FragMax    int    // default 20 (matches MiLi-Panel XHTTP)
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

// ParseMiliURI parses a mili://<uuid>@<host>[:port]?mode=auto&path=/xhttp/...&frag=1...#<name> URI.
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
		mode = "auto"
	}
	if mode != "fast" && mode != "mux" && mode != "h2" && mode != "xhttp" && mode != "auto" {
		return nil, fmt.Errorf("unsupported mode %q (expected auto, xhttp, h2, fast, or mux)", mode)
	}

	security := strings.ToLower(strings.TrimSpace(q.Get("security")))
	if security == "" {
		if transport.IsNonTLSPort(port) {
			security = "none"
		} else {
			security = "tls"
		}
	}

	path := strings.TrimSpace(q.Get("path"))
	if path == "" && u.Path != "" && u.Path != "/" {
		path = u.Path
	}

	xpad := strings.TrimSpace(q.Get("xpad"))
	if xpad == "" {
		xpad = strings.TrimSpace(q.Get("xPaddingBytes"))
	}

	alpn := strings.TrimSpace(q.Get("alpn"))

	frag := true
	if fv := strings.TrimSpace(q.Get("frag")); fv != "" {
		low := strings.ToLower(fv)
		frag = low == "1" || low == "true" || low == "yes" || low == "on"
	}

	fmin := 10
	if v, err := strconv.Atoi(q.Get("fmin")); err == nil && v > 0 {
		fmin = v
	}
	fmax := 20
	if v, err := strconv.Atoi(q.Get("fmax")); err == nil && v >= fmin {
		fmax = v
	} else if fmax < fmin {
		fmax = fmin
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
		Path:       path,
		Security:   security,
		ALPN:       alpn,
		XPadding:   xpad,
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
		mode = "auto"
	}
	q := url.Values{}
	q.Set("mode", mode)
	if strings.TrimSpace(cfg.Path) != "" {
		q.Set("path", strings.TrimSpace(cfg.Path))
	}
	if strings.ToLower(strings.TrimSpace(cfg.Security)) == "none" {
		q.Set("security", "none")
	}
	if strings.TrimSpace(cfg.ALPN) != "" {
		q.Set("alpn", strings.TrimSpace(cfg.ALPN))
	}
	if strings.TrimSpace(cfg.XPadding) != "" {
		q.Set("xpad", strings.TrimSpace(cfg.XPadding))
	}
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
