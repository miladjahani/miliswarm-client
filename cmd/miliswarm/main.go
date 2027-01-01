package main

import (
	"context"
	"flag"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"github.com/miladjahani/miliswarm-client/pkg/fastpath"
	"github.com/miladjahani/miliswarm-client/pkg/h2stream"
	"github.com/miladjahani/miliswarm-client/pkg/mux"
	"github.com/miladjahani/miliswarm-client/pkg/proto"
	"github.com/miladjahani/miliswarm-client/pkg/router"
	"github.com/miladjahani/miliswarm-client/pkg/socks5"
	"github.com/miladjahani/miliswarm-client/pkg/socks5client"
	"github.com/miladjahani/miliswarm-client/pkg/transport"
	"github.com/miladjahani/miliswarm-client/pkg/uri"
)

// CarrierPool manages a Swarm of Worker carriers with:
// - Singleflight dial coalescing (prevents thundering herd on app startup)
// - SoftTTL Drain-and-Shift rotation (Phase 2)
// - Multi-Edge-IP round-robin rotation
type CarrierPool struct {
	baseCfg       transport.DialConfig
	edgeIPs       []string
	edgeIdx       uint64
	masterSecret  []byte
	proxyHints    []string
	maxPerCarrier int
	maxCarriers   int

	mu       sync.Mutex
	dialCond *sync.Cond
	dialing  bool
	sessions []*mux.Session
}

func NewCarrierPool(cfg transport.DialConfig, edgeIPs, proxyHints []string, masterSecret []byte, maxCarriers, maxPerCarrier int) *CarrierPool {
	p := &CarrierPool{
		baseCfg:       cfg,
		edgeIPs:       edgeIPs,
		masterSecret:  masterSecret,
		proxyHints:    proxyHints,
		maxPerCarrier: maxPerCarrier,
		maxCarriers:   maxCarriers,
	}
	p.dialCond = sync.NewCond(&p.mu)
	return p
}

func (p *CarrierPool) pruneLocked() {
	alive := p.sessions[:0]
	for _, s := range p.sessions {
		if s == nil || s.IsClosed() {
			continue
		}
		// Close idle drained carriers cleanly
		if s.IsDraining() && s.ActiveStreams() == 0 {
			go s.Close()
			continue
		}
		alive = append(alive, s)
	}
	p.sessions = alive
}

func (p *CarrierPool) findAvailableLocked() *mux.Session {
	var best *mux.Session
	bestCount := 1 << 30
	for _, s := range p.sessions {
		if s.IsDraining() || s.IsBulkBusy() {
			continue
		}
		c := s.ActiveStreams()
		if c < p.maxPerCarrier && c < bestCount {
			best = s
			bestCount = c
		}
	}
	return best
}

func (p *CarrierPool) nextDialConfig() transport.DialConfig {
	cfg := p.baseCfg
	if len(p.edgeIPs) > 0 {
		idx := atomic.AddUint64(&p.edgeIdx, 1) - 1
		cfg.EdgeIP = p.edgeIPs[idx%uint64(len(p.edgeIPs))]
	}
	return cfg
}

func (p *CarrierPool) pickOrDial() (*mux.Session, error) {
	p.mu.Lock()
	for {
		p.pruneLocked()
		if best := p.findAvailableLocked(); best != nil {
			p.mu.Unlock()
			return best, nil
		}

		// If another goroutine is already dialing a fresh carrier, wait for it instead of
		// firing a thundering herd of simultaneous TLS+Fragment handshakes at the ISP.
		if p.dialing {
			p.dialCond.Wait()
			continue
		}

		// Count active (non-draining) carriers
		activeCarriers := 0
		for _, s := range p.sessions {
			if !s.IsDraining() {
				activeCarriers++
			}
		}
		if activeCarriers >= p.maxCarriers {
			// Reuse least-loaded active carrier
			var fallback *mux.Session
			bestCount := 1 << 30
			for _, s := range p.sessions {
				if !s.IsDraining() && s.ActiveStreams() < bestCount {
					fallback = s
					bestCount = s.ActiveStreams()
				}
			}
			p.mu.Unlock()
			if fallback != nil {
				return fallback, nil
			}
			p.mu.Lock()
		}

		p.dialing = true
		p.mu.Unlock()
		break
	}

	defer func() {
		p.mu.Lock()
		p.dialing = false
		p.dialCond.Broadcast()
		p.mu.Unlock()
	}()

	cfg := p.nextDialConfig()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	res, err := transport.DialWebSocketCarrier(ctx, cfg)
	if err != nil {
		return nil, err
	}
	sess, err := mux.NewClientSession(res.WS, p.masterSecret, res.Nonce16, p.proxyHints)
	if err != nil {
		_ = res.WS.Close()
		return nil, err
	}

	p.mu.Lock()
	p.pruneLocked()
	p.sessions = append(p.sessions, sess)
	count := len(p.sessions)
	p.mu.Unlock()

	log.Printf("[carrier #%d] connected to %s (edge=%s, softTTL=%ds)", count, cfg.Host, cfg.EdgeIP, sess.SoftTTLSec)
	return sess, nil
}

func (p *CarrierPool) OpenStream(host string, port uint16, routeHint byte, initData []byte) (*mux.Stream, error) {
	sess, err := p.pickOrDial()
	if err != nil {
		return nil, err
	}
	st, err := sess.OpenStream(host, port, routeHint, initData)
	if err != nil {
		sess.Close()
		sess, err = p.pickOrDial()
		if err != nil {
			return nil, err
		}
		return sess.OpenStream(host, port, routeHint, initData)
	}
	return st, nil
}

func splitCSV(raw string) []string {
	var out []string
	for _, item := range strings.Split(raw, ",") {
		if t := strings.TrimSpace(item); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// ensureDefaultDNS installs a reliable UDP/TCP DNS resolver on Android (and any
// environment lacking /etc/resolv.conf) so CGO_ENABLED=0 pure-Go lookups never hit [::1]:53.
func ensureDefaultDNS() {
	if runtime.GOOS == "windows" {
		return
	}
	if _, err := os.Stat("/etc/resolv.conf"); err == nil {
		return
	}
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 3 * time.Second}
			if conn, err := d.DialContext(ctx, network, "1.1.1.1:53"); err == nil {
				return conn, nil
			}
			return d.DialContext(ctx, network, "8.8.8.8:53")
		},
	}
}

func main() {
	ensureDefaultDNS()
	listen := flag.String("listen", "127.0.0.1:10808", "Local SOCKS5 listen address")
	uriFlag := flag.String("uri", "", "MiLi-Swarm share URI (mili://<uuid>@<host>:443?...)")
	printURI := flag.Bool("print-uri", false, "Print the resolved mili:// share link on startup")
	host := flag.String("host", "", "Cloudflare Worker domain (required unless -uri is set)")
	port := flag.Int("port", 443, "TLS port (443, 2053, 2083, 2087, 2096, 8443)")
	sni := flag.String("sni", "", "Optional custom SNI (defaults to -host)")
	edgeIP := flag.String("edge-ip", "", "Optional clean Edge IP or comma-separated IP:Port list")
	uuidStr := flag.String("uuid", "550e8400-e29b-41d4-a716-446655440000", "MiLi-Swarm UUID")
	proxyHints := flag.String("proxy-hints", "", "Comma-separated fallback ProxyIPs (host:port) for Cloudflare-hosted sites")
	mode := flag.String("mode", "fast", "Transport mode: fast (WS 0-RTT default), auto (WS 0-RTT->H2 fallback), mux, or xhttp/h2")
	pathFlag := flag.String("path", "", "Optional XHTTP/WS request path (e.g. /xhttp/sync)")
	securityFlag := flag.String("security", "", "TLS security mode: tls (default) or none (non-TLS zero-SNI)")
	xpadFlag := flag.String("xpad", "100-1000", "X-Padding random header length range (e.g. 100-1000 or off)")
	alpnFlag := flag.String("alpn", "", "Optional ALPN override")
	morph := flag.Bool("morph", false, "Enable Head-of-Flow Morphing decoy frames (SPEC 6.3)")
	dialMode := flag.String("dial-mode", "", "Optional anti-DPI dialMode (e.g. Decoy222.auto.chatgpt.com, mili.auto.cf, dual)")
	raceMs := flag.Int("race-ms", 900, "Speculative Racing hedge delay in ms across multiple edges (0=off)")
	frag := flag.Bool("frag", true, "Enable TLS ClientHello fragmentation (default true)")
	fragMin := flag.Int("frag-min", 20, "Minimum TLS fragment chunk size")
	fragMax := flag.Int("frag-max", 60, "Maximum TLS fragment chunk size")
	fragDelay := flag.Int("frag-delay", 10, "Max fragment jitter delay (ms)")
	maxCarriers := flag.Int("carriers", 6, "Maximum parallel Worker carriers in swarm pool")
	perCarrier := flag.Int("per-carrier", 4, "Maximum concurrent streams per Worker carrier")
	bypassIR := flag.Bool("bypass-ir", true, "Bypass tunnel directly for .ir and local LAN addresses")
	aiRouting := flag.Bool("ai-routing", true, "Force clean Relay/ProxyIP route for AI & sanctioned domains")
	aiDomains := flag.String("ai-domains", "", "Extra comma-separated domains to force through AI/Relay route")
	aiSocks := flag.String("ai-socks", "", "Optional upstream SOCKS5 (e.g. Psiphon/Tor/Proton) strictly for AI & geo-blocked sites")
	verbose := flag.Bool("verbose", false, "Log per-stream open/close byte counters")
	flag.Parse()

	// Track which flags were explicitly set on the CLI so they can override -uri values
	explicit := map[string]bool{}
	flag.Visit(func(f *flag.Flag) {
		explicit[f.Name] = true
	})

	cfgHost := *host
	cfgPort := *port
	cfgSNI := *sni
	cfgUUID := *uuidStr
	cfgMode := *mode
	cfgPath := *pathFlag
	cfgSecurity := *securityFlag
	cfgXPad := *xpadFlag
	cfgALPN := *alpnFlag
	cfgMorph := *morph
	cfgDialMode := *dialMode
	cfgRaceMs := *raceMs
	cfgFrag := *frag
	cfgFragMin := *fragMin
	cfgFragMax := *fragMax
	cfgFragDelay := *fragDelay
	edgeList := splitCSV(*edgeIP)
	hints := splitCSV(*proxyHints)
	profileName := "MiLi-Swarm"

	if *uriFlag != "" {
		parsed, err := uri.ParseMiliURI(*uriFlag)
		if err != nil {
			log.Fatalf("invalid -uri: %v", err)
		}
		profileName = parsed.Name
		if !explicit["host"] {
			cfgHost = parsed.Host
		}
		if !explicit["port"] && parsed.Port > 0 {
			cfgPort = parsed.Port
		}
		if !explicit["sni"] {
			cfgSNI = parsed.SNI
		}
		if !explicit["uuid"] {
			cfgUUID = parsed.UUID
		}
		if !explicit["mode"] {
			cfgMode = parsed.Mode
		}
		if !explicit["path"] && parsed.Path != "" {
			cfgPath = parsed.Path
		}
		if !explicit["security"] && parsed.Security != "" {
			cfgSecurity = parsed.Security
		}
		if !explicit["xpad"] && parsed.XPadding != "" {
			cfgXPad = parsed.XPadding
		}
		if !explicit["alpn"] && parsed.ALPN != "" {
			cfgALPN = parsed.ALPN
		}
		if !explicit["morph"] {
			cfgMorph = parsed.Morph
		}
		if !explicit["dial-mode"] && parsed.DialMode != "" {
			cfgDialMode = parsed.DialMode
		}
		if !explicit["race-ms"] {
			cfgRaceMs = parsed.RaceMs
		}
		if !explicit["frag"] {
			cfgFrag = parsed.Frag
		}
		if !explicit["frag-min"] {
			cfgFragMin = parsed.FragMin
		}
		if !explicit["frag-max"] {
			cfgFragMax = parsed.FragMax
		}
		if !explicit["frag-delay"] {
			cfgFragDelay = parsed.FragDelay
		}
		if !explicit["edge-ip"] && len(parsed.EdgeIPs) > 0 {
			edgeList = parsed.EdgeIPs
		}
		if !explicit["proxy-hints"] && len(parsed.RelayHints) > 0 {
			hints = parsed.RelayHints
		}
	}

	if cfgHost == "" {
		log.Fatal("missing required -host or -uri flag")
	}

	uuidBytes, err := proto.ParseUUID(cfgUUID)
	if err != nil {
		log.Fatalf("invalid -uuid: %v", err)
	}
	masterSecret := proto.DeriveMasterSecret(uuidBytes)

	if *printURI {
		share := uri.FormatMiliURI(uri.Config{
			UUID:       cfgUUID,
			Host:       cfgHost,
			Port:       cfgPort,
			Mode:       cfgMode,
			Path:       cfgPath,
			Security:   cfgSecurity,
			ALPN:       cfgALPN,
			XPadding:   cfgXPad,
			Morph:      cfgMorph,
			RaceMs:     cfgRaceMs,
			Frag:       cfgFrag,
			FragMin:    cfgFragMin,
			FragMax:    cfgFragMax,
			FragDelay:  cfgFragDelay,
			EdgeIPs:    edgeList,
			SNI:        cfgSNI,
			RelayHints: hints,
			DialMode:   cfgDialMode,
			Name:       profileName,
		})
		log.Printf("[miliswarm] share URI: %s", share)
	}

	pool := NewCarrierPool(
		transport.DialConfig{
			Host:        cfgHost,
			Port:        cfgPort,
			SNI:         cfgSNI,
			FragEnabled: cfgFrag,
			FragMin:     cfgFragMin,
			FragMax:     cfgFragMax,
			FragDelayMs: cfgFragDelay,
			DialMode:    cfgDialMode,
			DialTimeout: 10 * time.Second,
		},
		edgeList,
		hints,
		masterSecret,
		*maxCarriers,
		*perCarrier,
	)

	smartRouter := router.New(*bypassIR, *aiRouting, splitCSV(*aiDomains))

	var fpEdgeIdx uint64
	var fpHintIdx uint64
	edgeHealth := fastpath.NewEdgeTracker()
	srv := &socks5.Server{
		ListenAddr: *listen,
		Verbose:    *verbose,
		DialStream: func(targetHost string, targetPort uint16, initData []byte) (io.ReadWriteCloser, error) {
			action := smartRouter.Decide(targetHost)
			if action == router.ActionBypass {
				if *verbose {
					log.Printf("[route] Local/Bypass -> %s:%d", targetHost, targetPort)
				}
				directConn, err := net.DialTimeout("tcp", net.JoinHostPort(targetHost, strconv.Itoa(int(targetPort))), 8*time.Second)
				if err != nil {
					return nil, err
				}
				if len(initData) > 0 {
					if _, err := directConn.Write(initData); err != nil {
						_ = directConn.Close()
						return nil, err
					}
				}
				return directConn, nil
			}

			if *aiSocks != "" && (action == router.ActionForceRelay || targetHost == "gemini.google.com" || targetHost == "aistudio.google.com" || targetHost == "notebooklm.google.com") {
				log.Printf("[route] AI-Exit(%s) -> %s:%d", *aiSocks, targetHost, targetPort)
				return socks5client.Dial(*aiSocks, targetHost, targetPort, initData, 10*time.Second)
			}

			routeHint := byte(proto.RouteAuto)
			if action == router.ActionForceRelay {
				routeHint = proto.RouteForceProxy
				log.Printf("[route] AI/Relay -> %s:%d", targetHost, targetPort)
			}

			if cfgMode == "mux" {
				st, err := pool.OpenStream(targetHost, targetPort, routeHint, initData)
				if err != nil {
					return nil, err
				}
				return st, nil
			}
			// Pass up to 2 rotated ProxyIPs in proxyHint for fast Cloudflare-hosted failover
			proxyHint := ""
			if len(hints) == 1 {
				proxyHint = hints[0]
			} else if len(hints) > 1 {
				i := (atomic.AddUint64(&fpHintIdx, 1) - 1) % uint64(len(hints))
				j := (i + 1) % uint64(len(hints))
				proxyHint = hints[i] + "," + hints[j]
			}

			baseIdx := uint64(0)
			if len(edgeList) > 0 {
				baseIdx = atomic.AddUint64(&fpEdgeIdx, 1) - 1
			}
			buildCfg := func(cand int) transport.DialConfig {
				c := transport.DialConfig{
					Host:         cfgHost,
					Port:         cfgPort,
					SNI:          cfgSNI,
					Path:         cfgPath,
					Security:     cfgSecurity,
					ALPN:         cfgALPN,
					XPadding:     cfgXPad,
					FragEnabled:  cfgFrag,
					FragMin:      cfgFragMin,
					FragMax:      cfgFragMax,
					FragDelayMs:  cfgFragDelay,
					MorphEnabled: cfgMorph,
					DialMode:     cfgDialMode,
					DialTimeout:  10 * time.Second,
				}
				if len(edgeList) > 0 {
					c.EdgeIP = edgeHealth.Pick(edgeList, baseIdx, cand)
				}
				return c
			}

			dialSingle := func(dctx context.Context, cand int) (io.ReadWriteCloser, error) {
				c := buildCfg(cand)
				var conn io.ReadWriteCloser
				var err error
				if c.IsPlainHTTP() {
					fc, e := fastpath.Dial(dctx, c, masterSecret, targetHost, targetPort, routeHint, proxyHint, initData)
					if e == nil {
						conn = fc
					} else {
						err = e
					}
				} else {
					switch cfgMode {
					case "xhttp", "h2":
						h2c, e := h2stream.Dial(dctx, c, masterSecret, targetHost, targetPort, routeHint, proxyHint, initData)
						if e == nil {
							conn = h2c
						} else {
							err = e
						}
					case "fast":
						fc, e := fastpath.Dial(dctx, c, masterSecret, targetHost, targetPort, routeHint, proxyHint, initData)
						if e == nil {
							conn = fc
						} else {
							err = e
						}
					default: // "auto": WS 0-RTT primary (4s) -> XHTTP H2 fallback
						wsCtx, wsCancel := context.WithTimeout(dctx, 4*time.Second)
						fc, e := fastpath.Dial(wsCtx, c, masterSecret, targetHost, targetPort, routeHint, proxyHint, initData)
						wsCancel()
						if e == nil {
							conn = fc
						} else if dctx.Err() == nil {
							h2Ctx, h2Cancel := context.WithTimeout(dctx, 5*time.Second)
							h2c, e2 := h2stream.Dial(h2Ctx, c, masterSecret, targetHost, targetPort, routeHint, proxyHint, initData)
							h2Cancel()
							if e2 == nil {
								conn = h2c
							} else {
								err = e2
							}
						} else {
							err = e
						}
					}
				}
				if err != nil {
					if c.EdgeIP != "" && dctx.Err() == nil {
						edgeHealth.Penalize(c.EdgeIP, 60*time.Second)
					}
					return nil, err
				}
				if c.EdgeIP != "" {
					edgeHealth.Reward(c.EdgeIP)
				}
				return conn, nil
			}

			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			allowRace := len(edgeList) >= 2 && cfgRaceMs > 0 && fastpath.IsIdempotentInit(initData)
			conn, _, err := fastpath.DialWithRace(ctx, len(edgeList), time.Duration(cfgRaceMs)*time.Millisecond, allowRace, dialSingle)
			return conn, err
		},
	}

	log.Printf("[miliswarm] Mixed SOCKS5+HTTP listening on %s -> %s (mode=%s, dialMode=%q, frag=%v, morph=%v, race=%dms, ai=%v, bypassIR=%v, edges=%d, relays=%d)",
		*listen, cfgHost, cfgMode, cfgDialMode, cfgFrag, cfgMorph, cfgRaceMs, *aiRouting, *bypassIR, len(edgeList), len(hints))
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("socks5 server error: %v", err)
	}
}
