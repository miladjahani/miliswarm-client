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
	"github.com/miladjahani/miliswarm-client/pkg/fastpath"
	"github.com/miladjahani/miliswarm-client/pkg/mux"
	"github.com/miladjahani/miliswarm-client/pkg/proto"
	"github.com/miladjahani/miliswarm-client/pkg/socks5"
	"github.com/miladjahani/miliswarm-client/pkg/transport"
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

func main() {
	listen := flag.String("listen", "127.0.0.1:10808", "Local SOCKS5 listen address")
	host := flag.String("host", "", "Cloudflare Worker domain (required)")
	sni := flag.String("sni", "", "Optional custom SNI (defaults to -host)")
	edgeIP := flag.String("edge-ip", "", "Optional clean Edge IP or comma-separated IP:Port list")
	uuidStr := flag.String("uuid", "550e8400-e29b-41d4-a716-446655440000", "MiLi-Swarm UUID")
	proxyHints := flag.String("proxy-hints", "", "Comma-separated fallback ProxyIPs (host:port)")
	mode := flag.String("mode", "fast", "Transport mode: fast (v1.1 0-RTT Native Pipe) or mux (v1.0 Swarm Mux)")
	frag := flag.Bool("frag", false, "Enable TLS ClientHello fragmentation")
	fragMin := flag.Int("frag-min", 20, "Minimum TLS fragment chunk size")
	fragMax := flag.Int("frag-max", 60, "Maximum TLS fragment chunk size")
	fragDelay := flag.Int("frag-delay", 10, "Max fragment jitter delay (ms)")
	maxCarriers := flag.Int("carriers", 6, "Maximum parallel Worker carriers in swarm pool")
	perCarrier := flag.Int("per-carrier", 4, "Maximum concurrent streams per Worker carrier")
	flag.Parse()

	if *host == "" {
		log.Fatal("missing required -host flag (your Cloudflare Worker domain)")
	}

	uuidBytes, err := proto.ParseUUID(*uuidStr)
	if err != nil {
		log.Fatalf("invalid -uuid: %v", err)
	}
	masterSecret := proto.DeriveMasterSecret(uuidBytes)

	edgeList := splitCSV(*edgeIP)
	hints := splitCSV(*proxyHints)

	pool := NewCarrierPool(
		transport.DialConfig{
			Host:        *host,
			SNI:         *sni,
			FragEnabled: *frag,
			FragMin:     *fragMin,
			FragMax:     *fragMax,
			FragDelayMs: *fragDelay,
			DialTimeout: 10 * time.Second,
		},
		edgeList,
		hints,
		masterSecret,
		*maxCarriers,
		*perCarrier,
	)

	var fpEdgeIdx uint64
	var fpHintIdx uint64
	srv := &socks5.Server{
		ListenAddr: *listen,
		DialStream: func(targetHost string, targetPort uint16, initData []byte) (io.ReadWriteCloser, error) {
			if *mode == "mux" {
				return pool.OpenStream(targetHost, targetPort, proto.RouteAuto, initData)
			}
			cfg := transport.DialConfig{
				Host:        *host,
				SNI:         *sni,
				FragEnabled: *frag,
				FragMin:     *fragMin,
				FragMax:     *fragMax,
				FragDelayMs: *fragDelay,
				DialTimeout: 10 * time.Second,
			}
			if len(edgeList) > 0 {
				cfg.EdgeIP = edgeList[(atomic.AddUint64(&fpEdgeIdx, 1)-1)%uint64(len(edgeList))]
			}
			proxyHint := ""
			if len(hints) > 0 {
				proxyHint = hints[(atomic.AddUint64(&fpHintIdx, 1)-1)%uint64(len(hints))]
			}
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			return fastpath.Dial(ctx, cfg, masterSecret, targetHost, targetPort, proto.RouteAuto, proxyHint, initData)
		},
	}

	log.Printf("[miliswarm] SOCKS5 listening on %s -> %s (mode=%s, frag=%v, edges=%d)",
		*listen, *host, *mode, *frag, len(edgeList))
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("socks5 server error: %v", err)
	}
}
