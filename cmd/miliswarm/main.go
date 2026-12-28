package main

import (
	"context"
	"flag"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/miladjahani/miliswarm-client/pkg/mux"
	"github.com/miladjahani/miliswarm-client/pkg/proto"
	"github.com/miladjahani/miliswarm-client/pkg/socks5"
	"github.com/miladjahani/miliswarm-client/pkg/transport"
)

// CarrierPool distributes streams across multiple independent Cloudflare Worker carriers
// so no single Worker isolate hits Cloudflare's outbound concurrency/memory ceiling (close 1006).
type CarrierPool struct {
	cfg           transport.DialConfig
	masterSecret  []byte
	proxyHints    []string
	maxPerCarrier int
	maxCarriers   int

	mu       sync.Mutex
	sessions []*mux.Session
}

func (p *CarrierPool) pruneLocked() {
	alive := p.sessions[:0]
	for _, s := range p.sessions {
		if s != nil && !s.IsClosed() {
			alive = append(alive, s)
		}
	}
	p.sessions = alive
}

func (p *CarrierPool) pickOrDial() (*mux.Session, error) {
	p.mu.Lock()
	p.pruneLocked()

	var best *mux.Session
	bestCount := 1 << 30
	for _, s := range p.sessions {
		c := s.ActiveStreams()
		if c < p.maxPerCarrier && c < bestCount {
			best = s
			bestCount = c
		}
	}
	if best != nil {
		p.mu.Unlock()
		return best, nil
	}

	// If we reached maxCarriers, still reuse the least-loaded live carrier
	if len(p.sessions) >= p.maxCarriers {
		for _, s := range p.sessions {
			c := s.ActiveStreams()
			if c < bestCount {
				best = s
				bestCount = c
			}
		}
		p.mu.Unlock()
		if best != nil {
			return best, nil
		}
	} else {
		p.mu.Unlock()
	}

	// Dial a fresh carrier outside the lock so concurrent apps don't serialize
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	res, err := transport.DialWebSocketCarrier(ctx, p.cfg)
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

	log.Printf("[carrier #%d] connected to %s (edge=%s, softTTL=%ds)", count, p.cfg.Host, p.cfg.EdgeIP, sess.SoftTTLSec)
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

func main() {
	listen := flag.String("listen", "127.0.0.1:10808", "Local SOCKS5 listen address")
	host := flag.String("host", "", "Cloudflare Worker domain (required)")
	sni := flag.String("sni", "", "Optional custom SNI (defaults to -host)")
	edgeIP := flag.String("edge-ip", "", "Optional clean Edge IP or IP:Port")
	uuidStr := flag.String("uuid", "550e8400-e29b-41d4-a716-446655440000", "MiLi-Swarm UUID")
	proxyHints := flag.String("proxy-hints", "", "Comma-separated fallback ProxyIPs (host:port)")
	frag := flag.Bool("frag", true, "Enable TLS ClientHello fragmentation")
	fragMin := flag.Int("frag-min", 20, "Minimum TLS fragment chunk size")
	fragMax := flag.Int("frag-max", 60, "Maximum TLS fragment chunk size")
	fragDelay := flag.Int("frag-delay", 10, "Max fragment jitter delay (ms)")
	maxCarriers := flag.Int("carriers", 8, "Maximum parallel Worker carriers in swarm pool")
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

	var hints []string
	if strings.TrimSpace(*proxyHints) != "" {
		for _, item := range strings.Split(*proxyHints, ",") {
			if t := strings.TrimSpace(item); t != "" {
				hints = append(hints, t)
			}
		}
	}

	pool := &CarrierPool{
		cfg: transport.DialConfig{
			Host:        *host,
			SNI:         *sni,
			EdgeIP:      *edgeIP,
			FragEnabled: *frag,
			FragMin:     *fragMin,
			FragMax:     *fragMax,
			FragDelayMs: *fragDelay,
			DialTimeout: 10 * time.Second,
		},
		masterSecret:  masterSecret,
		proxyHints:    hints,
		maxPerCarrier: *perCarrier,
		maxCarriers:   *maxCarriers,
	}

	srv := &socks5.Server{
		ListenAddr: *listen,
		DialStream: func(targetHost string, targetPort uint16, initData []byte) (*mux.Stream, error) {
			return pool.OpenStream(targetHost, targetPort, proto.RouteAuto, initData)
		},
	}

	log.Printf("[miliswarm] SOCKS5 listening on %s -> %s (frag=%v, swarm=%dx%d)",
		*listen, *host, *frag, *maxCarriers, *perCarrier)
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("socks5 server error: %v", err)
	}
}
