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

type CarrierManager struct {
	cfg          transport.DialConfig
	masterSecret []byte
	proxyHints   []string

	mu      sync.Mutex
	session *mux.Session
}

func (m *CarrierManager) getSession() (*mux.Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.session != nil && !m.session.IsClosed() {
		return m.session, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	res, err := transport.DialWebSocketCarrier(ctx, m.cfg)
	if err != nil {
		return nil, err
	}

	sess, err := mux.NewClientSession(res.WS, m.masterSecret, res.Nonce16, m.proxyHints)
	if err != nil {
		_ = res.WS.Close()
		return nil, err
	}

	log.Printf("[carrier] connected to %s (edge=%s, softTTL=%ds)", m.cfg.Host, m.cfg.EdgeIP, sess.SoftTTLSec)
	m.session = sess
	return sess, nil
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

	mgr := &CarrierManager{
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
		masterSecret: masterSecret,
		proxyHints:   hints,
	}

	srv := &socks5.Server{
		ListenAddr: *listen,
		DialStream: func(targetHost string, targetPort uint16, initData []byte) (*mux.Stream, error) {
			sess, err := mgr.getSession()
			if err != nil {
				return nil, err
			}
			st, err := sess.OpenStream(targetHost, targetPort, proto.RouteAuto, initData)
			if err != nil {
				sess.Close()
				sess, err = mgr.getSession()
				if err != nil {
					return nil, err
				}
				return sess.OpenStream(targetHost, targetPort, proto.RouteAuto, initData)
			}
			return st, nil
		},
	}

	log.Printf("[miliswarm] SOCKS5 listening on %s -> %s (frag=%v)", *listen, *host, *frag)
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("socks5 server error: %v", err)
	}
}
