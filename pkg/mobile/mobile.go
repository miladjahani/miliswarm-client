package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miladjahani/miliswarm-client/pkg/fastpath"
	"github.com/miladjahani/miliswarm-client/pkg/h2stream"
	"github.com/miladjahani/miliswarm-client/pkg/proto"
	"github.com/miladjahani/miliswarm-client/pkg/router"
	"github.com/miladjahani/miliswarm-client/pkg/socks5"
	"github.com/miladjahani/miliswarm-client/pkg/socks5client"
	"github.com/miladjahani/miliswarm-client/pkg/transport"
	"github.com/miladjahani/miliswarm-client/pkg/uri"
)

var (
	mu       sync.Mutex
	listener net.Listener
	running  atomic.Bool
)

// ParseURI validates a mili:// URI and returns JSON metadata for Android/Flutter UI.
func ParseURI(raw string) (string, error) {
	cfg, err := uri.ParseMiliURI(raw)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// IsRunning returns true while the local MiLi-Swarm Mixed SOCKS5+HTTP listener is active.
func IsRunning() bool {
	return running.Load()
}

// Start launches MiLi-Swarm on listenAddr (e.g. "127.0.0.1:10808") from a mili:// share link.
// Optional aiSocks (e.g. "127.0.0.1:9050" or Psiphon local SOCKS5) routes AI/sanctioned domains upstream.
func Start(miliURI, listenAddr, aiSocks string) error {
	mu.Lock()
	defer mu.Unlock()

	if running.Load() {
		return errors.New("miliswarm is already running")
	}

	cfg, err := uri.ParseMiliURI(miliURI)
	if err != nil {
		return err
	}
	uuidBytes, err := proto.ParseUUID(cfg.UUID)
	if err != nil {
		return err
	}
	masterSecret := proto.DeriveMasterSecret(uuidBytes)

	if listenAddr == "" {
		listenAddr = "127.0.0.1:10808"
	}

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return err
	}
	listener = ln
	running.Store(true)

	smartRouter := router.New(true, true, nil)
	var fpEdgeIdx uint64
	var fpHintIdx uint64
	edgeHealth := fastpath.NewEdgeTracker()

	srv := &socks5.Server{
		ListenAddr: listenAddr,
		DialStream: func(targetHost string, targetPort uint16, initData []byte) (io.ReadWriteCloser, error) {
			action := smartRouter.Decide(targetHost)
			if action == router.ActionBypass {
				conn, err := net.DialTimeout("tcp", net.JoinHostPort(targetHost, strconv.Itoa(int(targetPort))), 8*time.Second)
				if err != nil {
					return nil, err
				}
				if len(initData) > 0 {
					if _, err := conn.Write(initData); err != nil {
						_ = conn.Close()
						return nil, err
					}
				}
				return conn, nil
			}

			// Optional AI Exit chain (Psiphon / Tor / Proton local SOCKS5) for AI & geo-sensitive domains
			if aiSocks != "" && (action == router.ActionForceRelay || targetHost == "gemini.google.com" || targetHost == "aistudio.google.com" || targetHost == "notebooklm.google.com") {
				return socks5client.Dial(aiSocks, targetHost, targetPort, initData, 10*time.Second)
			}

			routeHint := byte(proto.RouteAuto)
			if action == router.ActionForceRelay {
				routeHint = proto.RouteForceProxy
			}

			proxyHint := ""
			if len(cfg.RelayHints) == 1 {
				proxyHint = cfg.RelayHints[0]
			} else if len(cfg.RelayHints) > 1 {
				i := (atomic.AddUint64(&fpHintIdx, 1) - 1) % uint64(len(cfg.RelayHints))
				j := (i + 1) % uint64(len(cfg.RelayHints))
				proxyHint = cfg.RelayHints[i] + "," + cfg.RelayHints[j]
			}

			baseIdx := uint64(0)
			if len(cfg.EdgeIPs) > 0 {
				baseIdx = atomic.AddUint64(&fpEdgeIdx, 1) - 1
			}
			dialSingle := func(dctx context.Context, cand int) (io.ReadWriteCloser, error) {
				tc := transport.DialConfig{
					Host:         cfg.Host,
					Port:         cfg.Port,
					SNI:          cfg.SNI,
					Path:         cfg.Path,
					Security:     cfg.Security,
					ALPN:         cfg.ALPN,
					XPadding:     cfg.XPadding,
					FragEnabled:  cfg.Frag,
					FragMin:      cfg.FragMin,
					FragMax:      cfg.FragMax,
					FragDelayMs:  cfg.FragDelay,
					MorphEnabled: cfg.Morph,
					DialMode:     cfg.DialMode,
					DialTimeout:  10 * time.Second,
				}
				if len(cfg.EdgeIPs) > 0 {
					tc.EdgeIP = edgeHealth.Pick(cfg.EdgeIPs, baseIdx, cand)
				}

				var conn io.ReadWriteCloser
				var err error
				if tc.IsPlainHTTP() {
					conn, err = fastpath.Dial(dctx, tc, masterSecret, targetHost, targetPort, routeHint, proxyHint, initData)
				} else {
					switch cfg.Mode {
					case "xhttp", "h2":
						conn, err = h2stream.Dial(dctx, tc, masterSecret, targetHost, targetPort, routeHint, proxyHint, initData)
					case "fast":
						conn, err = fastpath.Dial(dctx, tc, masterSecret, targetHost, targetPort, routeHint, proxyHint, initData)
					default: // "auto": WS 0-RTT primary (4s), XHTTP H2 fallback
						wsCtx, wsCancel := context.WithTimeout(dctx, 4*time.Second)
						conn, err = fastpath.Dial(wsCtx, tc, masterSecret, targetHost, targetPort, routeHint, proxyHint, initData)
						wsCancel()
						if err != nil && dctx.Err() == nil {
							h2Ctx, h2Cancel := context.WithTimeout(dctx, 5*time.Second)
							conn, err = h2stream.Dial(h2Ctx, tc, masterSecret, targetHost, targetPort, routeHint, proxyHint, initData)
							h2Cancel()
						}
					}
				}

				if err != nil {
					if tc.EdgeIP != "" && dctx.Err() == nil {
						edgeHealth.Penalize(tc.EdgeIP, 60*time.Second)
					}
					return nil, err
				}
				if tc.EdgeIP != "" {
					edgeHealth.Reward(tc.EdgeIP)
				}
				return conn, nil
			}

			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			allowRace := len(cfg.EdgeIPs) >= 2 && cfg.RaceMs > 0 && fastpath.IsIdempotentInit(initData)
			conn, _, err := fastpath.DialWithRace(ctx, len(cfg.EdgeIPs), time.Duration(cfg.RaceMs)*time.Millisecond, allowRace, dialSingle)
			return conn, err
		},
	}

	go func() {
		defer func() {
			running.Store(false)
			mu.Lock()
			if listener == ln {
				listener = nil
			}
			mu.Unlock()
		}()
		srv.Serve(ln)
	}()

	return nil
}

// Stop closes the active MiLi-Swarm listener immediately.
func Stop() {
	mu.Lock()
	defer mu.Unlock()
	if listener != nil {
		_ = listener.Close()
		listener = nil
	}
	running.Store(false)
}
