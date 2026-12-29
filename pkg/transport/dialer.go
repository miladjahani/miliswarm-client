package transport

import (
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	"github.com/miladjahani/miliswarm-client/pkg/proto"
	utls "github.com/refraction-networking/utls"
)

type DialConfig struct {
	Host        string // Worker domain (Host header + default SNI)
	Port        int    // TLS port (defaults to 443; supports 2053, 2083, 2087, 2096, 8443)
	SNI         string // Optional custom SNI (defaults to Host)
	EdgeIP      string // Optional clean Edge IP:Port (defaults to Host:443)
	FragEnabled bool
	FragMin     int
	FragMax     int
	FragDelayMs int
	MorphEnabled bool
	DialMode     string // optional anti-DPI dialMode (e.g. Decoy222.auto.chatgpt.com, mili.auto.cf, dual)
	DialTimeout  time.Duration
}

// ApplyDialMode normalizes anti-DPI TLS fragmentation and morphing parameters
// whenever an explicit non-off DialMode is configured (from panel or app).
func ApplyDialMode(cfg DialConfig) DialConfig {
	dm := strings.TrimSpace(cfg.DialMode)
	low := strings.ToLower(dm)
	if dm == "" || low == "off" || low == "none" || low == "0" || low == "false" {
		return cfg
	}
	cfg.FragEnabled = true
	cfg.MorphEnabled = true
	if cfg.FragMin <= 0 {
		cfg.FragMin = 20
	}
	if cfg.FragMax < cfg.FragMin {
		cfg.FragMax = 60
	}
	if cfg.FragDelayMs <= 0 {
		cfg.FragDelayMs = 10
	}
	return cfg
}

// DialTCPPreferIPv4 prefers IPv4 ("tcp4") for dual-stack hostnames so mobile
// carriers using 464XLAT/IPv6 (e.g. MCI) match clean IPv4 desktop behavior,
// falling back to dual-stack "tcp" if IPv4 fails or for IPv6 literals.
func DialTCPPreferIPv4(ctx context.Context, timeout time.Duration, addr string) (net.Conn, error) {
	rawDialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	host, _, err := net.SplitHostPort(addr)
	if err == nil {
		if ip := net.ParseIP(host); ip != nil {
			if ip.To4() != nil {
				return rawDialer.DialContext(ctx, "tcp4", addr)
			}
			return rawDialer.DialContext(ctx, "tcp6", addr)
		}
	}
	conn, err := rawDialer.DialContext(ctx, "tcp4", addr)
	if err == nil || ctx.Err() != nil {
		return conn, err
	}
	return rawDialer.DialContext(ctx, "tcp", addr)
}

type DialResult struct {
	WS      *websocket.Conn
	Nonce16 []byte
}

func DialUTLSHTTP11(ctx context.Context, baseConn net.Conn, sni string) (*utls.UConn, error) {
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_106_Shuffle)
	if err != nil {
		return nil, fmt.Errorf("utls spec error: %w", err)
	}
	// Force ALPN to http/1.1 so Cloudflare does not negotiate h2 for WebSocket Upgrade.
	// HelloChrome_Auto otherwise ignores utls.Config.NextProtos and advertises ["h2", "http/1.1"].
	foundALPN := false
	for _, ext := range spec.Extensions {
		if alpn, ok := ext.(*utls.ALPNExtension); ok {
			alpn.AlpnProtocols = []string{"http/1.1"}
			foundALPN = true
			break
		}
	}
	if !foundALPN {
		spec.Extensions = append(spec.Extensions, &utls.ALPNExtension{
			AlpnProtocols: []string{"http/1.1"},
		})
	}

	uConn := utls.UClient(baseConn, &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: false,
		NextProtos:         []string{"http/1.1"},
	}, utls.HelloCustom)

	if err := uConn.ApplyPreset(&spec); err != nil {
		return nil, fmt.Errorf("utls apply preset error: %w", err)
	}
	if err := uConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return uConn, nil
}


// DialUTLSH2 performs a uTLS Chrome handshake while explicitly enforcing HTTP/2 ALPN ("h2")
// for Mode B Full-Duplex HTTP/2 Streaming transport.
func DialUTLSH2(ctx context.Context, rawConn net.Conn, sni string) (*utls.UConn, error) {
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_106_Shuffle)
	if err != nil {
		return nil, fmt.Errorf("utls spec error: %w", err)
	}
	for _, ext := range spec.Extensions {
		if alpn, ok := ext.(*utls.ALPNExtension); ok {
			alpn.AlpnProtocols = []string{"h2"}
		}
	}
	uConn := utls.UClient(rawConn, &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: false,
		NextProtos:         []string{"h2"},
	}, utls.HelloCustom)
	if err := uConn.ApplyPreset(&spec); err != nil {
		return nil, fmt.Errorf("utls h2 apply preset error: %w", err)
	}
	if err := uConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return uConn, nil
}

func DialWebSocketCarrier(ctx context.Context, cfg DialConfig) (*DialResult, error) {
	cfg = ApplyDialMode(cfg)
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}

	sni := cfg.SNI
	if sni == "" {
		sni = cfg.Host
	}
	portStr := "443"
	if cfg.Port > 0 && cfg.Port <= 65535 {
		portStr = strconv.Itoa(cfg.Port)
	}
	targetAddr := cfg.EdgeIP
	if targetAddr == "" {
		targetAddr = net.JoinHostPort(cfg.Host, portStr)
	} else if _, _, err := net.SplitHostPort(targetAddr); err != nil {
		targetAddr = net.JoinHostPort(targetAddr, portStr)
	}

	timeout := cfg.DialTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	path, cookie := proto.BuildStegoRequestMeta(nonce)
	wsURL := fmt.Sprintf("wss://%s%s", cfg.Host, path)

	headers := http.Header{}
	headers.Set("Host", cfg.Host)
	headers.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	if cookie != "" {
		headers.Set("Cookie", cookie)
	}

	dialer := websocket.Dialer{
		HandshakeTimeout: timeout,
		ReadBufferSize:   65536,
		WriteBufferSize:  16384,
		NetDialTLSContext: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
			rawConn, err := DialTCPPreferIPv4(dialCtx, timeout, targetAddr)
			if err != nil {
				return nil, err
			}
			if tc, ok := rawConn.(*net.TCPConn); ok {
				_ = tc.SetWriteBuffer(32768)
				_ = tc.SetReadBuffer(262144)
				_ = tc.SetNoDelay(true)
			}
			var baseConn net.Conn = rawConn
			if cfg.FragEnabled {
				delay := time.Duration(cfg.FragDelayMs) * time.Millisecond
				baseConn = NewFragmentConn(rawConn, cfg.FragMin, cfg.FragMax, delay/2, delay)
			}

			uConn, err := DialUTLSHTTP11(dialCtx, baseConn, sni)
			if err != nil {
				rawConn.Close()
				return nil, err
			}
			return uConn, nil
		},
	}

	ws, resp, err := dialer.DialContext(ctx, wsURL, headers)
	if err != nil {
		if resp != nil {
			return nil, fmt.Errorf("ws dial failed (HTTP %d): %w", resp.StatusCode, err)
		}
		return nil, err
	}
	return &DialResult{WS: ws, Nonce16: nonce}, nil
}
