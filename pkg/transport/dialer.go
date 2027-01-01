package transport

import (
	"context"
	"crypto/rand"
	"fmt"
	"math/big"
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
	Host         string // Worker domain (Host header + default SNI)
	Port         int    // TLS port (443, 2053, 2083, 2087, 2096, 8443) or non-TLS (80, 2086, 2095, 8080, 8880)
	SNI          string // Optional custom SNI (defaults to Host)
	EdgeIP       string // Optional clean Edge IP:Port (defaults to Host:Port)
	Path         string // Optional HTTP path (e.g. /xhttp/<prefix>)
	Security     string // "tls" (default) or "none" (zero-SNI non-TLS WS)
	ALPN         string // Optional ALPN override (e.g. "h2", "http/1.1")
	XPadding     string // Optional X-Padding byte range (e.g. "100-1000")
	FragEnabled  bool
	FragMin      int
	FragMax      int
	FragDelayMs  int
	MorphEnabled bool
	DialMode     string // optional anti-DPI dialMode (e.g. Decoy222.auto.chatgpt.com, mili.auto.cf, dual)
	DialTimeout  time.Duration
}

// IsNonTLSPort returns true for standard Cloudflare HTTP-only ports.
func IsNonTLSPort(port int) bool {
	switch port {
	case 80, 8080, 8880, 2052, 2082, 2086, 2095:
		return true
	default:
		return false
	}
}

// IsPlainHTTP returns true when the config targets a non-TLS transport.
func (c DialConfig) IsPlainHTTP() bool {
	sec := strings.ToLower(strings.TrimSpace(c.Security))
	if sec == "none" || sec == "plain" || sec == "http" {
		return true
	}
	if sec == "tls" {
		return false
	}
	return IsNonTLSPort(c.Port)
}

// RandomPaddingToken generates a random ASCII padding string matching MiLi-Panel XHTTP X-Padding.
func RandomPaddingToken(spec string) string {
	minLen, maxLen := 100, 1000
	s := strings.TrimSpace(spec)
	if s != "" {
		if parts := strings.Split(s, "-"); len(parts) == 2 {
			if a, err := strconv.Atoi(strings.TrimSpace(parts[0])); err == nil && a > 0 {
				minLen = a
			}
			if b, err := strconv.Atoi(strings.TrimSpace(parts[1])); err == nil && b >= minLen {
				maxLen = b
			}
		} else if a, err := strconv.Atoi(s); err == nil && a > 0 {
			minLen, maxLen = a, a
		}
	}
	if maxLen > 2048 {
		maxLen = 2048
	}
	if minLen > maxLen {
		minLen = maxLen
	}
	n := minLen
	if maxLen > minLen {
		if r, err := rand.Int(rand.Reader, big.NewInt(int64(maxLen-minLen+1))); err == nil {
			n = minLen + int(r.Int64())
		}
	}
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	buf := make([]byte, n)
	raw := make([]byte, n)
	_, _ = rand.Read(raw)
	for i := range buf {
		buf[i] = alphabet[int(raw[i])%len(alphabet)]
	}
	return string(buf)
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
	return rawDialer.DialContext(ctx, "tcp", addr)
}

type DialResult struct {
	WS      *websocket.Conn
	Nonce16 []byte
}

func DialUTLSHTTP11(ctx context.Context, baseConn net.Conn, sni string) (*utls.UConn, error) {
	return DialUTLSHTTP11WithALPN(ctx, baseConn, sni, "http/1.1")
}

// DialUTLSHTTP11WithALPN performs a uTLS Chrome handshake for WebSocket Upgrade.
// When alpnOverride is "none" or "off", the ALPN extension is omitted completely
// (Cloudflare defaults to HTTP/1.1, useful on carriers that fingerprint ALPN).
// Otherwise ALPN is locked to ["http/1.1"] so Cloudflare never negotiates h2 on WS.
func DialUTLSHTTP11WithALPN(ctx context.Context, baseConn net.Conn, sni, alpnOverride string) (*utls.UConn, error) {
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_106_Shuffle)
	if err != nil {
		return nil, fmt.Errorf("utls spec error: %w", err)
	}
	alpnMode := strings.ToLower(strings.TrimSpace(alpnOverride))
	var nextProtos []string
	if alpnMode == "none" || alpnMode == "off" {
		filtered := spec.Extensions[:0]
		for _, ext := range spec.Extensions {
			if _, ok := ext.(*utls.ALPNExtension); ok {
				continue
			}
			filtered = append(filtered, ext)
		}
		spec.Extensions = filtered
	} else {
		// Force ALPN to http/1.1 so Cloudflare does not negotiate h2 for WebSocket Upgrade.
		nextProtos = []string{"http/1.1"}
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
	}

	uConn := utls.UClient(baseConn, &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: false,
		NextProtos:         nextProtos,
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
// for XHTTP / Mode B Full-Duplex HTTP/2 Streaming transport.
func DialUTLSH2(ctx context.Context, rawConn net.Conn, sni string) (*utls.UConn, error) {
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_106_Shuffle)
	if err != nil {
		return nil, fmt.Errorf("utls spec error: %w", err)
	}
	foundALPN := false
	for _, ext := range spec.Extensions {
		if alpn, ok := ext.(*utls.ALPNExtension); ok {
			alpn.AlpnProtocols = []string{"h2"}
			foundALPN = true
		}
	}
	if !foundALPN {
		spec.Extensions = append(spec.Extensions, &utls.ALPNExtension{
			AlpnProtocols: []string{"h2"},
		})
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
	if strings.TrimSpace(cfg.Path) != "" {
		path = cfg.Path
	}
	scheme := "wss"
	if cfg.IsPlainHTTP() {
		scheme = "ws"
	}
	wsURL := fmt.Sprintf("%s://%s%s", scheme, cfg.Host, path)

	headers := http.Header{}
	headers.Set("Host", cfg.Host)
	headers.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	if cookie != "" {
		headers.Set("Cookie", cookie)
	}

	dialer := websocket.Dialer{
		HandshakeTimeout: timeout,
		ReadBufferSize:   65536,
		WriteBufferSize:  65536,
		NetDialContext: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
			rawConn, err := DialTCPPreferIPv4(dialCtx, timeout, targetAddr)
			if err != nil {
				return nil, err
			}
			if tc, ok := rawConn.(*net.TCPConn); ok {
				_ = tc.SetWriteBuffer(65536)
				_ = tc.SetReadBuffer(262144)
				_ = tc.SetNoDelay(true)
			}
			return rawConn, nil
		},
		NetDialTLSContext: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
			rawConn, err := DialTCPPreferIPv4(dialCtx, timeout, targetAddr)
			if err != nil {
				return nil, err
			}
			if tc, ok := rawConn.(*net.TCPConn); ok {
				_ = tc.SetWriteBuffer(65536)
				_ = tc.SetReadBuffer(262144)
				_ = tc.SetNoDelay(true)
			}
			var baseConn net.Conn = rawConn
			if cfg.FragEnabled {
				delay := time.Duration(cfg.FragDelayMs) * time.Millisecond
				baseConn = NewFragmentConn(rawConn, cfg.FragMin, cfg.FragMax, delay/2, delay)
			}
			uConn, err := DialUTLSHTTP11WithALPN(dialCtx, baseConn, sni, cfg.ALPN)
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
			return nil, fmt.Errorf("websocket carrier dial failed (HTTP %d): %w", resp.StatusCode, err)
		}
		return nil, err
	}

	return &DialResult{WS: ws, Nonce16: nonce}, nil
}
