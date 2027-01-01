package h2stream

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miladjahani/miliswarm-client/pkg/fastpath"
	"github.com/miladjahani/miliswarm-client/pkg/proto"
	"github.com/miladjahani/miliswarm-client/pkg/transport"
	"golang.org/x/net/http2"
)

// SwarmXHTTPMagic identifies a MiLi-Swarm XHTTP stream-one in-body header frame
// ("MS" = 0x4D 0x53), cleanly distinct from VLESS version byte 0x00 on shared /xhttp paths.
var SwarmXHTTPMagic = [2]byte{0x4D, 0x53}

// Shared HTTP/2 transport pool so concurrent SOCKS5 streams multiplex over the same H2 connection.
var (
	poolMu    sync.Mutex
	trPoolMap = make(map[string]*http2.Transport)
)

func getSharedTransport(cfg transport.DialConfig, targetAddr, sni string, timeout time.Duration, useFrag bool) *http2.Transport {
	key := fmt.Sprintf("%s|%s|%s|%v|%d|%d|%d", cfg.Host, sni, targetAddr, useFrag, cfg.FragMin, cfg.FragMax, cfg.FragDelayMs)
	poolMu.Lock()
	defer poolMu.Unlock()
	if tr, ok := trPoolMap[key]; ok {
		return tr
	}

	tr := &http2.Transport{
		AllowHTTP:       false,
		ReadIdleTimeout: 30 * time.Second,
		PingTimeout:     10 * time.Second,
		DialTLSContext: func(dialCtx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
			t0 := time.Now()
			rawConn, err := transport.DialTCPPreferIPv4(dialCtx, timeout, targetAddr)
			if err != nil {
				log.Printf("[xhttp] tcp dial %s failed after %dms: %v", targetAddr, time.Since(t0).Milliseconds(), err)
				return nil, err
			}
			if tc, ok := rawConn.(*net.TCPConn); ok {
				_ = tc.SetWriteBuffer(65536)
				_ = tc.SetReadBuffer(262144)
				_ = tc.SetNoDelay(true)
			}
			var baseConn net.Conn = rawConn
			if useFrag {
				delay := time.Duration(cfg.FragDelayMs) * time.Millisecond
				baseConn = transport.NewFragmentConn(rawConn, cfg.FragMin, cfg.FragMax, delay/2, delay)
			}
			tTLS := time.Now()
			uConn, err := transport.DialUTLSH2(dialCtx, baseConn, sni)
			if err != nil {
				_ = rawConn.Close()
				log.Printf("[xhttp] uTLS h2 handshake %s failed after %dms: %v", sni, time.Since(tTLS).Milliseconds(), err)
				return nil, err
			}
			log.Printf("[xhttp] connected %s (edge=%s, tcp=%dms, tls=%dms, frag=%v, alpn=%q)",
				sni, targetAddr, tTLS.Sub(t0).Milliseconds(), time.Since(tTLS).Milliseconds(), useFrag, uConn.ConnectionState().NegotiatedProtocol)
			return uConn, nil
		},
	}
	trPoolMap[key] = tr
	return tr
}

// EncodeXHTTPHeaderFrame wraps a MiLi-Swarm FastPath early-data packet into a
// length-prefixed in-body XHTTP stream-one frame: [0x4D, 0x53, lenHi, lenLo, packet...].
func EncodeXHTTPHeaderFrame(packet []byte) ([]byte, error) {
	if len(packet) < 39 || len(packet) > 65535 {
		return nil, fmt.Errorf("invalid early packet length: %d", len(packet))
	}
	frame := make([]byte, 4+len(packet))
	frame[0] = SwarmXHTTPMagic[0]
	frame[1] = SwarmXHTTPMagic[1]
	binary.BigEndian.PutUint16(frame[2:4], uint16(len(packet)))
	copy(frame[4:], packet)
	return frame, nil
}

// Conn wraps a single MiLi-Swarm XHTTP (stream-one) Full-Duplex HTTP/2 POST tunnel as io.ReadWriteCloser.
// Works on Cloudflare Workers & Pages Free Plan with zero WebSocket Upgrade and zero custom auth headers.
type Conn struct {
	pw         *io.PipeWriter
	respBody   io.ReadCloser
	cancelReq  context.CancelFunc
	c2sMask    *proto.CTRMaskStream
	s2cMask    *proto.CTRMaskStream
	outMaskRem int
	inMaskRem  int

	rxMu   sync.Mutex
	txMu   sync.Mutex
	closed bool
}

func normalizeXhttpPath(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "/xhttp/sync"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return p
}

func dialWithRoundTripper(
	ctx context.Context,
	rt http.RoundTripper,
	cfg transport.DialConfig,
	masterSecret []byte,
	targetHost string,
	targetPort uint16,
	routeHint byte,
	proxyHint string,
	initData []byte,
) (*Conn, int, error) {
	tStart := time.Now()
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, 0, err
	}
	w := uint64(time.Now().Unix()) / 30

	packet, keys, c2sMask, s2cMask, err := fastpath.BuildEarlyDataPacket(
		masterSecret, nonce, w, routeHint, targetHost, targetPort, proxyHint, initData,
	)
	if err != nil {
		return nil, 0, err
	}

	headerFrame, err := EncodeXHTTPHeaderFrame(packet)
	if err != nil {
		return nil, 0, err
	}

	// Calculate spillover beyond MaxEarlyBytes
	var addrLen int
	if ip := net.ParseIP(targetHost); ip != nil {
		if ip.To4() != nil {
			addrLen = 4
		} else {
			addrLen = 16
		}
	} else {
		addrLen = 1 + len(targetHost)
	}
	if len(proxyHint) > 255 {
		proxyHint = proxyHint[:255]
	}
	maxInit := fastpath.MaxEarlyBytes - (32 + 2 + addrLen + 2 + 1 + len(proxyHint))
	if maxInit < 0 {
		maxInit = 0
	}
	earlyConsumed := len(initData)
	if earlyConsumed > maxInit {
		earlyConsumed = maxInit
	}
	spillover := initData[earlyConsumed:]

	reqCtx, cancelReq := context.WithCancel(context.Background())
	pr, pw := io.Pipe()
	reqPath := normalizeXhttpPath(cfg.Path)
	reqURL := fmt.Sprintf("https://%s%s", cfg.Host, reqPath)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, reqURL, pr)
	if err != nil {
		cancelReq()
		_ = pr.Close()
		_ = pw.Close()
		return nil, 0, err
	}
	req.Host = cfg.Host
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("Cache-Control", "no-store")
	if strings.ToLower(strings.TrimSpace(cfg.XPadding)) != "0" && strings.ToLower(strings.TrimSpace(cfg.XPadding)) != "off" {
		req.Header.Set("X-Padding", transport.RandomPaddingToken(cfg.XPadding))
	}

	type doRes struct {
		resp *http.Response
		err  error
	}
	doCh := make(chan doRes, 1)
	go func() {
		r, e := rt.RoundTrip(req)
		doCh <- doRes{resp: r, err: e}
	}()

	// Write the in-body XHTTP Swarm header frame immediately so Cloudflare's H2 edge proxy
	// flushes the POST stream and invokes the Worker with zero extra RTT.
	go func() {
		_, _ = pw.Write(headerFrame)
	}()

	var resp *http.Response
	select {
	case r := <-doCh:
		if r.err != nil {
			cancelReq()
			_ = pw.Close()
			return nil, 0, fmt.Errorf("xhttp roundtrip failed (%dms): %w", time.Since(tStart).Milliseconds(), r.err)
		}
		resp = r.resp
	case <-ctx.Done():
		cancelReq()
		_ = pw.Close()
		return nil, 0, fmt.Errorf("xhttp roundtrip timeout (%dms): %w", time.Since(tStart).Milliseconds(), ctx.Err())
	}

	if resp.StatusCode != http.StatusOK {
		code := resp.StatusCode
		_ = resp.Body.Close()
		cancelReq()
		_ = pw.Close()
		return nil, code, fmt.Errorf("xhttp unexpected HTTP %d", code)
	}

	// Verify 16-byte ServerAckTag from head of streaming response body
	ackBuf := make([]byte, 16)
	ackDone := make(chan error, 1)
	go func() {
		_, e := io.ReadFull(resp.Body, ackBuf)
		ackDone <- e
	}()
	select {
	case err := <-ackDone:
		if err != nil {
			_ = resp.Body.Close()
			cancelReq()
			_ = pw.Close()
			return nil, resp.StatusCode, fmt.Errorf("xhttp ack read failed (%dms): %w", time.Since(tStart).Milliseconds(), err)
		}
	case <-ctx.Done():
		_ = resp.Body.Close()
		cancelReq()
		_ = pw.Close()
		return nil, resp.StatusCode, fmt.Errorf("xhttp ack timeout (%dms): %w", time.Since(tStart).Milliseconds(), ctx.Err())
	}

	expectedAck := fastpath.ComputeExpectedAck(keys.AuthKey, nonce)
	if !hmac.Equal(ackBuf, expectedAck) {
		_ = resp.Body.Close()
		cancelReq()
		_ = pw.Close()
		return nil, resp.StatusCode, errors.New("xhttp server ack mismatch")
	}

	c := &Conn{
		pw:         pw,
		respBody:   resp.Body,
		cancelReq:  cancelReq,
		c2sMask:    c2sMask,
		s2cMask:    s2cMask,
		outMaskRem: proto.FirstDataMaskBytes,
		inMaskRem:  proto.FirstDataMaskBytes,
	}

	if len(spillover) > 0 {
		if _, err := c.Write(spillover); err != nil {
			_ = c.Close()
			return nil, resp.StatusCode, err
		}
	}

	return c, resp.StatusCode, nil
}

func Dial(ctx context.Context, cfg transport.DialConfig, masterSecret []byte, targetHost string, targetPort uint16, routeHint byte, proxyHint string, initData []byte) (*Conn, error) {
	cfg = transport.ApplyDialMode(cfg)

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

	firstTimeout := timeout
	if cfg.FragEnabled && firstTimeout > 4500*time.Millisecond {
		firstTimeout = 4500 * time.Millisecond
	}
	h2tr := getSharedTransport(cfg, targetAddr, sni, firstTimeout, cfg.FragEnabled)
	actx, cancel := context.WithTimeout(ctx, firstTimeout)
	conn, statusCode, err := dialWithRoundTripper(actx, h2tr, cfg, masterSecret, targetHost, targetPort, routeHint, proxyHint, initData)
	cancel()
	if err != nil && statusCode == 0 {
		h2tr.CloseIdleConnections()
	}
	if err != nil && statusCode == 0 && cfg.FragEnabled && ctx.Err() == nil {
		// Carrier/CGNAT may drop fragmented TLS ClientHello; retry once unfragmented.
		h2trNoFrag := getSharedTransport(cfg, targetAddr, sni, timeout, false)
		conn, statusCode, err = dialWithRoundTripper(ctx, h2trNoFrag, cfg, masterSecret, targetHost, targetPort, routeHint, proxyHint, initData)
		if err != nil && statusCode == 0 {
			h2trNoFrag.CloseIdleConnections()
		}
	}
	return conn, err
}

func (c *Conn) Read(p []byte) (int, error) {
	c.rxMu.Lock()
	defer c.rxMu.Unlock()

	n, err := c.respBody.Read(p)
	if n > 0 && c.inMaskRem > 0 {
		m := c.inMaskRem
		if n < m {
			m = n
		}
		c.s2cMask.XORInPlace(p[:m])
		c.inMaskRem -= m
	}
	return n, err
}

func (c *Conn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.txMu.Lock()
	defer c.txMu.Unlock()
	if c.closed {
		return 0, io.ErrClosedPipe
	}

	var toSend []byte
	if c.outMaskRem > 0 {
		toSend = make([]byte, len(p))
		copy(toSend, p)
		m := c.outMaskRem
		if len(toSend) < m {
			m = len(toSend)
		}
		c.c2sMask.XORInPlace(toSend[:m])
		c.outMaskRem -= m
	} else {
		toSend = p
	}

	return c.pw.Write(toSend)
}

func (c *Conn) Close() error {
	if c == nil {
		return nil
	}
	c.txMu.Lock()
	c.closed = true
	c.txMu.Unlock()
	c.cancelReq()
	_ = c.pw.Close()
	return c.respBody.Close()
}
