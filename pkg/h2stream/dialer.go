package h2stream

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/miladjahani/miliswarm-client/pkg/fastpath"
	"github.com/miladjahani/miliswarm-client/pkg/proto"
	"github.com/miladjahani/miliswarm-client/pkg/transport"
	"golang.org/x/net/http2"
)

// Shared HTTP/2 transport pool so concurrent SOCKS5 streams multiplex over the same H2 connection.
var (
	poolMu    sync.Mutex
	trPoolMap = make(map[string]*http2.Transport)
)

func getSharedTransport(cfg transport.DialConfig, targetAddr, sni string, timeout time.Duration) *http2.Transport {
	key := fmt.Sprintf("%s|%s|%s|%v|%d|%d|%d", cfg.Host, sni, targetAddr, cfg.FragEnabled, cfg.FragMin, cfg.FragMax, cfg.FragDelayMs)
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
			rawDialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
			rawConn, err := rawDialer.DialContext(dialCtx, "tcp", targetAddr)
			if err != nil {
				log.Printf("[h2] tcp dial %s failed after %dms: %v", targetAddr, time.Since(t0).Milliseconds(), err)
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
				baseConn = transport.NewFragmentConn(rawConn, cfg.FragMin, cfg.FragMax, delay/2, delay)
			}
			tTLS := time.Now()
			uConn, err := transport.DialUTLSH2(dialCtx, baseConn, sni)
			if err != nil {
				_ = rawConn.Close()
				log.Printf("[h2] uTLS h2 handshake %s failed after %dms: %v", sni, time.Since(tTLS).Milliseconds(), err)
				return nil, err
			}
			log.Printf("[h2] connected %s (edge=%s, tcp=%dms, tls=%dms, alpn=%q)",
				sni, targetAddr, tTLS.Sub(t0).Milliseconds(), time.Since(tTLS).Milliseconds(), uConn.ConnectionState().NegotiatedProtocol)
			return uConn, nil
		},
	}
	trPoolMap[key] = tr
	return tr
}

// Conn wraps a single Mode B Full-Duplex HTTP/2 Streaming POST tunnel as an io.ReadWriteCloser.
// Works on Cloudflare Workers Free Plan with zero WebSocket Upgrade header.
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

func Dial(ctx context.Context, cfg transport.DialConfig, masterSecret []byte, targetHost string, targetPort uint16, routeHint byte, proxyHint string, initData []byte) (*Conn, error) {
	tStart := time.Now()
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	w := uint64(time.Now().Unix()) / 30

	packet, keys, c2sMask, s2cMask, err := fastpath.BuildEarlyDataPacket(
		masterSecret, nonce, w, routeHint, targetHost, targetPort, proxyHint, initData,
	)
	if err != nil {
		return nil, err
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

	h2tr := getSharedTransport(cfg, targetAddr, sni, timeout)

	reqCtx, cancelReq := context.WithCancel(context.Background())
	pr, pw := io.Pipe()
	reqURL := fmt.Sprintf("https://%s/api/v2/sync", cfg.Host)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, reqURL, pr)
	if err != nil {
		cancelReq()
		_ = pr.Close()
		_ = pw.Close()
		return nil, err
	}
	req.Host = cfg.Host
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Client-Token", base64.RawURLEncoding.EncodeToString(packet))
	req.Header.Set("X-Stream-Wake", "1")

	type doRes struct {
		resp *http.Response
		err  error
	}
	doCh := make(chan doRes, 1)
	go func() {
		r, e := h2tr.RoundTrip(req)
		doCh <- doRes{resp: r, err: e}
	}()

	// Write the 1-byte wake preamble (0xA0) immediately so Cloudflare's H2 proxy flushes
	// the request stream and delivers response headers without stalling on an empty pipe.
	go func() {
		_, _ = pw.Write([]byte{0xA0})
	}()

	var resp *http.Response
	select {
	case r := <-doCh:
		if r.err != nil {
			cancelReq()
			_ = pw.Close()
			return nil, fmt.Errorf("h2stream roundtrip failed (%dms): %w", time.Since(tStart).Milliseconds(), r.err)
		}
		resp = r.resp
	case <-ctx.Done():
		cancelReq()
		_ = pw.Close()
		return nil, fmt.Errorf("h2stream roundtrip timeout (%dms): %w", time.Since(tStart).Milliseconds(), ctx.Err())
	}

	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		cancelReq()
		_ = pw.Close()
		return nil, fmt.Errorf("h2stream unexpected HTTP %d", resp.StatusCode)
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
			return nil, fmt.Errorf("h2stream ack read failed (%dms): %w", time.Since(tStart).Milliseconds(), err)
		}
	case <-ctx.Done():
		_ = resp.Body.Close()
		cancelReq()
		_ = pw.Close()
		return nil, fmt.Errorf("h2stream ack timeout (%dms): %w", time.Since(tStart).Milliseconds(), ctx.Err())
	}

	expectedAck := fastpath.ComputeExpectedAck(keys.AuthKey, nonce)
	if !hmac.Equal(ackBuf, expectedAck) {
		_ = resp.Body.Close()
		cancelReq()
		_ = pw.Close()
		return nil, errors.New("h2stream server ack mismatch")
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
			return nil, err
		}
	}

	return c, nil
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
