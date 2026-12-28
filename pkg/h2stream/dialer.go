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
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/miladjahani/miliswarm-client/pkg/fastpath"
	"github.com/miladjahani/miliswarm-client/pkg/proto"
	"github.com/miladjahani/miliswarm-client/pkg/transport"
	"golang.org/x/net/http2"
)

// Conn wraps a single Mode B Full-Duplex HTTP/2 Streaming POST tunnel as an io.ReadWriteCloser.
// Works on Cloudflare Workers Free Plan with zero WebSocket Upgrade header.
type Conn struct {
	pw         *io.PipeWriter
	respBody   io.ReadCloser
	c2sMask    *proto.CTRMaskStream
	s2cMask    *proto.CTRMaskStream
	outMaskRem int
	inMaskRem  int

	rxMu   sync.Mutex
	txMu   sync.Mutex
	closed bool
}

func Dial(ctx context.Context, cfg transport.DialConfig, masterSecret []byte, targetHost string, targetPort uint16, routeHint byte, proxyHint string, initData []byte) (*Conn, error) {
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
	targetAddr := cfg.EdgeIP
	if targetAddr == "" {
		targetAddr = net.JoinHostPort(cfg.Host, "443")
	} else if _, _, err := net.SplitHostPort(targetAddr); err != nil {
		targetAddr = net.JoinHostPort(targetAddr, "443")
	}
	timeout := cfg.DialTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	h2tr := &http2.Transport{
		AllowHTTP: false,
		DialTLSContext: func(dialCtx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
			rawDialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
			rawConn, err := rawDialer.DialContext(dialCtx, "tcp", targetAddr)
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
				baseConn = transport.NewFragmentConn(rawConn, cfg.FragMin, cfg.FragMax, delay/2, delay)
			}
			uConn, err := transport.DialUTLSH2(dialCtx, baseConn, sni)
			if err != nil {
				_ = rawConn.Close()
				return nil, err
			}
			return uConn, nil
		},
	}

	pr, pw := io.Pipe()
	reqURL := fmt.Sprintf("https://%s/api/v2/sync", cfg.Host)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, reqURL, pr)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return nil, err
	}
	req.Host = cfg.Host
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Client-Token", base64.RawURLEncoding.EncodeToString(packet))

	type doRes struct {
		resp *http.Response
		err  error
	}
	doCh := make(chan doRes, 1)
	go func() {
		r, e := h2tr.RoundTrip(req)
		doCh <- doRes{resp: r, err: e}
	}()

	var resp *http.Response
	select {
	case r := <-doCh:
		if r.err != nil {
			_ = pw.Close()
			return nil, fmt.Errorf("h2stream dial failed: %w", r.err)
		}
		resp = r.resp
	case <-ctx.Done():
		_ = pw.Close()
		return nil, ctx.Err()
	}

	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		_ = pw.Close()
		return nil, fmt.Errorf("h2stream unexpected HTTP %d", resp.StatusCode)
	}

	// Verify 16-byte ServerAckTag from head of streaming response body
	ackBuf := make([]byte, 16)
	if _, err := io.ReadFull(resp.Body, ackBuf); err != nil {
		_ = resp.Body.Close()
		_ = pw.Close()
		return nil, fmt.Errorf("h2stream ack read failed: %w", err)
	}
	expectedAck := fastpath.ComputeExpectedAck(keys.AuthKey, nonce)
	if !hmac.Equal(ackBuf, expectedAck) {
		_ = resp.Body.Close()
		_ = pw.Close()
		return nil, errors.New("h2stream server ack mismatch")
	}

	c := &Conn{
		pw:         pw,
		respBody:   resp.Body,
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
	c.txMu.Lock()
	c.closed = true
	c.txMu.Unlock()
	_ = c.pw.Close()
	return c.respBody.Close()
}
