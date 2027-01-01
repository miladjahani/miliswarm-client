package fastpath

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/miladjahani/miliswarm-client/pkg/proto"
	"github.com/miladjahani/miliswarm-client/pkg/transport"
)

const (
	FastPathTag   = byte(0x11)
	MaxEarlyBytes = 1350 // keeps Base64URL Sec-WebSocket-Protocol safely under 2048 chars
)

func BuildEarlyDataPacket(masterSecret, nonce16 []byte, timeWindow uint64, routeHint byte, targetHost string, targetPort uint16, proxyHint string, initData []byte) (packet []byte, keys *proto.SessionKeys, c2sMask *proto.CTRMaskStream, s2cMask *proto.CTRMaskStream, err error) {
	keys, err = proto.DeriveSessionKeys(masterSecret, nonce16, timeWindow)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	c2sMask, err = proto.NewCTRMaskStream(keys.C2SMaskKey, keys.C2SMaskIV)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	s2cMask, err = proto.NewCTRMaskStream(keys.S2CMaskKey, keys.S2CMaskIV)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	macInput := make([]byte, 25)
	copy(macInput[0:16], nonce16)
	binary.BigEndian.PutUint64(macInput[16:24], timeWindow)
	macInput[24] = FastPathTag
	authTag := proto.ComputeHMAC16(keys.AuthKey, macInput)

	var addrBuf []byte
	var addrType byte
	if ip := net.ParseIP(targetHost); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			addrType = proto.AddrIPv4
			addrBuf = ip4
		} else {
			addrType = proto.AddrIPv6
			addrBuf = ip.To16()
		}
	} else {
		if len(targetHost) == 0 || len(targetHost) > 255 {
			return nil, nil, nil, nil, errors.New("invalid target domain")
		}
		addrType = proto.AddrDomain
		addrBuf = append([]byte{byte(len(targetHost))}, []byte(targetHost)...)
	}

	if len(proxyHint) > 255 {
		proxyHint = proxyHint[:255]
	}

	headerOverhead := 32 + 2 + len(addrBuf) + 2 + 1 + len(proxyHint)
	maxInit := MaxEarlyBytes - headerOverhead
	if maxInit < 0 {
		maxInit = 0
	}
	earlyInit := initData
	if len(earlyInit) > maxInit {
		earlyInit = earlyInit[:maxInit]
	}

	body := make([]byte, 2+len(addrBuf)+2+1+len(proxyHint)+len(earlyInit))
	body[0] = routeHint
	body[1] = addrType
	off := 2
	copy(body[off:], addrBuf)
	off += len(addrBuf)
	binary.BigEndian.PutUint16(body[off:off+2], targetPort)
	off += 2
	body[off] = byte(len(proxyHint))
	off++
	copy(body[off:], []byte(proxyHint))
	off += len(proxyHint)
	copy(body[off:], earlyInit)

	c2sMask.XORInPlace(body)

	packet = make([]byte, 32+len(body))
	copy(packet[0:16], nonce16)
	copy(packet[16:32], authTag)
	copy(packet[32:], body)
	return packet, keys, c2sMask, s2cMask, nil
}

func ComputeExpectedAck(authKey, nonce16 []byte) []byte {
	in := make([]byte, 5+16)
	copy(in[0:5], []byte("ack11"))
	copy(in[5:21], nonce16)
	return proto.ComputeHMAC16(authKey, in)
}

// Conn wraps a single 0-RTT Fast-Path WebSocket as an io.ReadWriteCloser with native full-speed streaming.
var noFragFallbackCache sync.Map // targetAddr -> time.Time expiry

func shouldSkipFrag(targetAddr string) bool {
	if v, ok := noFragFallbackCache.Load(targetAddr); ok {
		if exp, ok2 := v.(time.Time); ok2 && time.Now().Before(exp) {
			return true
		}
		noFragFallbackCache.Delete(targetAddr)
	}
	return false
}

func markSkipFrag(targetAddr string) {
	noFragFallbackCache.Store(targetAddr, time.Now().Add(5*time.Minute))
}

type Conn struct {
	ws         *websocket.Conn
	c2sMask    *proto.CTRMaskStream
	s2cMask    *proto.CTRMaskStream
	outMaskRem int
	inMaskRem  int

	rxMu   sync.Mutex
	rxBuf  []byte
	txMu   sync.Mutex
	closed bool
}

func Dial(ctx context.Context, cfg transport.DialConfig, masterSecret []byte, targetHost string, targetPort uint16, routeHint byte, proxyHint string, initData []byte) (*Conn, error) {
	cfg = transport.ApplyDialMode(cfg)
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	w := uint64(time.Now().Unix()) / 30

	packet, keys, c2sMask, s2cMask, err := BuildEarlyDataPacket(
		masterSecret, nonce, w, routeHint, targetHost, targetPort, proxyHint, initData,
	)
	if err != nil {
		return nil, err
	}

	// Calculate how much of initData fit into early-data; any remainder is sent right after upgrade
	earlyConsumed := len(initData)
	// Recompute maxInit to detect spillover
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
	maxInit := MaxEarlyBytes - (32 + 2 + addrLen + 2 + 1 + len(proxyHint))
	if maxInit < 0 {
		maxInit = 0
	}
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

	path, _ := proto.BuildStegoRequestMeta(nonce)
	if strings.TrimSpace(cfg.Path) != "" {
		path = strings.TrimSpace(cfg.Path)
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
	}
	scheme := "wss"
	if cfg.IsPlainHTTP() {
		scheme = "ws"
	}
	wsURL := fmt.Sprintf("%s://%s%s", scheme, cfg.Host, path)

	headers := http.Header{}
	headers.Set("Host", cfg.Host)
	headers.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	headers.Set("Sec-WebSocket-Protocol", base64.RawURLEncoding.EncodeToString(packet))

	dialAttempt := func(useFrag bool, attemptTimeout time.Duration) (*websocket.Conn, *http.Response, error) {
		dialer := websocket.Dialer{
			HandshakeTimeout: attemptTimeout,
			ReadBufferSize:   65536,
			WriteBufferSize:  65536,
			NetDialContext: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
				rawConn, err := transport.DialTCPPreferIPv4(dialCtx, attemptTimeout, targetAddr)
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
				rawConn, err := transport.DialTCPPreferIPv4(dialCtx, attemptTimeout, targetAddr)
				if err != nil {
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
				uConn, err := transport.DialUTLSHTTP11WithALPN(dialCtx, baseConn, sni, cfg.ALPN)
				if err != nil {
					rawConn.Close()
					return nil, err
				}
				return uConn, nil
			},
		}
		actx, cancel := context.WithTimeout(ctx, attemptTimeout)
		defer cancel()
		return dialer.DialContext(actx, wsURL, headers)
	}

	useFragInit := cfg.FragEnabled && !cfg.IsPlainHTTP() && !shouldSkipFrag(targetAddr)
	firstTimeout := timeout
	if useFragInit && firstTimeout > 3000*time.Millisecond {
		firstTimeout = 3000 * time.Millisecond
	}
	ws, resp, err := dialAttempt(useFragInit, firstTimeout)
	if err != nil && resp == nil && useFragInit && ctx.Err() == nil {
		// Carrier/CGNAT may drop fragmented ClientHello segments; retry once unfragmented and cache for 5m.
		ws, resp, err = dialAttempt(false, timeout)
		if err == nil {
			markSkipFrag(targetAddr)
		}
	}
	if err != nil {
		if resp != nil {
			return nil, fmt.Errorf("fastpath ws dial failed (HTTP %d): %w", resp.StatusCode, err)
		}
		return nil, err
	}

	// Verify 16-byte ServerAckTag on first binary message (fail fast at 5s so stalled carrier edges rotate immediately)
	ackTimeout := timeout
	if ackTimeout > 5*time.Second {
		ackTimeout = 5 * time.Second
	}
	_ = ws.SetReadDeadline(time.Now().Add(ackTimeout))
	msgType, ackMsg, err := ws.ReadMessage()
	_ = ws.SetReadDeadline(time.Time{})
	if err != nil {
		_ = ws.Close()
		return nil, fmt.Errorf("fastpath ack read failed: %w", err)
	}
	if msgType != websocket.BinaryMessage || len(ackMsg) < 16 {
		_ = ws.Close()
		return nil, errors.New("invalid fastpath server ack")
	}
	expectedAck := ComputeExpectedAck(keys.AuthKey, nonce)
	if !hmac.Equal(ackMsg[:16], expectedAck) {
		_ = ws.Close()
		return nil, errors.New("fastpath server ack mismatch")
	}

	if cfg.MorphEnabled {
		_ = SendHeadMorphDecoy(ws, nonce)
	}

	c := &Conn{
		ws:         ws,
		c2sMask:    c2sMask,
		s2cMask:    s2cMask,
		outMaskRem: proto.FirstDataMaskBytes,
		inMaskRem:  proto.FirstDataMaskBytes,
	}

	// Preserve any trailing bytes bundled with the 16-byte ack
	if len(ackMsg) > 16 {
		rem := ackMsg[16:]
		c.unmaskIn(rem)
		c.rxBuf = append(c.rxBuf, rem...)
	}

	// Flush spillover initData if initData exceeded MaxEarlyBytes
	if len(spillover) > 0 {
		if _, err := c.Write(spillover); err != nil {
			_ = c.Close()
			return nil, err
		}
	}

	return c, nil
}

func (c *Conn) unmaskIn(b []byte) {
	if c.inMaskRem <= 0 || len(b) == 0 {
		return
	}
	n := c.inMaskRem
	if len(b) < n {
		n = len(b)
	}
	c.s2cMask.XORInPlace(b[:n])
	c.inMaskRem -= n
}

func (c *Conn) Read(p []byte) (int, error) {
	if c == nil || c.ws == nil {
		return 0, io.ErrClosedPipe
	}
	c.rxMu.Lock()
	defer c.rxMu.Unlock()

	if len(c.rxBuf) > 0 {
		n := copy(p, c.rxBuf)
		c.rxBuf = c.rxBuf[n:]
		return n, nil
	}

	for {
		msgType, data, err := c.ws.ReadMessage()
		if err != nil {
			if websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway) {
				return 0, io.EOF
			}
			return 0, err
		}
		if msgType != websocket.BinaryMessage || len(data) == 0 {
			continue
		}
		c.unmaskIn(data)
		n := copy(p, data)
		if n < len(data) {
			c.rxBuf = append(c.rxBuf[:0], data[n:]...)
		}
		return n, nil
	}
}

func (c *Conn) Write(p []byte) (int, error) {
	if c == nil || c.ws == nil {
		return 0, io.ErrClosedPipe
	}
	if len(p) == 0 {
		return 0, nil
	}
	c.txMu.Lock()
	defer c.txMu.Unlock()
	if c.closed {
		return 0, io.ErrClosedPipe
	}

	const maxFrame = 16384
	written := 0
	for written < len(p) {
		end := written + maxFrame
		if end > len(p) {
			end = len(p)
		}
		chunk := p[written:end]
		var toSend []byte
		if c.outMaskRem > 0 {
			toSend = make([]byte, len(chunk))
			copy(toSend, chunk)
			n := c.outMaskRem
			if len(toSend) < n {
				n = len(toSend)
			}
			c.c2sMask.XORInPlace(toSend[:n])
			c.outMaskRem -= n
		} else {
			toSend = chunk
		}
		if err := c.ws.WriteMessage(websocket.BinaryMessage, toSend); err != nil {
			return written, err
		}
		written = end
	}
	return written, nil
}

func (c *Conn) Close() error {
	if c == nil {
		return nil
	}
	c.txMu.Lock()
	c.closed = true
	ws := c.ws
	c.txMu.Unlock()
	if ws == nil {
		return nil
	}
	return ws.Close()
}
