package mux

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/miladjahani/miliswarm-client/pkg/proto"
)

type Stream struct {
	id        uint16
	session   *Session
	closed    atomic.Bool
	closeOnce sync.Once

	rxMu     sync.Mutex
	rxCond   *sync.Cond
	rxQueue  [][]byte
	rxBuf    []byte
	rxClosed bool

	sendWinMu sync.Mutex
	sendWin   int64
	sendCond  *sync.Cond

	recvMu    sync.Mutex
	recvAccum int64
}

func newStream(id uint16, s *Session) *Stream {
	st := &Stream{
		id:      id,
		session: s,
		sendWin: proto.InitialStreamWindow,
	}
	st.rxCond = sync.NewCond(&st.rxMu)
	st.sendCond = sync.NewCond(&st.sendWinMu)
	return st
}

// pushRX is non-blocking so Session.readLoop can NEVER deadlock on a slow local stream.
func (st *Stream) pushRX(chunk []byte) {
	st.rxMu.Lock()
	if !st.rxClosed {
		st.rxQueue = append(st.rxQueue, chunk)
		st.rxCond.Signal()
	}
	st.rxMu.Unlock()
}

func (st *Stream) Read(p []byte) (int, error) {
	st.rxMu.Lock()
	for len(st.rxBuf) == 0 && len(st.rxQueue) == 0 && !st.rxClosed {
		st.rxCond.Wait()
	}
	if len(st.rxBuf) == 0 && len(st.rxQueue) == 0 {
		st.rxMu.Unlock()
		return 0, io.EOF
	}
	if len(st.rxBuf) == 0 {
		st.rxBuf = st.rxQueue[0]
		st.rxQueue[0] = nil
		st.rxQueue = st.rxQueue[1:]
	}
	n := copy(p, st.rxBuf)
	st.rxBuf = st.rxBuf[n:]
	st.rxMu.Unlock()

	st.creditRecv(n)
	return n, nil
}

func (st *Stream) creditRecv(n int) {
	st.recvMu.Lock()
	st.recvAccum += int64(n)
	if st.recvAccum >= proto.WindowUpdateThresh {
		inc := uint32(st.recvAccum)
		st.recvAccum = 0
		st.recvMu.Unlock()
		buf := make([]byte, 4)
		binary.BigEndian.PutUint32(buf, inc)
		st.session.enqueue(0, proto.Frame{
			StreamID: st.id,
			Cmd:      proto.CmdWindowUpdate,
			Payload:  buf,
		})
		return
	}
	st.recvMu.Unlock()
}

func (st *Stream) Write(p []byte) (int, error) {
	if st.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	total := 0
	for total < len(p) {
		if st.closed.Load() {
			return total, io.ErrClosedPipe
		}
		st.sendWinMu.Lock()
		for st.sendWin <= 0 && !st.closed.Load() {
			st.sendCond.Wait()
		}
		if st.closed.Load() {
			st.sendWinMu.Unlock()
			return total, io.ErrClosedPipe
		}
		chunkLen := len(p) - total
		if chunkLen > 16384 {
			chunkLen = 16384
		}
		if int64(chunkLen) > st.sendWin {
			chunkLen = int(st.sendWin)
		}
		st.sendWin -= int64(chunkLen)
		st.sendWinMu.Unlock()

		data := make([]byte, chunkLen)
		copy(data, p[total:total+chunkLen])
		prio := 2
		if chunkLen <= 1400 {
			prio = 1
		}
		st.session.enqueue(prio, proto.Frame{
			StreamID: st.id,
			Cmd:      proto.CmdData,
			Payload:  data,
		})
		total += chunkLen
	}
	return total, nil
}

func (st *Stream) Close() error {
	st.closeOnce.Do(func() {
		st.closed.Store(true)
		st.rxMu.Lock()
		st.rxClosed = true
		st.rxCond.Broadcast()
		st.rxMu.Unlock()
		st.sendWinMu.Lock()
		st.sendCond.Broadcast()
		st.sendWinMu.Unlock()
		st.session.enqueue(0, proto.Frame{StreamID: st.id, Cmd: proto.CmdFin})
		st.session.removeStream(st.id)
	})
	return nil
}

func (st *Stream) remoteClose() {
	st.closeOnce.Do(func() {
		st.closed.Store(true)
		st.rxMu.Lock()
		st.rxClosed = true
		st.rxCond.Broadcast()
		st.rxMu.Unlock()
		st.sendWinMu.Lock()
		st.sendCond.Broadcast()
		st.sendWinMu.Unlock()
	})
}

type Session struct {
	ws          *websocket.Conn
	keys        *proto.SessionKeys
	c2sMask     *proto.CTRMaskStream
	s2cMask     *proto.CTRMaskStream
	txFirstData map[uint16]bool
	decoder     *proto.FrameDecoder

	ServerCaps byte
	SoftTTLSec byte
	createdAt   time.Time
	draining    atomic.Bool
	txBulkBytes atomic.Int64

	mu        sync.RWMutex
	streams   map[uint16]*Stream
	nextID    uint32
	closed    atomic.Bool
	closeOnce sync.Once
	doneCh    chan struct{}

	// 3-tier priority queues
	qMu   sync.Mutex
	qCond *sync.Cond
	qP0   []proto.Frame
	qP1   []proto.Frame
	qP2   []proto.Frame
}

func NewClientSession(ws *websocket.Conn, masterSecret, nonce16 []byte, proxyHints []string) (*Session, error) {
	nowSec := uint64(time.Now().Unix())
	w := nowSec / 30

	keys, err := proto.DeriveSessionKeys(masterSecret, nonce16, w)
	if err != nil {
		return nil, err
	}
	c2sMask, err := proto.NewCTRMaskStream(keys.C2SMaskKey, keys.C2SMaskIV)
	if err != nil {
		return nil, err
	}
	s2cMask, err := proto.NewCTRMaskStream(keys.S2CMaskKey, keys.S2CMaskIV)
	if err != nil {
		return nil, err
	}

	var rb [1]byte
	_, _ = rand.Read(rb[:])
	padLen := uint16(16 + int(rb[0]%48))

	prologue, err := proto.BuildClientPrologue(
		keys,
		c2sMask,
		nonce16,
		w,
		proto.CarrierModeWSBinary,
		proto.CapsZeroRTT|proto.CapsMorphHead,
		padLen,
	)
	if err != nil {
		return nil, err
	}

	if err := ws.WriteMessage(websocket.BinaryMessage, prologue); err != nil {
		return nil, err
	}

	_ = ws.SetReadDeadline(time.Now().Add(10 * time.Second))
	msgType, srvPrologue, err := ws.ReadMessage()
	if err != nil {
		return nil, err
	}
	_ = ws.SetReadDeadline(time.Time{})
	if msgType != websocket.BinaryMessage {
		return nil, errors.New("unexpected non-binary server prologue")
	}

	srvCaps, softTTL, err := proto.VerifyServerPrologue(keys, s2cMask, nonce16, srvPrologue)
	if err != nil {
		return nil, err
	}

	s := &Session{
		ws:          ws,
		keys:        keys,
		c2sMask:     c2sMask,
		s2cMask:     s2cMask,
		txFirstData: make(map[uint16]bool),
		decoder:     proto.NewFrameDecoder(s2cMask),
		ServerCaps:  srvCaps,
		SoftTTLSec:  softTTL,
		createdAt:   time.Now(),
		streams:     make(map[uint16]*Stream),
		nextID:      1,
		doneCh:      make(chan struct{}),
	}
	s.qCond = sync.NewCond(&s.qMu)

	if len(srvPrologue) > 18 {
		s.decoder.Push(srvPrologue[18:])
	}

	go s.writeLoop()
	go s.readLoop()
	go s.keepaliveLoop()

	if len(proxyHints) > 0 {
		s.enqueue(0, proto.Frame{
			StreamID: 0,
			Cmd:      proto.CmdCtrl,
			Payload:  proto.EncodeProxyHint(proxyHints),
		})
	}

	return s, nil
}

func (s *Session) keepaliveLoop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.doneCh:
			return
		case t := <-ticker.C:
			buf := make([]byte, 9)
			buf[0] = proto.CtrlPing
			binary.BigEndian.PutUint64(buf[1:9], uint64(t.UnixMilli()))
			s.enqueue(0, proto.Frame{
				StreamID: 0,
				Cmd:      proto.CmdCtrl,
				Payload:  buf,
			})
		}
	}
}

func (s *Session) ActiveStreams() int {
	s.mu.RLock()
	n := len(s.streams)
	s.mu.RUnlock()
	return n
}

func (s *Session) IsDraining() bool {
	if s.draining.Load() {
		return true
	}
	if s.SoftTTLSec > 0 && time.Since(s.createdAt) >= time.Duration(s.SoftTTLSec)*time.Second {
		s.draining.Store(true)
		return true
	}
	return false
}

func (s *Session) MarkDraining() {
	s.draining.Store(true)
}

func (s *Session) IsBulkBusy() bool {
	return s.txBulkBytes.Load() > 65536
}

func (s *Session) IsClosed() bool {
	return s.closed.Load()
}

func (s *Session) OpenStream(host string, port uint16, routeHint byte, initData []byte) (*Stream, error) {
	if s.closed.Load() {
		return nil, errors.New("session closed")
	}
	idVal := atomic.AddUint32(&s.nextID, 2) - 2
	id := uint16(idVal)
	if id == 0 {
		id = 1
	}

	payload, err := proto.EncodeOpenPayload(proto.ProtoTCP, routeHint, host, port, initData)
	if err != nil {
		return nil, err
	}

	st := newStream(id, s)
	s.mu.Lock()
	s.streams[id] = st
	s.mu.Unlock()

	s.enqueue(0, proto.Frame{
		StreamID: id,
		Cmd:      proto.CmdOpen,
		Payload:  payload,
	})
	return st, nil
}

func (s *Session) enqueue(prio int, f proto.Frame) {
	if s.closed.Load() {
		return
	}
	s.qMu.Lock()
	switch prio {
	case 0:
		s.qP0 = append(s.qP0, f)
	case 1:
		s.qP1 = append(s.qP1, f)
	default:
		s.txBulkBytes.Add(int64(len(f.Payload)))
		s.qP2 = append(s.qP2, f)
	}
	s.qCond.Signal()
	s.qMu.Unlock()
}

func (s *Session) popBatch(maxBytes int) []proto.Frame {
	s.qMu.Lock()
	defer s.qMu.Unlock()
	for len(s.qP0) == 0 && len(s.qP1) == 0 && len(s.qP2) == 0 && !s.closed.Load() {
		s.qCond.Wait()
	}
	if s.closed.Load() {
		return nil
	}
	var out []proto.Frame
	total := 0
	for len(out) == 0 || total < maxBytes {
		var f proto.Frame
		switch {
		case len(s.qP0) > 0:
			f = s.qP0[0]
			s.qP0 = s.qP0[1:]
		case len(s.qP1) > 0:
			f = s.qP1[0]
			s.qP1 = s.qP1[1:]
		case len(s.qP2) > 0:
			f = s.qP2[0]
			s.qP2 = s.qP2[1:]
		default:
			return out
		}
		out = append(out, f)
		total += 6 + len(f.Payload)
	}
	return out
}

func (s *Session) writeLoop() {
	defer s.Close()
	for {
		frames := s.popBatch(16384)
		if len(frames) == 0 {
			return
		}
		var batch []byte
		for _, f := range frames {
			raw, err := proto.EncodeFrame(s.c2sMask, s.txFirstData, f)
			if err != nil {
				return
			}
			batch = append(batch, raw...)
		}
		_ = s.ws.SetWriteDeadline(time.Now().Add(30 * time.Second))
		if err := s.ws.WriteMessage(websocket.BinaryMessage, batch); err != nil {
			log.Printf("[carrier] write error: %v", err)
			return
		}
	}
}

func (s *Session) readLoop() {
	defer s.Close()
	for {
		msgType, data, err := s.ws.ReadMessage()
		if err != nil {
			log.Printf("[carrier] read closed: %v", err)
			return
		}
		if msgType != websocket.BinaryMessage {
			continue
		}
		s.decoder.Push(data)
		for {
			f, err := s.decoder.NextFrame()
			if err != nil {
				log.Printf("[carrier] decode error: %v", err)
				return
			}
			if f == nil {
				break
			}
			s.dispatch(f)
		}
	}
}

func (s *Session) dispatch(f *proto.Frame) {
	if f.Cmd == proto.CmdMorph {
		return
	}
	if f.StreamID == 0 && f.Cmd == proto.CmdCtrl {
		s.handleControl(f.Payload)
		return
	}

	s.mu.RLock()
	st := s.streams[f.StreamID]
	s.mu.RUnlock()
	if st == nil {
		return
	}

	switch f.Cmd {
	case proto.CmdData:
		if len(f.Payload) > 0 {
			st.pushRX(f.Payload)
		}
	case proto.CmdWindowUpdate:
		if len(f.Payload) >= 4 {
			inc := binary.BigEndian.Uint32(f.Payload[:4])
			st.sendWinMu.Lock()
			st.sendWin += int64(inc)
			st.sendCond.Broadcast()
			st.sendWinMu.Unlock()
		}
	case proto.CmdFin, proto.CmdRst:
		s.removeStream(f.StreamID)
		st.remoteClose()
	}
}

func (s *Session) handleControl(payload []byte) {
	if len(payload) < 1 {
		return
	}
	switch payload[0] {
	case proto.CtrlTelemetry:
		if len(payload) >= 6 {
			mode := "Direct"
			if payload[1] == 1 {
				mode = "Fallback"
			}
			rtt := binary.BigEndian.Uint16(payload[2:4])
			log.Printf("[stream-0] egress=%s dial_rtt=%dms active_streams=%d health=%d",
				mode, rtt, payload[4], payload[5])
		}
	case proto.CtrlDrainNow:
		s.MarkDraining()
		log.Printf("[stream-0] server requested carrier drain")
	}
}

func (s *Session) removeStream(id uint16) {
	s.mu.Lock()
	delete(s.streams, id)
	s.mu.Unlock()
}

func (s *Session) Close() {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		close(s.doneCh)
		s.qMu.Lock()
		s.qCond.Broadcast()
		s.qMu.Unlock()
		_ = s.ws.Close()

		s.mu.Lock()
		for id, st := range s.streams {
			delete(s.streams, id)
			st.remoteClose()
		}
		s.mu.Unlock()
	})
}
