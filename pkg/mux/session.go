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

type queuedFrame struct {
	prio  int
	frame proto.Frame
}

type Stream struct {
	id         uint16
	session    *Session
	rxCh       chan []byte
	rxBuf      []byte
	closed     atomic.Bool
	closeOnce  sync.Once
	doneCh     chan struct{}
	sendWinMu  sync.Mutex
	sendWin    int64
	sendCond   *sync.Cond
	recvAccum  int64
}

func newStream(id uint16, s *Session) *Stream {
	st := &Stream{
		id:      id,
		session: s,
		rxCh:    make(chan []byte, 64),
		doneCh:  make(chan struct{}),
		sendWin: proto.InitialStreamWindow,
	}
	st.sendCond = sync.NewCond(&st.sendWinMu)
	return st
}

func (st *Stream) Read(p []byte) (int, error) {
	if len(st.rxBuf) > 0 {
		n := copy(p, st.rxBuf)
		st.rxBuf = st.rxBuf[n:]
		st.creditRecv(n)
		return n, nil
	}
	select {
	case chunk, ok := <-st.rxCh:
		if !ok {
			return 0, io.EOF
		}
		n := copy(p, chunk)
		if n < len(chunk) {
			st.rxBuf = chunk[n:]
		}
		st.creditRecv(n)
		return n, nil
	case <-st.doneCh:
		return 0, io.EOF
	}
}

func (st *Stream) creditRecv(n int) {
	st.recvAccum += int64(n)
	if st.recvAccum >= proto.WindowUpdateThresh {
		inc := uint32(st.recvAccum)
		st.recvAccum = 0
		buf := make([]byte, 4)
		binary.BigEndian.PutUint32(buf, inc)
		st.session.enqueue(0, proto.Frame{
			StreamID: st.id,
			Cmd:      proto.CmdWindowUpdate,
			Payload:  buf,
		})
	}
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
		if chunkLen > proto.MaxPayloadLen {
			chunkLen = proto.MaxPayloadLen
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
		close(st.doneCh)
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
		close(st.doneCh)
		st.sendWinMu.Lock()
		st.sendCond.Broadcast()
		st.sendWinMu.Unlock()
		close(st.rxCh)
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
	padLen := uint16(16 + int(rb[0]%48)) // 16..63 random prologue bytes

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

	if len(proxyHints) > 0 {
		s.enqueue(0, proto.Frame{
			StreamID: 0,
			Cmd:      proto.CmdCtrl,
			Payload:  proto.EncodeProxyHint(proxyHints),
		})
	}

	return s, nil
}

func (s *Session) IsClosed() bool {
	return s.closed.Load()
}

func (s *Session) OpenStream(host string, port uint16, routeHint byte, initData []byte) (*Stream, error) {
	if s.closed.Load() {
		return nil, errors.New("session closed")
	}
	// Odd stream IDs for client-initiated streams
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
		s.qP2 = append(s.qP2, f)
	}
	s.qCond.Signal()
	s.qMu.Unlock()
}

func (s *Session) writeLoop() {
	defer s.Close()
	for {
		s.qMu.Lock()
		for len(s.qP0) == 0 && len(s.qP1) == 0 && len(s.qP2) == 0 && !s.closed.Load() {
			s.qCond.Wait()
		}
		if s.closed.Load() {
			s.qMu.Unlock()
			return
		}
		var f proto.Frame
		switch {
		case len(s.qP0) > 0:
			f = s.qP0[0]
			s.qP0 = s.qP0[1:]
		case len(s.qP1) > 0:
			f = s.qP1[0]
			s.qP1 = s.qP1[1:]
		default:
			f = s.qP2[0]
			s.qP2 = s.qP2[1:]
		}
		s.qMu.Unlock()

		batch, err := proto.EncodeFrame(s.c2sMask, s.txFirstData, f)
		if err != nil {
			return
		}
		// Coalesce additional queued frames into a single WebSocket binary message (up to 64 KiB)
		// to eliminate per-frame syscall & TLS record overhead during uploads.
		s.qMu.Lock()
		for len(batch) < 65536 {
			var next proto.Frame
			switch {
			case len(s.qP0) > 0:
				next = s.qP0[0]
				s.qP0 = s.qP0[1:]
			case len(s.qP1) > 0:
				next = s.qP1[0]
				s.qP1 = s.qP1[1:]
			case len(s.qP2) > 0:
				next = s.qP2[0]
				s.qP2 = s.qP2[1:]
			default:
				goto flushBatch
			}
			enc, err := proto.EncodeFrame(s.c2sMask, s.txFirstData, next)
			if err != nil {
				s.qMu.Unlock()
				return
			}
			batch = append(batch, enc...)
		}
	flushBatch:
		s.qMu.Unlock()

		if err := s.ws.WriteMessage(websocket.BinaryMessage, batch); err != nil {
			return
		}
	}
}

func (s *Session) readLoop() {
	defer s.Close()
	for {
		msgType, data, err := s.ws.ReadMessage()
		if err != nil {
			return
		}
		if msgType != websocket.BinaryMessage {
			continue
		}
		s.decoder.Push(data)
		for {
			f, err := s.decoder.NextFrame()
			if err != nil {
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
			select {
			case st.rxCh <- f.Payload:
			case <-st.doneCh:
			}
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
