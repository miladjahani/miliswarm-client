package socks5

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"time"

	"github.com/miladjahani/miliswarm-client/pkg/proto"
)

type DialStreamFunc func(host string, port uint16, initData []byte) (io.ReadWriteCloser, error)

type Server struct {
	ListenAddr string
	DialStream DialStreamFunc
	Verbose    bool
}

func (s *Server) ListenAndServe() error {
	ln, err := net.Listen("tcp", s.ListenAddr)
	if err != nil {
		return err
	}
	defer ln.Close()

	for {
		conn, err := ln.Accept()
		if err != nil {
			continue
		}
		go s.handleConn(conn)
	}
}

func (s *Server) handleConn(conn net.Conn) {
	defer conn.Close()

	// 1. Greeting: VER(1) NMETHODS(1) METHODS(N)
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(conn, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	// Reply NO AUTH (0x00)
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// 2. Request: VER(1) CMD(1) RSV(1) ATYP(1) DST.ADDR DST.PORT(2)
	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil || req[0] != 0x05 || req[1] != 0x01 {
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	host, port, err := readAddress(conn, req[3])
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	// Reply success immediately so the local app sends its first packet (e.g. TLS ClientHello)
	// which we pack into the 0-RTT OPEN frame!
	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}

	// Peek up to 4 KiB within 80ms for 0-RTT initial payload
	var initData []byte
	buf := make([]byte, 4096)
	_ = conn.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	n, _ := conn.Read(buf)
	_ = conn.SetReadDeadline(time.Time{})
	if n > 0 {
		initData = buf[:n]
	}

	t0 := time.Now()
	stream, err := s.DialStream(host, port, initData)
	if err != nil {
		log.Printf("[socks5] dial %s:%d failed: %v", host, port, err)
		return
	}
	defer stream.Close()
	dialMs := time.Since(t0).Milliseconds()
	if s.Verbose {
		log.Printf("[socks5] open %s:%d init=%dB rtt=%dms", host, port, len(initData), dialMs)
	}

	type copyRes struct {
		dir string
		n   int64
		err error
	}
	resCh := make(chan copyRes, 2)
	go func() {
		n, e := io.Copy(stream, conn)
		resCh <- copyRes{dir: "up", n: n + int64(len(initData)), err: e}
	}()
	go func() {
		n, e := io.Copy(conn, stream)
		resCh <- copyRes{dir: "down", n: n, err: e}
	}()

	first := <-resCh
	var upN, downN int64
	var upErr, downErr error
	if first.dir == "up" {
		upN, upErr = first.n, first.err
		// Allow downlink to finish draining on clean client half-close
		if upErr == nil {
			select {
			case second := <-resCh:
				downN, downErr = second.n, second.err
			case <-time.After(3 * time.Second):
			}
		}
	} else {
		downN, downErr = first.n, first.err
	}
	if s.Verbose {
		log.Printf("[socks5] close %s:%d up=%dB down=%dB dur=%dms upErr=%v downErr=%v",
			host, port, upN, downN, time.Since(t0).Milliseconds(), upErr, downErr)
	}
}

func readAddress(r io.Reader, atyp byte) (string, uint16, error) {
	var host string
	switch atyp {
	case proto.AddrIPv4:
		ip := make([]byte, 4)
		if _, err := io.ReadFull(r, ip); err != nil {
			return "", 0, err
		}
		host = net.IP(ip).String()
	case 0x03: // SOCKS5 Domain
		lb := make([]byte, 1)
		if _, err := io.ReadFull(r, lb); err != nil {
			return "", 0, err
		}
		dom := make([]byte, lb[0])
		if _, err := io.ReadFull(r, dom); err != nil {
			return "", 0, err
		}
		host = string(dom)
	case 0x04: // SOCKS5 IPv6
		ip := make([]byte, 16)
		if _, err := io.ReadFull(r, ip); err != nil {
			return "", 0, err
		}
		host = net.IP(ip).String()
	default:
		return "", 0, errors.New("unsupported atyp")
	}

	pbuf := make([]byte, 2)
	if _, err := io.ReadFull(r, pbuf); err != nil {
		return "", 0, err
	}
	port := binary.BigEndian.Uint16(pbuf)
	if port == 0 {
		return "", 0, fmt.Errorf("invalid port 0")
	}
	return host, port, nil
}
