package socks5

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/miladjahani/miliswarm-client/pkg/proto"
)

type DialStreamFunc func(host string, port uint16, initData []byte) (io.ReadWriteCloser, error)

// Server is a Mixed SOCKS5 + HTTP/HTTPS CONNECT local proxy listener.
// Windows 11 System Proxy (HTTP) and Telegram Desktop (SOCKS5) can share the same port.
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
	return s.Serve(ln)
}

func (s *Server) Serve(ln net.Listener) error {
	defer ln.Close()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.handleConn(conn)
	}
}

func (s *Server) handleConn(conn net.Conn) {
	defer conn.Close()

	br := bufio.NewReaderSize(conn, 8192)
	firstByte, err := br.Peek(1)
	if err != nil {
		return
	}

	if firstByte[0] == 0x05 {
		s.handleSOCKS5(conn, br)
		return
	}
	s.handleHTTP(conn, br)
}

func (s *Server) handleSOCKS5(conn net.Conn, br *bufio.Reader) {
	// 1. Greeting: VER(1) NMETHODS(1) METHODS(N)
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	// Reply NO AUTH (0x00)
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// 2. Request: VER(1) CMD(1) RSV(1) ATYP(1) DST.ADDR DST.PORT(2)
	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil || req[0] != 0x05 || req[1] != 0x01 {
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	host, port, err := readAddress(br, req[3])
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	// Reply success immediately so the local app sends its first packet (e.g. TLS ClientHello)
	// which we pack into the 0-RTT initial payload!
	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}

	initData := peekInitData(conn, br)
	s.bridge(conn, br, host, port, initData)
}

func (s *Server) handleHTTP(conn net.Conn, br *bufio.Reader) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}

	if req.Method == http.MethodConnect {
		host, port, err := parseHostPort(req.Host, 443)
		if err != nil {
			_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			return
		}
		if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
			return
		}
		initData := peekInitData(conn, br)
		s.bridge(conn, br, host, port, initData)
		return
	}

	// Plain HTTP proxy request (e.g. http://example.com/path)
	targetHost := req.Host
	if targetHost == "" && req.URL != nil {
		targetHost = req.URL.Host
	}
	host, port, err := parseHostPort(targetHost, 80)
	if err != nil {
		_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		return
	}

	req.RequestURI = ""
	req.URL.Scheme = ""
	req.URL.Host = ""
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")

	var buf bytes.Buffer
	if err := req.Write(&buf); err != nil {
		return
	}
	s.bridge(conn, br, host, port, buf.Bytes())
}

func peekInitData(conn net.Conn, br *bufio.Reader) []byte {
	buf := make([]byte, 4096)
	_ = conn.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	n, _ := br.Read(buf)
	_ = conn.SetReadDeadline(time.Time{})
	if n > 0 {
		return buf[:n]
	}
	return nil
}

func (s *Server) bridge(conn net.Conn, br *bufio.Reader, host string, port uint16, initData []byte) {
	t0 := time.Now()
	stream, err := s.DialStream(host, port, initData)
	if err != nil {
		log.Printf("[proxy] dial %s:%d failed: %v", host, port, err)
		return
	}
	defer stream.Close()
	dialMs := time.Since(t0).Milliseconds()
	if s.Verbose {
		log.Printf("[proxy] open %s:%d init=%dB rtt=%dms", host, port, len(initData), dialMs)
	}

	type copyRes struct {
		dir string
		n   int64
		err error
	}
	resCh := make(chan copyRes, 2)
	go func() {
		n, e := io.Copy(stream, br)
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
		log.Printf("[proxy] close %s:%d up=%dB down=%dB dur=%dms upErr=%v downErr=%v",
			host, port, upN, downN, time.Since(t0).Milliseconds(), upErr, downErr)
	}
}

func parseHostPort(raw string, defaultPort uint16) (string, uint16, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0, errors.New("empty host")
	}
	if h, pStr, err := net.SplitHostPort(raw); err == nil {
		p, err := strconv.Atoi(pStr)
		if err != nil || p < 1 || p > 65535 {
			return "", 0, fmt.Errorf("invalid port %q", pStr)
		}
		return h, uint16(p), nil
	}
	// No port specified
	h := strings.Trim(raw, "[]")
	return h, defaultPort, nil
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
