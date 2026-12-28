package socks5client

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// Dial connects to targetHost:targetPort through an upstream SOCKS5 proxy
// (e.g. Psiphon, Tor 127.0.0.1:9050, Proton/WireGuard local proxy, or a VPS SOCKS5).
func Dial(proxyAddr, targetHost string, targetPort uint16, initData []byte, timeout time.Duration) (net.Conn, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	conn, err := net.DialTimeout("tcp", proxyAddr, timeout)
	if err != nil {
		return nil, fmt.Errorf("upstream socks5 dial failed: %w", err)
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// 1. Greeting: VER=5, NMETHODS=1, METHOD=0 (No Auth)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(conn, greet); err != nil || greet[0] != 0x05 || greet[1] != 0x00 {
		_ = conn.Close()
		return nil, errors.New("upstream socks5 greeting rejected")
	}

	// 2. CONNECT request
	req := make([]byte, 0, 7+len(targetHost))
	req = append(req, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(targetHost); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(targetHost) == 0 || len(targetHost) > 255 {
			_ = conn.Close()
			return nil, errors.New("invalid target domain")
		}
		req = append(req, 0x03, byte(len(targetHost)))
		req = append(req, []byte(targetHost)...)
	}
	pbuf := make([]byte, 2)
	binary.BigEndian.PutUint16(pbuf, targetPort)
	req = append(req, pbuf...)

	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, err
	}

	// 3. Reply header
	rep := make([]byte, 4)
	if _, err := io.ReadFull(conn, rep); err != nil || rep[0] != 0x05 || rep[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("upstream socks5 connect failed (code=%d)", rep[1])
	}
	var skip int
	switch rep[3] {
	case 0x01:
		skip = 4 + 2
	case 0x04:
		skip = 16 + 2
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(conn, lb); err != nil {
			_ = conn.Close()
			return nil, err
		}
		skip = int(lb[0]) + 2
	default:
		_ = conn.Close()
		return nil, errors.New("upstream socks5 invalid atyp")
	}
	if _, err := io.CopyN(io.Discard, conn, int64(skip)); err != nil {
		_ = conn.Close()
		return nil, err
	}

	_ = conn.SetDeadline(time.Time{})

	if len(initData) > 0 {
		if _, err := conn.Write(initData); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	return conn, nil
}
