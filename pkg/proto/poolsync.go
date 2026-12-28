package proto

import (
	"crypto/hmac"
	"encoding/binary"
	"errors"
	"net"
)

// PoolEndpoint is a single Edge or Relay endpoint delivered via signed POOL_SYNC.
type PoolEndpoint struct {
	Host string
	Port uint16
}

// PoolSyncPacket is a signed in-tunnel endpoint update (SPEC Section 5, SubCmd 0x06).
type PoolSyncPacket struct {
	PoolVersion uint32
	Entries     []PoolEndpoint
}

// EncodePoolSync encodes and signs a POOL_SYNC payload with HMAC-SHA256 truncated to 16 bytes.
func EncodePoolSync(authKey []byte, poolVersion uint32, endpoints []PoolEndpoint) []byte {
	if len(endpoints) > 16 {
		endpoints = endpoints[:16]
	}
	body := make([]byte, 5, 5+len(endpoints)*24)
	binary.BigEndian.PutUint32(body[0:4], poolVersion)
	body[4] = byte(len(endpoints))

	for _, ep := range endpoints {
		port := ep.Port
		if port == 0 {
			port = 443
		}
		if ip := net.ParseIP(ep.Host); ip != nil && ip.To4() != nil {
			ip4 := ip.To4()
			body = append(body, AddrIPv4, ip4[0], ip4[1], ip4[2], ip4[3], byte(port>>8), byte(port))
		} else {
			dom := []byte(ep.Host)
			if len(dom) > 255 {
				dom = dom[:255]
			}
			body = append(body, AddrDomain, byte(len(dom)))
			body = append(body, dom...)
			body = append(body, byte(port>>8), byte(port))
		}
	}

	sig := ComputeHMAC16(authKey, body)
	return append(body, sig...)
}

// DecodePoolSync verifies the HMAC16 signature and decodes a POOL_SYNC payload.
func DecodePoolSync(authKey, raw []byte) (*PoolSyncPacket, error) {
	if len(raw) < 5+16 {
		return nil, errors.New("pool_sync payload too short")
	}
	body := raw[:len(raw)-16]
	sig := raw[len(raw)-16:]
	expected := ComputeHMAC16(authKey, body)
	if !hmac.Equal(sig, expected) {
		return nil, errors.New("pool_sync signature mismatch")
	}

	ver := binary.BigEndian.Uint32(body[0:4])
	count := int(body[4])
	entries := make([]PoolEndpoint, 0, count)
	off := 5
	for i := 0; i < count && off < len(body); i++ {
		atyp := body[off]
		off++
		switch atyp {
		case AddrIPv4:
			if off+6 > len(body) {
				return nil, errors.New("pool_sync truncated ipv4")
			}
			host := net.IP(body[off : off+4]).String()
			off += 4
			port := binary.BigEndian.Uint16(body[off : off+2])
			off += 2
			entries = append(entries, PoolEndpoint{Host: host, Port: port})
		case AddrDomain:
			if off >= len(body) {
				return nil, errors.New("pool_sync truncated domain len")
			}
			dlen := int(body[off])
			off++
			if off+dlen+2 > len(body) {
				return nil, errors.New("pool_sync truncated domain")
			}
			host := string(body[off : off+dlen])
			off += dlen
			port := binary.BigEndian.Uint16(body[off : off+2])
			off += 2
			entries = append(entries, PoolEndpoint{Host: host, Port: port})
		default:
			return nil, errors.New("pool_sync unsupported addr type")
		}
	}

	return &PoolSyncPacket{
		PoolVersion: ver,
		Entries:     entries,
	}, nil
}
