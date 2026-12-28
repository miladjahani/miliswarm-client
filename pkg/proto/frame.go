package proto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
)

const (
	CmdOpen         = byte(0x01)
	CmdData         = byte(0x02)
	CmdWindowUpdate = byte(0x03)
	CmdFin          = byte(0x04)
	CmdRst          = byte(0x05)
	CmdCtrl         = byte(0x06)
	CmdMorph        = byte(0x07)

	FlagPadded   = byte(0x01)
	FlagFullMask = byte(0x02)
	FlagUrgent   = byte(0x04)

	ProtoTCP = byte(0x01)
	ProtoUDP = byte(0x02)

	RouteAuto        = byte(0x00)
	RouteForceDirect = byte(0x01)
	RouteForceProxy  = byte(0x02)
	RouteLowLatency  = byte(0x04)

	AddrIPv4   = byte(0x01)
	AddrDomain = byte(0x02)
	AddrIPv6   = byte(0x03)

	CtrlPing      = byte(0x01)
	CtrlPong      = byte(0x02)
	CtrlDrainNow  = byte(0x03)
	CtrlProxyHint = byte(0x04)
	CtrlTelemetry = byte(0x05)
	CtrlPoolSync  = byte(0x06)
)

type Frame struct {
	StreamID uint16
	Cmd      byte
	Flags    byte
	Payload  []byte
}

func EncodeFrame(mask *CTRMaskStream, firstData map[uint16]bool, f Frame) ([]byte, error) {
	if len(f.Payload) > MaxPayloadLen {
		return nil, fmt.Errorf("payload too large: %d", len(f.Payload))
	}
	out := make([]byte, 6+len(f.Payload))
	binary.BigEndian.PutUint16(out[0:2], f.StreamID)
	out[2] = f.Cmd
	out[3] = f.Flags
	binary.BigEndian.PutUint16(out[4:6], uint16(len(f.Payload)))
	copy(out[6:], f.Payload)

	// Mask 6-byte header
	mask.XORInPlace(out[0:6])

	// Mask payload per CPU-optimal policy
	if len(f.Payload) > 0 {
		switch {
		case f.Cmd == CmdOpen || f.Cmd == CmdCtrl || f.Cmd == CmdWindowUpdate || f.Cmd == CmdRst || (f.Flags&FlagFullMask) != 0:
			mask.XORInPlace(out[6:])
		case f.Cmd == CmdData && !firstData[f.StreamID]:
			firstData[f.StreamID] = true
			n := FirstDataMaskBytes
			if len(f.Payload) < n {
				n = len(f.Payload)
			}
			mask.XORInPlace(out[6 : 6+n])
		}
	}
	return out, nil
}

type FrameDecoder struct {
	mask      *CTRMaskStream
	firstData map[uint16]bool
	buf       []byte
	hasHdr    bool
	curHdr    Frame
	curLen    int
}

func NewFrameDecoder(mask *CTRMaskStream) *FrameDecoder {
	return &FrameDecoder{
		mask:      mask,
		firstData: make(map[uint16]bool),
	}
}

func (d *FrameDecoder) Push(chunk []byte) {
	if len(chunk) > 0 {
		d.buf = append(d.buf, chunk...)
	}
}

func (d *FrameDecoder) NextFrame() (*Frame, error) {
	if !d.hasHdr {
		if len(d.buf) < 6 {
			return nil, nil
		}
		hdr := make([]byte, 6)
		copy(hdr, d.buf[:6])
		d.mask.XORInPlace(hdr)
		plen := int(binary.BigEndian.Uint16(hdr[4:6]))
		if plen > MaxPayloadLen {
			return nil, fmt.Errorf("invalid frame payloadLen: %d", plen)
		}
		d.curHdr = Frame{
			StreamID: binary.BigEndian.Uint16(hdr[0:2]),
			Cmd:      hdr[2],
			Flags:    hdr[3],
		}
		d.curLen = plen
		d.hasHdr = true
		d.buf = d.buf[6:]
	}

	if len(d.buf) < d.curLen {
		return nil, nil
	}

	payload := make([]byte, d.curLen)
	copy(payload, d.buf[:d.curLen])
	d.buf = d.buf[d.curLen:]
	f := d.curHdr
	d.hasHdr = false

	if len(payload) > 0 {
		switch {
		case f.Cmd == CmdOpen || f.Cmd == CmdCtrl || f.Cmd == CmdWindowUpdate || f.Cmd == CmdRst || (f.Flags&FlagFullMask) != 0:
			d.mask.XORInPlace(payload)
		case f.Cmd == CmdData && !d.firstData[f.StreamID]:
			d.firstData[f.StreamID] = true
			n := FirstDataMaskBytes
			if len(payload) < n {
				n = len(payload)
			}
			d.mask.XORInPlace(payload[:n])
		}

		if f.Cmd == CmdData && (f.Flags&FlagPadded) != 0 {
			padLen := int(payload[len(payload)-1])
			if padLen+1 > len(payload) {
				return nil, errors.New("invalid DATA padding length")
			}
			payload = payload[:len(payload)-1-padLen]
		}
	}

	f.Payload = payload
	return &f, nil
}

func EncodeOpenPayload(protoType, routeHint byte, host string, port uint16, initData []byte) ([]byte, error) {
	var addrBuf []byte
	var addrType byte

	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			addrType = AddrIPv4
			addrBuf = ip4
		} else {
			addrType = AddrIPv6
			addrBuf = ip.To16()
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, errors.New("invalid domain length")
		}
		addrType = AddrDomain
		addrBuf = append([]byte{byte(len(host))}, []byte(host)...)
	}

	totalLen := 3 + len(addrBuf) + 2 + len(initData)
	if totalLen > MaxPayloadLen {
		initData = initData[:MaxPayloadLen-(3+len(addrBuf)+2)]
		totalLen = 3 + len(addrBuf) + 2 + len(initData)
	}

	out := make([]byte, totalLen)
	out[0] = protoType
	out[1] = routeHint
	out[2] = addrType
	off := 3
	copy(out[off:], addrBuf)
	off += len(addrBuf)
	binary.BigEndian.PutUint16(out[off:off+2], port)
	off += 2
	copy(out[off:], initData)
	return out, nil
}

func EncodeProxyHint(endpoints []string) []byte {
	var entries []byte
	count := byte(0)
	for _, ep := range endpoints {
		if count >= 3 {
			break
		}
		host, portStr, err := net.SplitHostPort(ep)
		if err != nil {
			host = ep
			portStr = "443"
		}
		var port uint16 = 443
		if p, err := net.LookupPort("tcp", portStr); err == nil && p > 0 && p <= 65535 {
			port = uint16(p)
		}
		if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
			entries = append(entries, AddrIPv4)
			entries = append(entries, ip.To4()...)
		} else if len(host) > 0 && len(host) <= 255 {
			entries = append(entries, AddrDomain, byte(len(host)))
			entries = append(entries, []byte(host)...)
		} else {
			continue
		}
		pbuf := make([]byte, 2)
		binary.BigEndian.PutUint16(pbuf, port)
		entries = append(entries, pbuf...)
		count++
	}
	out := make([]byte, 2+len(entries))
	out[0] = CtrlProxyHint
	out[1] = count
	copy(out[2:], entries)
	return out
}
