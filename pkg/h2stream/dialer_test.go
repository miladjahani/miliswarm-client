package h2stream

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/miladjahani/miliswarm-client/pkg/fastpath"
	"github.com/miladjahani/miliswarm-client/pkg/proto"
	"github.com/miladjahani/miliswarm-client/pkg/transport"
)

func TestXHTTPStreamOneFullDuplex(t *testing.T) {
	uuidBytes, err := proto.ParseUUID("550e8400-e29b-41d4-a716-446655440000")
	if err != nil {
		t.Fatalf("ParseUUID: %v", err)
	}
	masterSecret := proto.DeriveMasterSecret(uuidBytes)

	// Spin up an in-process HTTP/2 TLS test server mimicking MiLi-Panel / miliswarm-worker XHTTP stream-one.
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/xhttp/") {
			http.Error(w, "path", http.StatusNotFound)
			return
		}
		if r.Header.Get("Content-Type") != "application/grpc" {
			http.Error(w, "ctype", http.StatusBadRequest)
			return
		}
		if r.Header.Get("X-Client-Token") != "" {
			http.Error(w, "unexpected legacy header", http.StatusBadRequest)
			return
		}
		if len(r.Header.Get("X-Padding")) < 100 {
			http.Error(w, "missing x-padding", http.StatusBadRequest)
			return
		}

		// Read 4-byte Swarm XHTTP in-body header: [0x4D, 0x53, lenHi, lenLo]
		var hdr [4]byte
		if _, err := io.ReadFull(r.Body, hdr[:]); err != nil {
			http.Error(w, "hdr", http.StatusBadRequest)
			return
		}
		if hdr[0] != SwarmXHTTPMagic[0] || hdr[1] != SwarmXHTTPMagic[1] {
			http.Error(w, "magic", http.StatusBadRequest)
			return
		}
		pktLen := int(binary.BigEndian.Uint16(hdr[2:4]))
		pkt := make([]byte, pktLen)
		if _, err := io.ReadFull(r.Body, pkt); err != nil {
			http.Error(w, "pkt", http.StatusBadRequest)
			return
		}

		nonce := pkt[0:16]
		authTag := pkt[16:32]
		wNow := uint64(time.Now().Unix()) / 30
		var keys *proto.SessionKeys
		var matched bool
		for _, tw := range []uint64{wNow, wNow - 1, wNow + 1} {
			k, err := proto.DeriveSessionKeys(masterSecret, nonce, tw)
			if err != nil {
				continue
			}
			macIn := make([]byte, 25)
			copy(macIn[0:16], nonce)
			binary.BigEndian.PutUint64(macIn[16:24], tw)
			macIn[24] = fastpath.FastPathTag
			if hmac.Equal(authTag, proto.ComputeHMAC16(k.AuthKey, macIn)) {
				keys = k
				matched = true
				break
			}
		}
		if !matched {
			http.Error(w, "auth", http.StatusUnauthorized)
			return
		}

		c2sMask, _ := proto.NewCTRMaskStream(keys.C2SMaskKey, keys.C2SMaskIV)
		s2cMask, _ := proto.NewCTRMaskStream(keys.S2CMaskKey, keys.S2CMaskIV)
		body := make([]byte, len(pkt)-32)
		copy(body, pkt[32:])
		c2sMask.XORInPlace(body)
		// Parse routeHint(1) + addrType(1) + domLen(1) + dom + port(2) + hintLen(1) + hint + initData
		domLen := int(body[2])
		off := 3 + domLen + 2
		hintLen := int(body[off])
		initData := body[off+1+hintLen:]

		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Accel-Buffering", "no")
		w.WriteHeader(http.StatusOK)

		flusher := w.(http.Flusher)
		ack := fastpath.ComputeExpectedAck(keys.AuthKey, nonce)
		_, _ = w.Write(ack)

		// Echo initData (masked with s2c head mask)
		s2cRem := proto.FirstDataMaskBytes
		c2sRem := proto.FirstDataMaskBytes
		writeMasked := func(b []byte) {
			out := make([]byte, len(b))
			copy(out, b)
			if s2cRem > 0 {
				m := s2cRem
				if len(out) < m {
					m = len(out)
				}
				s2cMask.XORInPlace(out[:m])
				s2cRem -= m
			}
			_, _ = w.Write(out)
			flusher.Flush()
		}
		if len(initData) > 0 {
			writeMasked(initData)
		}

		buf := make([]byte, 4096)
		for {
			n, err := r.Body.Read(buf)
			if n > 0 {
				chunk := buf[:n]
				if c2sRem > 0 {
					m := c2sRem
					if len(chunk) < m {
						m = len(chunk)
					}
					c2sMask.XORInPlace(chunk[:m])
					c2sRem -= m
				}
				writeMasked(chunk)
			}
			if err != nil {
				break
			}
		}
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	cfg := transport.DialConfig{
		Host:     strings.TrimPrefix(srv.URL, "https://"),
		Path:     "/xhttp/550e8400",
		XPadding: "100-200",
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	initPayload := []byte("HELLO-0RTT-XHTTP")
	conn, statusCode, err := dialWithRoundTripper(ctx, srv.Client().Transport, cfg, masterSecret, "example.com", 443, proto.RouteAuto, "1.2.3.4:443", initPayload)
	if err != nil {
		t.Fatalf("dialWithRoundTripper failed (status=%d): %v", statusCode, err)
	}
	defer conn.Close()

	// Verify 0-RTT echoed initPayload
	gotInit := make([]byte, len(initPayload))
	if _, err := io.ReadFull(conn, gotInit); err != nil {
		t.Fatalf("read init echo: %v", err)
	}
	if !bytes.Equal(gotInit, initPayload) {
		t.Fatalf("init echo mismatch: got %q want %q", gotInit, initPayload)
	}

	// Verify full-duplex streaming beyond 64-byte head mask
	streamPayload := bytes.Repeat([]byte("MILI-SWARM-XHTTP-STREAM-"), 8)
	if _, err := conn.Write(streamPayload); err != nil {
		t.Fatalf("write stream payload: %v", err)
	}
	gotStream := make([]byte, len(streamPayload))
	if _, err := io.ReadFull(conn, gotStream); err != nil {
		t.Fatalf("read stream echo: %v", err)
	}
	if !bytes.Equal(gotStream, streamPayload) {
		t.Fatalf("stream echo mismatch")
	}
}
