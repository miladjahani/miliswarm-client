package proto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/hkdf"
)

const (
	ProtocolLabel        = "mili-swarm-v1"
	HKDFInfo             = "msw1-session"
	MaxPayloadLen        = 32768
	MaxProloguePad       = 512
	InitialStreamWindow  = 1048576 // 1 MiB (BDP fix for high-RTT uploads)
	WindowUpdateThresh   = 262144 // 256 KiB (25% refill)
	MaxCarrierWindow     = 4194304
	FirstDataMaskBytes   = 64
	CarrierModeWSBinary  = byte(0x01)
	CarrierModeH2Split   = byte(0x02)
	CapsZeroRTT          = byte(0x01)
	CapsMorphHead        = byte(0x02)
	CapsPoolSync         = byte(0x04)
	CapsStateful         = byte(0x08)
)

type SessionKeys struct {
	AuthKey    []byte // 32B
	C2SMaskKey []byte // 16B
	C2SMaskIV  []byte // 16B
	S2CMaskKey []byte // 16B
	S2CMaskIV  []byte // 16B
}

func ParseUUID(uuidStr string) ([]byte, error) {
	cleaned := strings.ToLower(strings.TrimSpace(strings.ReplaceAll(uuidStr, "-", "")))
	if len(cleaned) != 32 {
		return nil, errors.New("invalid UUID length")
	}
	b, err := hex.DecodeString(cleaned)
	if err != nil || len(b) != 16 {
		return nil, errors.New("invalid UUID hex")
	}
	return b, nil
}

func DeriveMasterSecret(uuidBytes []byte) []byte {
	h := sha256.New()
	h.Write(uuidBytes)
	h.Write([]byte(ProtocolLabel))
	return h.Sum(nil)
}

func DeriveSessionKeys(masterSecret, nonce16 []byte, timeWindow uint64) (*SessionKeys, error) {
	if len(nonce16) != 16 {
		return nil, errors.New("nonce must be 16 bytes")
	}
	salt := make([]byte, 24)
	copy(salt[0:16], nonce16)
	binary.BigEndian.PutUint64(salt[16:24], timeWindow)

	r := hkdf.New(sha256.New, masterSecret, salt, []byte(HKDFInfo))
	km := make([]byte, 96)
	if _, err := io.ReadFull(r, km); err != nil {
		return nil, err
	}
	return &SessionKeys{
		AuthKey:    km[0:32],
		C2SMaskKey: km[32:48],
		C2SMaskIV:  km[48:64],
		S2CMaskKey: km[64:80],
		S2CMaskIV:  km[80:96],
	}, nil
}

func ComputeHMAC16(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)[:16]
}

type CTRMaskStream struct {
	stream cipher.Stream
}

func NewCTRMaskStream(key, iv []byte) (*CTRMaskStream, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return &CTRMaskStream{
		stream: cipher.NewCTR(block, iv),
	}, nil
}

func (m *CTRMaskStream) XORInPlace(b []byte) {
	if len(b) == 0 {
		return
	}
	m.stream.XORKeyStream(b, b)
}

func EncodeNonceBase64URL(nonce16 []byte) string {
	return base64.RawURLEncoding.EncodeToString(nonce16)
}

// BuildStegoRequestMeta returns a rotating benign web path + optional Cookie header carrying the 16-byte nonce.
func BuildStegoRequestMeta(nonce16 []byte) (path string, cookie string) {
	encoded := EncodeNonceBase64URL(nonce16)
	switch nonce16[0] % 3 {
	case 0:
		return fmt.Sprintf("/assets/chunks/%s.js", encoded), ""
	case 1:
		return fmt.Sprintf("/cdn/bundle.mjs?v=%s", encoded), ""
	default:
		return "/api/v2/stream", fmt.Sprintf("_msid=%s", encoded)
	}
}

func BuildClientPrologue(keys *SessionKeys, c2sMask *CTRMaskStream, nonce16 []byte, timeWindow uint64, mode, caps byte, padLen uint16) ([]byte, error) {
	if padLen > MaxProloguePad {
		return nil, errors.New("prologue padding exceeds maximum")
	}
	macInput := make([]byte, 26)
	copy(macInput[0:16], nonce16)
	binary.BigEndian.PutUint64(macInput[16:24], timeWindow)
	macInput[24] = mode
	macInput[25] = caps
	authTag := ComputeHMAC16(keys.AuthKey, macInput)

	meta := []byte{mode, caps, byte(padLen >> 8), byte(padLen)}
	c2sMask.XORInPlace(meta)

	out := make([]byte, 20+int(padLen))
	copy(out[0:16], authTag)
	copy(out[16:20], meta)
	if padLen > 0 {
		if _, err := rand.Read(out[20:]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func VerifyServerPrologue(keys *SessionKeys, s2cMask *CTRMaskStream, nonce16, buf []byte) (serverCaps byte, softTTLSec byte, err error) {
	if len(buf) < 18 {
		return 0, 0, errors.New("server prologue too short")
	}
	ackInput := make([]byte, 3+16)
	copy(ackInput[0:3], []byte("ack"))
	copy(ackInput[3:19], nonce16)
	expected := ComputeHMAC16(keys.AuthKey, ackInput)
	if !hmac.Equal(buf[0:16], expected) {
		return 0, 0, errors.New("invalid server ack tag")
	}
	meta := []byte{buf[16], buf[17]}
	s2cMask.XORInPlace(meta)
	return meta[0], meta[1], nil
}
