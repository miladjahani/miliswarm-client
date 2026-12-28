package proto

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

func TestCrossLanguageVectorParityWithWorker(t *testing.T) {
	uuidBytes, err := ParseUUID("550e8400-e29b-41d4-a716-446655440000")
	if err != nil {
		t.Fatalf("ParseUUID failed: %v", err)
	}
	nonce, _ := hex.DecodeString("00112233445566778899aabbccddeeff")
	const timeWindow uint64 = 58900000

	master := DeriveMasterSecret(uuidBytes)
	wantMaster := "7058cc60b946ff68cf0dc38a3bfebbf9400afb54ae9b5b6fc680736709477bf7"
	if got := hex.EncodeToString(master); got != wantMaster {
		t.Fatalf("MasterSecret mismatch: got %s want %s", got, wantMaster)
	}

	keys, err := DeriveSessionKeys(master, nonce, timeWindow)
	if err != nil {
		t.Fatalf("DeriveSessionKeys failed: %v", err)
	}
	wantAuthKey := "1c9d1baa30181dd487d57231367829aed16908699011e89545d7f1ad6c9c509d"
	if got := hex.EncodeToString(keys.AuthKey); got != wantAuthKey {
		t.Fatalf("AuthKey mismatch: got %s want %s", got, wantAuthKey)
	}

	macInput := make([]byte, 26)
	copy(macInput[0:16], nonce)
	binary.BigEndian.PutUint64(macInput[16:24], timeWindow)
	macInput[24] = CarrierModeWSBinary
	macInput[25] = CapsZeroRTT
	authTag := ComputeHMAC16(keys.AuthKey, macInput)
	wantAuthTag := "b194137cbd12364241fbb5ee61e77eea"
	if got := hex.EncodeToString(authTag); got != wantAuthTag {
		t.Fatalf("AuthTag mismatch: got %s want %s", got, wantAuthTag)
	}

	mask, err := NewCTRMaskStream(keys.C2SMaskKey, keys.C2SMaskIV)
	if err != nil {
		t.Fatalf("NewCTRMaskStream failed: %v", err)
	}
	sample := make([]byte, 16)
	mask.XORInPlace(sample)
	wantKeystream := "8ee1d4d4c89f0c3fffd720f2aba3853a"
	if got := hex.EncodeToString(sample); got != wantKeystream {
		t.Fatalf("C2S Keystream mismatch: got %s want %s", got, wantKeystream)
	}
}

func TestFrameRoundTrip(t *testing.T) {
	uuidBytes, _ := ParseUUID("550e8400-e29b-41d4-a716-446655440000")
	master := DeriveMasterSecret(uuidBytes)
	nonce, _ := hex.DecodeString("00112233445566778899aabbccddeeff")
	keys, _ := DeriveSessionKeys(master, nonce, 58900000)

	txMask, _ := NewCTRMaskStream(keys.C2SMaskKey, keys.C2SMaskIV)
	rxMask, _ := NewCTRMaskStream(keys.C2SMaskKey, keys.C2SMaskIV)
	txFirst := make(map[uint16]bool)
	dec := NewFrameDecoder(rxMask)

	openPayload, err := EncodeOpenPayload(ProtoTCP, RouteAuto, "example.com", 443, []byte("hello-0rtt"))
	if err != nil {
		t.Fatalf("EncodeOpenPayload: %v", err)
	}
	b1, err := EncodeFrame(txMask, txFirst, Frame{StreamID: 1, Cmd: CmdOpen, Payload: openPayload})
	if err != nil {
		t.Fatalf("EncodeFrame OPEN: %v", err)
	}

	d1 := make([]byte, 128)
	for i := range d1 {
		d1[i] = byte(i)
	}
	b2, err := EncodeFrame(txMask, txFirst, Frame{StreamID: 1, Cmd: CmdData, Payload: d1})
	if err != nil {
		t.Fatalf("EncodeFrame DATA: %v", err)
	}

	wire := append(b1, b2...)
	dec.Push(wire[:11])
	dec.Push(wire[11:])

	f1, err := dec.NextFrame()
	if err != nil || f1 == nil || f1.Cmd != CmdOpen || !bytes.Equal(f1.Payload, openPayload) {
		t.Fatalf("Decode OPEN failed: %+v err=%v", f1, err)
	}
	f2, err := dec.NextFrame()
	if err != nil || f2 == nil || f2.Cmd != CmdData || !bytes.Equal(f2.Payload, d1) {
		t.Fatalf("Decode DATA failed: %+v err=%v", f2, err)
	}
}
