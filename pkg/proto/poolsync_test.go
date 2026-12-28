package proto

import (
	"encoding/hex"
	"testing"
)

func TestPoolSyncCrossLanguageVectorParity(t *testing.T) {
	uuidBytes, err := ParseUUID("550e8400-e29b-41d4-a716-446655440000")
	if err != nil {
		t.Fatalf("ParseUUID: %v", err)
	}
	master := DeriveMasterSecret(uuidBytes)
	nonce, _ := hex.DecodeString("00112233445566778899aabbccddeeff")
	keys, err := DeriveSessionKeys(master, nonce, 58900000)
	if err != nil {
		t.Fatalf("DeriveSessionKeys: %v", err)
	}

	endpoints := []PoolEndpoint{
		{Host: "45.67.202.173", Port: 443},
		{Host: "edge.example.com", Port: 8443},
	}
	pkt := EncodePoolSync(keys.AuthKey, 42, endpoints)
	wantHex := "0000002a02012d43caad01bb0210656467652e6578616d706c652e636f6d20fb22b102dea361b4846760c5b54362e78f"
	if got := hex.EncodeToString(pkt); got != wantHex {
		t.Fatalf("POOL_SYNC vector mismatch:\ngot:  %s\nwant: %s", got, wantHex)
	}

	decoded, err := DecodePoolSync(keys.AuthKey, pkt)
	if err != nil {
		t.Fatalf("DecodePoolSync failed: %v", err)
	}
	if decoded.PoolVersion != 42 || len(decoded.Entries) != 2 {
		t.Fatalf("unexpected decoded packet: %+v", decoded)
	}
	if decoded.Entries[0].Host != "45.67.202.173" || decoded.Entries[0].Port != 443 {
		t.Fatalf("entry 0 mismatch: %+v", decoded.Entries[0])
	}
	if decoded.Entries[1].Host != "edge.example.com" || decoded.Entries[1].Port != 8443 {
		t.Fatalf("entry 1 mismatch: %+v", decoded.Entries[1])
	}

	// Tamper 1 byte -> must fail verification
	bad := append([]byte(nil), pkt...)
	bad[0] ^= 0x01
	if _, err := DecodePoolSync(keys.AuthKey, bad); err == nil {
		t.Fatal("expected tamper error, got nil")
	}
}
