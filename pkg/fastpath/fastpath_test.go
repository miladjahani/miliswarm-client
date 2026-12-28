package fastpath

import (
	"encoding/hex"
	"testing"

	"github.com/miladjahani/miliswarm-client/pkg/proto"
)

func TestFastPathCrossLanguageVectorParity(t *testing.T) {
	uuidBytes, _ := proto.ParseUUID("550e8400-e29b-41d4-a716-446655440000")
	master := proto.DeriveMasterSecret(uuidBytes)
	nonce, _ := hex.DecodeString("00112233445566778899aabbccddeeff")
	const w uint64 = 58900000

	pkt, keys, _, _, err := BuildEarlyDataPacket(
		master, nonce, w, proto.RouteAuto, "ifconfig.me", 443, "1.2.3.4:443", []byte("GET / HTTP/1.1"),
	)
	if err != nil {
		t.Fatalf("BuildEarlyDataPacket failed: %v", err)
	}

	wantTag := "8a651501fada0b5cc38a57cf6f5a68fa"
	if got := hex.EncodeToString(pkt[16:32]); got != wantTag {
		t.Fatalf("FastPath AuthTag mismatch: got %s want %s", got, wantTag)
	}

	ack := ComputeExpectedAck(keys.AuthKey, nonce)
	wantAck := "1bde1e7563010144cb84e954c1800803"
	if got := hex.EncodeToString(ack); got != wantAck {
		t.Fatalf("FastPath ServerAck mismatch: got %s want %s", got, wantAck)
	}
}
