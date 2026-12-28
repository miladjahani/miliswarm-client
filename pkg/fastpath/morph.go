package fastpath

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"

	"github.com/gorilla/websocket"
)

// SendHeadMorphDecoy emits 1 lightweight decoy WebSocket TextMessage matching
// SPEC Section 6.3 (Profile 0: API Burst, Profile 1: Web Asset, Profile 2: Media Chunk)
// based on nonce[0] % 3. The Worker ignores string frames on Fast-Path, keeping
// bulk binary transfer at 0% framing overhead while breaking initial ML-DPI signatures.
func SendHeadMorphDecoy(ws *websocket.Conn, nonce []byte) error {
	if ws == nil || len(nonce) < 2 {
		return nil
	}
	var targetLen int
	switch nonce[0] % 3 {
	case 0: // Profile 0 (API Burst): 280..540 bytes
		targetLen = 280 + int(nonce[1])
	case 1: // Profile 1 (Web Asset): 700..1200 bytes
		targetLen = 700 + (int(nonce[1]) * 2)
	default: // Profile 2 (Media Chunk): 1100..1350 bytes
		targetLen = 1100 + int(nonce[1])
	}

	rawLen := (targetLen * 3) / 4
	if rawLen < 32 {
		rawLen = 32
	}
	noise := make([]byte, rawLen)
	_, _ = rand.Read(noise)
	payload := fmt.Sprintf(`{"t":"sync","p":%d,"d":"%s"}`, nonce[0]%3, base64.RawURLEncoding.EncodeToString(noise))
	return ws.WriteMessage(websocket.TextMessage, []byte(payload))
}
