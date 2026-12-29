package fastpath

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"
)

type mockConn struct {
	id     int
	closed atomic.Bool
}

func (m *mockConn) Read(p []byte) (int, error)  { return 0, io.EOF }
func (m *mockConn) Write(p []byte) (int, error) { return len(p), nil }
func (m *mockConn) Close() error {
	m.closed.Store(true)
	return nil
}

func TestDialWithRaceSecondaryWinsSlowPrimary(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	c0 := &mockConn{id: 0}
	c1 := &mockConn{id: 1}

	conn, idx, err := DialWithRace(ctx, 2, 40*time.Millisecond, true, func(dctx context.Context, candidateIdx int) (io.ReadWriteCloser, error) {
		if candidateIdx == 0 {
			select {
			case <-time.After(300 * time.Millisecond):
				return c0, nil
			case <-dctx.Done():
				return nil, dctx.Err()
			}
		}
		time.Sleep(15 * time.Millisecond)
		return c1, nil
	})
	if err != nil {
		t.Fatalf("unexpected race error: %v", err)
	}
	if idx != 1 || conn != c1 {
		t.Fatalf("expected secondary (idx=1) to win, got idx=%d", idx)
	}
}

func TestDialWithRaceImmediateFailover(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	c1 := &mockConn{id: 1}
	conn, idx, err := DialWithRace(ctx, 2, 500*time.Millisecond, true, func(dctx context.Context, candidateIdx int) (io.ReadWriteCloser, error) {
		if candidateIdx == 0 {
			return nil, errors.New("edge 0 reset")
		}
		return c1, nil
	})
	if err != nil || idx != 1 || conn != c1 {
		t.Fatalf("expected immediate failover to idx=1, got idx=%d err=%v", idx, err)
	}
}

func TestIsIdempotentInit(t *testing.T) {
	if !IsIdempotentInit(nil) {
		t.Fatal("empty init should be idempotent")
	}
	if !IsIdempotentInit([]byte{0x16, 0x03, 0x01, 0x00}) {
		t.Fatal("TLS ClientHello should be idempotent")
	}
	if IsIdempotentInit([]byte("POST /charge HTTP/1.1")) {
		t.Fatal("plain HTTP POST must not be marked idempotent")
	}
}

func TestDialWithRaceTypedNilLoserNoPanic(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	dial := func(dctx context.Context, idx int) (io.ReadWriteCloser, error) {
		if idx == 0 {
			// Slow candidate that fails with a typed-nil (*Conn)(nil) after candidate 1 wins
			<-dctx.Done()
			var nilConn *Conn
			return nilConn, dctx.Err()
		}
		// Fast winner
		return &nopRWC{}, nil
	}

	c, winner, err := DialWithRace(ctx, 2, 20*time.Millisecond, true, dial)
	if err != nil {
		t.Fatalf("expected winner, got err=%v", err)
	}
	if winner != 1 || c == nil {
		t.Fatalf("expected winner=1 with non-nil conn, got winner=%d conn=%v", winner, c)
	}
	// Allow background loser drain goroutine to run and verify no panic occurs
	time.Sleep(50 * time.Millisecond)
	_ = c.Close()
}

type nopRWC struct{}

func (*nopRWC) Read(p []byte) (int, error)  { return 0, io.EOF }
func (*nopRWC) Write(p []byte) (int, error) { return len(p), nil }
func (*nopRWC) Close() error                { return nil }
