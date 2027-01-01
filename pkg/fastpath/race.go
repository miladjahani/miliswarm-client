package fastpath

import (
	"context"
	"io"
	"reflect"
	"time"
)

// isNonNilConn safely detects typed-nil interface values (e.g. (*Conn)(nil) wrapped in io.ReadWriteCloser)
// so a failed dialer returning (nil, err) never triggers a nil-pointer dereference on Close().
func isNonNilConn(c io.ReadWriteCloser) bool {
	if c == nil {
		return false
	}
	v := reflect.ValueOf(c)
	switch v.Kind() {
	case reflect.Ptr, reflect.Interface, reflect.Slice, reflect.Map, reflect.Func, reflect.Chan:
		return !v.IsNil()
	default:
		return true
	}
}

// IsIdempotentInit reports whether initData is safe to speculatively replay on a second Edge IP
// (empty payload or a TLS ClientHello record 0x16 0x03).
func IsIdempotentInit(initData []byte) bool {
	if len(initData) == 0 {
		return true
	}
	return len(initData) >= 2 && initData[0] == 0x16 && initData[1] == 0x03
}

// RaceDialFn dials a single candidate index and returns an io.ReadWriteCloser.
type RaceDialFn func(ctx context.Context, candidateIdx int) (io.ReadWriteCloser, error)

// DialWithRace implements Client-to-Edge Speculative Racing (SPEC Section 6.2):
// fires candidate 0 immediately; if it fails or does not complete within hedgeDelay,
// fires candidate 1 in parallel. The first successful connection wins and the loser is canceled.
func DialWithRace(parentCtx context.Context, count int, hedgeDelay time.Duration, allowRace bool, dialFn RaceDialFn) (io.ReadWriteCloser, int, error) {
	if count <= 1 || !allowRace || hedgeDelay <= 0 {
		c, err := dialFn(parentCtx, 0)
		if err != nil || !isNonNilConn(c) {
			return nil, 0, err
		}
		return c, 0, nil
	}

	type result struct {
		idx  int
		conn io.ReadWriteCloser
		err  error
	}

	ctx0, cancel0 := context.WithCancel(parentCtx)
	defer cancel0()
	ctx1, cancel1 := context.WithCancel(parentCtx)
	defer cancel1()
	resCh := make(chan result, 2)

	go func() {
		c, err := dialFn(ctx0, 0)
		if err != nil || !isNonNilConn(c) {
			c = nil
		}
		resCh <- result{idx: 0, conn: c, err: err}
	}()

	launchedSecond := false
	launchSecond := func() {
		if launchedSecond {
			return
		}
		launchedSecond = true
		go func() {
			c, err := dialFn(ctx1, 1)
			if err != nil || !isNonNilConn(c) {
				c = nil
			}
			resCh <- result{idx: 1, conn: c, err: err}
		}()
	}

	timer := time.NewTimer(hedgeDelay)
	defer timer.Stop()

	var firstErr error
	pending := 1

	for pending > 0 {
		select {
		case r := <-resCh:
			pending--
			if r.err == nil && isNonNilConn(r.conn) {
				// Winner! Cancel loser and drain its goroutine cleanly in background
				if r.idx == 0 {
					cancel1()
				} else {
					cancel0()
				}
				if pending > 0 {
					go func() {
						loser := <-resCh
						if loser.err == nil && isNonNilConn(loser.conn) {
							_ = loser.conn.Close()
						}
					}()
				}
				return r.conn, r.idx, nil
			}
			firstErr = r.err
			if !launchedSecond {
				launchSecond()
				pending++
			}
		case <-timer.C:
			if !launchedSecond {
				launchSecond()
				pending++
			}
		case <-parentCtx.Done():
			cancel0()
			cancel1()
			return nil, -1, parentCtx.Err()
		}
	}

	cancel0()
	cancel1()
	return nil, -1, firstErr
}
