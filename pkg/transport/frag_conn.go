package transport

import (
	"crypto/rand"
	"math/big"
	"net"
	"sync/atomic"
	"time"
)

// FragmentConn splits the very first TCP write (TLS ClientHello) into small random chunks
// with micro-jitter to defeat stateless SNI/ClientHello DPI inspection.
type FragmentConn struct {
	net.Conn
	minChunk  int
	maxChunk  int
	minDelay  time.Duration
	maxDelay  time.Duration
	firstDone atomic.Bool
}

func NewFragmentConn(c net.Conn, minChunk, maxChunk int, minDelay, maxDelay time.Duration) *FragmentConn {
	if minChunk <= 0 {
		minChunk = 20
	}
	if maxChunk < minChunk {
		maxChunk = minChunk
	}
	return &FragmentConn{
		Conn:     c,
		minChunk: minChunk,
		maxChunk: maxChunk,
		minDelay: minDelay,
		maxDelay: maxDelay,
	}
}

func randBetween(lo, hi int) int {
	if hi <= lo {
		return lo
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(hi-lo+1)))
	if err != nil {
		return lo
	}
	return lo + int(n.Int64())
}

func (f *FragmentConn) Write(p []byte) (int, error) {
	if f.firstDone.Swap(true) || len(p) <= f.minChunk {
		return f.Conn.Write(p)
	}

	written := 0
	for written < len(p) {
		size := randBetween(f.minChunk, f.maxChunk)
		if written+size > len(p) {
			size = len(p) - written
		}
		n, err := f.Conn.Write(p[written : written+size])
		written += n
		if err != nil {
			return written, err
		}
		if written < len(p) && f.maxDelay > 0 {
			d := time.Duration(randBetween(int(f.minDelay), int(f.maxDelay)))
			if d > 0 {
				time.Sleep(d)
			}
		}
	}
	return written, nil
}
