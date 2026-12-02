// body.go — bounded HTTP body drain and read helpers shared across
// apps (keep-alive connection reuse without unbounded memory/stream
// stalls).
package httpx

import (
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
)

// ErrBodyTooLarge is returned by ReadAllBounded when a stream exceeds maxBytes.
var ErrBodyTooLarge = errors.New("body exceeds max size")

// DrainAndClose reads and discards up to maxBytes from rc before
// closing it so HTTP keep-alive connections can be reused without
// letting an endless peer stream stall the caller. Nil-safe.
func DrainAndClose(rc io.ReadCloser, maxBytes int64) {
	if rc == nil {
		return
	}
	if maxBytes > 0 {
		_, _ = io.Copy(io.Discard, io.LimitReader(rc, maxBytes))
	}
	_ = rc.Close()
}

// maxNoProgressReads bounds consecutive (0, nil) reads before a
// reader is rejected with io.ErrNoProgress (guards against spinning).
const maxNoProgressReads = 16

type noProgressReader struct {
	r         io.Reader
	zeroReads int
}

func (n *noProgressReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	nr, err := n.r.Read(p)
	if nr == 0 && err == nil {
		n.zeroReads++
		if n.zeroReads >= maxNoProgressReads {
			return 0, io.ErrNoProgress
		}
		return 0, nil
	}
	n.zeroReads = 0
	return nr, err
}

// ReadBounded reads at most maxBytes from r, probing up to maxBytes+1
// bytes so callers can distinguish an exact-cap payload from a
// truncated/oversized stream cleanly. Returns (data, truncated, err).
// Nil-safe: a nil reader returns (nil, false, nil); negative maxBytes
// is treated as 0.
func ReadBounded(r io.Reader, maxBytes int64) ([]byte, bool, error) {
	if r == nil {
		return nil, false, nil
	}
	if maxBytes < 0 {
		maxBytes = 0
	}
	lr := r
	if maxBytes < math.MaxInt64 {
		lr = io.LimitReader(r, maxBytes+1)
	}
	data, err := io.ReadAll(&noProgressReader{r: lr})
	if int64(len(data)) > maxBytes {
		return data[:maxBytes], true, err
	}
	return data, false, err
}

// ReadAllBounded reads up to maxBytes from r and returns an error wrapping
// ErrBodyTooLarge if the stream exceeds maxBytes. Nil-safe: a nil reader
// returns (nil, nil); negative maxBytes is treated as 0.
func ReadAllBounded(r io.Reader, maxBytes int64) ([]byte, error) {
	if maxBytes < 0 {
		maxBytes = 0
	}
	data, truncated, err := ReadBounded(r, maxBytes)
	if err != nil {
		return nil, err
	}
	if truncated {
		return nil, fmt.Errorf("httpx: %w (%d bytes)", ErrBodyTooLarge, maxBytes)
	}
	return data, nil
}

// BoundedReader wraps an io.Reader to stream at most maxBytes bytes
// while probing one byte beyond the cap so callers can distinguish an
// exact-cap stream from an oversized/truncated stream.
type BoundedReader struct {
	r           io.Reader
	max         int64
	read        int64
	zeroReads   int
	truncated   bool
	done        bool
	errOnExceed bool
}

// NewBoundedReader returns a streaming BoundedReader that delivers at
// most maxBytes bytes from r and returns an error wrapping ErrBodyTooLarge
// if the stream exceeds maxBytes (safe for json.UnmarshalRead,
// bufio.Scanner, and streaming HTTP response decoders). Nil-safe;
// negative maxBytes is treated as 0.
func NewBoundedReader(r io.Reader, maxBytes int64) *BoundedReader {
	if maxBytes < 0 {
		maxBytes = 0
	}
	return &BoundedReader{r: r, max: maxBytes, errOnExceed: true}
}

// LimitReader returns a streaming BoundedReader that delivers at most
// maxBytes bytes from r and stops cleanly with io.EOF when exceeded,
// setting Truncated() so callers can inspect whether the cap was hit.
// Nil-safe; negative maxBytes is treated as 0.
func LimitReader(r io.Reader, maxBytes int64) *BoundedReader {
	if maxBytes < 0 {
		maxBytes = 0
	}
	return &BoundedReader{r: r, max: maxBytes}
}

func (b *BoundedReader) tooLargeErr() error {
	return fmt.Errorf("httpx: %w (%d bytes)", ErrBodyTooLarge, b.max)
}

// Truncated reports whether the underlying reader yielded more than
// maxBytes bytes.
func (b *BoundedReader) Truncated() bool {
	return b != nil && b.truncated
}

// N returns the number of payload bytes delivered to callers (at most
// maxBytes).
func (b *BoundedReader) N() int64 {
	if b == nil {
		return 0
	}
	return b.read
}

// Err returns an error wrapping ErrBodyTooLarge if Truncated() is true,
// or nil otherwise.
func (b *BoundedReader) Err() error {
	if b != nil && b.truncated {
		return b.tooLargeErr()
	}
	return nil
}

// Read implements io.Reader.
func (b *BoundedReader) Read(p []byte) (int, error) {
	if b == nil || b.r == nil {
		return 0, io.EOF
	}
	if b.done {
		if b.truncated && b.errOnExceed {
			return 0, b.tooLargeErr()
		}
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	if rem := b.max - b.read; rem > 0 {
		buf := p
		if int64(len(buf)) > rem {
			buf = buf[:int(rem)]
		}
		n, err := b.r.Read(buf)
		b.read += int64(n)
		if err == io.EOF {
			b.done = true
		}
		if n == 0 && err == nil {
			b.zeroReads++
			if b.zeroReads >= maxNoProgressReads {
				return 0, io.ErrNoProgress
			}
		} else {
			b.zeroReads = 0
		}
		return n, err
	}
	var probe [1]byte
	for range maxNoProgressReads {
		pn, perr := b.r.Read(probe[:])
		if pn > 0 {
			b.truncated = true
			b.done = true
			if b.errOnExceed {
				return 0, b.tooLargeErr()
			}
			return 0, io.EOF
		}
		if perr != nil {
			b.done = true
			return 0, perr
		}
	}
	return 0, io.ErrNoProgress
}

type drainCloser struct {
	io.ReadCloser
	maxDrain int64
	once     sync.Once
	closeErr error
}

func (d *drainCloser) Close() error {
	d.once.Do(func() {
		if d.maxDrain > 0 {
			_, _ = io.Copy(io.Discard, io.LimitReader(d.ReadCloser, d.maxDrain))
		}
		d.closeErr = d.ReadCloser.Close()
	})
	return d.closeErr
}

// DrainOnClose wraps rc so Close drains up to maxDrainBytes before
// closing rc (preserving keep-alive connection reuse). Nil-safe and
// idempotent across repeated Close calls.
func DrainOnClose(rc io.ReadCloser, maxDrainBytes int64) io.ReadCloser {
	if rc == nil {
		return nil
	}
	return &drainCloser{ReadCloser: rc, maxDrain: maxDrainBytes}
}
