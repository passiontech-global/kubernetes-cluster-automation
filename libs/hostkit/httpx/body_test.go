package httpx

import (
	"bufio"
	"bytes"
	json "encoding/json/v2"
	"errors"
	"io"
	"math"
	"strings"
	"testing"
)

type trackingReadCloser struct {
	r      io.Reader
	read   int64
	closed bool
}

func (t *trackingReadCloser) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	t.read += int64(n)
	return n, err
}

func (t *trackingReadCloser) Close() error {
	t.closed = true
	return nil
}

type errAfterReader struct {
	payload []byte
	off     int
	err     error
}

func (e *errAfterReader) Read(p []byte) (int, error) {
	if e.off < len(e.payload) {
		n := copy(p, e.payload[e.off:])
		e.off += n
		return n, nil
	}
	return 0, e.err
}

func TestDrainAndClose(t *testing.T) {
	// Nil-safe.
	DrainAndClose(nil, 1024)

	// Drains up to maxBytes and closes.
	rc := &trackingReadCloser{r: strings.NewReader("0123456789abcdef")}
	DrainAndClose(rc, 6)
	if !rc.closed {
		t.Fatal("DrainAndClose did not close body")
	}
	if rc.read != 6 {
		t.Fatalf("DrainAndClose read %d bytes, want 6", rc.read)
	}

	// Non-positive maxBytes closes without reading.
	rcZero := &trackingReadCloser{r: strings.NewReader("012345")}
	DrainAndClose(rcZero, 0)
	if !rcZero.closed || rcZero.read != 0 {
		t.Fatalf("DrainAndClose(0) closed=%v read=%d, want closed=true read=0", rcZero.closed, rcZero.read)
	}
}

func TestReadBounded(t *testing.T) {
	// Nil reader is safe.
	data, truncated, err := ReadBounded(nil, 10)
	if data != nil || truncated || err != nil {
		t.Fatalf("ReadBounded(nil) = (%v, %v, %v), want (nil, false, nil)", data, truncated, err)
	}

	// Exact fit is NOT truncated.
	data, truncated, err = ReadBounded(strings.NewReader("hello"), 5)
	if err != nil || truncated || string(data) != "hello" {
		t.Fatalf("exact fit = (%q, %v, %v), want (hello, false, nil)", data, truncated, err)
	}

	// 1 byte over cap IS truncated, returning exactly maxBytes.
	data, truncated, err = ReadBounded(strings.NewReader("hello!"), 5)
	if err != nil || !truncated || string(data) != "hello" {
		t.Fatalf("over cap = (%q, %v, %v), want (hello, true, nil)", data, truncated, err)
	}

	// Zero / negative cap detects non-empty stream truncation cleanly.
	data, truncated, err = ReadBounded(strings.NewReader("x"), 0)
	if err != nil || !truncated || len(data) != 0 {
		t.Fatalf("zero cap non-empty = (%q, %v, %v), want (\"\", true, nil)", data, truncated, err)
	}
	data, truncated, err = ReadBounded(bytes.NewReader(nil), -5)
	if err != nil || truncated || len(data) != 0 {
		t.Fatalf("negative cap empty = (%q, %v, %v), want (\"\", false, nil)", data, truncated, err)
	}

	// Reader error propagates alongside partial bytes.
	wantErr := errors.New("boom")
	data, truncated, err = ReadBounded(&errAfterReader{payload: []byte("abc"), err: wantErr}, 10)
	if !errors.Is(err, wantErr) || truncated || string(data) != "abc" {
		t.Fatalf("errAfterReader = (%q, %v, %v), want (abc, false, boom)", data, truncated, err)
	}
}

func TestReadAllBounded(t *testing.T) {
	if data, err := ReadAllBounded(nil, 10); data != nil || err != nil {
		t.Fatalf("ReadAllBounded(nil) = (%v, %v), want (nil, nil)", data, err)
	}
	if data, err := ReadAllBounded(strings.NewReader("hello"), 5); err != nil || string(data) != "hello" {
		t.Fatalf("exact fit = (%q, %v), want (hello, nil)", data, err)
	}
	if data, err := ReadAllBounded(strings.NewReader("hello!"), 5); !errors.Is(err, ErrBodyTooLarge) || data != nil {
		t.Fatalf("over cap = (%v, %v), want (nil, ErrBodyTooLarge)", data, err)
	}
	if data, err := ReadAllBounded(strings.NewReader("x"), -1); !errors.Is(err, ErrBodyTooLarge) || data != nil {
		t.Fatalf("negative cap non-empty = (%v, %v), want (nil, ErrBodyTooLarge)", data, err)
	}
	wantErr := errors.New("read fail")
	if _, err := ReadAllBounded(&errAfterReader{payload: []byte("ab"), err: wantErr}, 10); !errors.Is(err, wantErr) {
		t.Fatalf("errAfterReader = %v, want %v", err, wantErr)
	}
}

func TestNewBoundedReaderAndLimitReader(t *testing.T) {
	// Nil-safe.
	var nilBR *BoundedReader
	if nilBR.Truncated() || nilBR.N() != 0 || nilBR.Err() != nil {
		t.Fatal("nil BoundedReader accessors returned non-zero")
	}
	if n, err := NewBoundedReader(nil, 10).Read(make([]byte, 4)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("nil reader Read = (%d, %v), want (0, EOF)", n, err)
	}

	// Zero-length buffer Read is a no-op.
	br := NewBoundedReader(strings.NewReader("abc"), 2)
	if n, err := br.Read(nil); n != 0 || err != nil {
		t.Fatalf("zero-len Read = (%d, %v), want (0, nil)", n, err)
	}

	// Exact fit with NewBoundedReader: not truncated, no error.
	brExact := NewBoundedReader(strings.NewReader("hello"), 5)
	got, err := io.ReadAll(brExact)
	if err != nil || string(got) != "hello" || brExact.Truncated() || brExact.N() != 5 || brExact.Err() != nil {
		t.Fatalf("exact NewBoundedReader = (%q, %v, trunc=%v, n=%d)", got, err, brExact.Truncated(), brExact.N())
	}

	// 1 byte over cap with NewBoundedReader: returns ErrBodyTooLarge and delivers only maxBytes.
	brOver := NewBoundedReader(strings.NewReader("hello!"), 5)
	got, err = io.ReadAll(brOver)
	if !errors.Is(err, ErrBodyTooLarge) || string(got) != "hello" || !brOver.Truncated() || brOver.N() != 5 || !errors.Is(brOver.Err(), ErrBodyTooLarge) {
		t.Fatalf("over NewBoundedReader = (%q, %v, trunc=%v, n=%d)", got, err, brOver.Truncated(), brOver.N())
	}
	// Idempotent subsequent Read after overflow.
	if n, err := brOver.Read(make([]byte, 4)); n != 0 || !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("post-overflow Read = (%d, %v), want (0, ErrBodyTooLarge)", n, err)
	}

	// LimitReader soft-truncates with io.EOF and sets Truncated().
	lrOver := LimitReader(strings.NewReader("hello!"), 5)
	got, err = io.ReadAll(lrOver)
	if err != nil || string(got) != "hello" || !lrOver.Truncated() || lrOver.N() != 5 || !errors.Is(lrOver.Err(), ErrBodyTooLarge) {
		t.Fatalf("over LimitReader = (%q, %v, trunc=%v, n=%d)", got, err, lrOver.Truncated(), lrOver.N())
	}

	// Zero and negative caps.
	if got, err := io.ReadAll(NewBoundedReader(strings.NewReader("x"), -1)); !errors.Is(err, ErrBodyTooLarge) || len(got) != 0 {
		t.Fatalf("negative cap non-empty = (%q, %v)", got, err)
	}
	lrZeroEmpty := LimitReader(strings.NewReader(""), 0)
	if got, err := io.ReadAll(lrZeroEmpty); err != nil || len(got) != 0 || lrZeroEmpty.Truncated() {
		t.Fatalf("zero cap empty = (%q, %v, trunc=%v)", got, err, lrZeroEmpty.Truncated())
	}

	// math.MaxInt64 cap does not overflow.
	brMax := NewBoundedReader(strings.NewReader("ok"), math.MaxInt64)
	if got, err := io.ReadAll(brMax); err != nil || string(got) != "ok" || brMax.Truncated() {
		t.Fatalf("MaxInt64 cap = (%q, %v, trunc=%v)", got, err, brMax.Truncated())
	}

	// json.UnmarshalRead integration (exact fit vs oversized).
	type payload struct {
		OK bool `json:"ok"`
	}
	var p1 payload
	brJSON := NewBoundedReader(strings.NewReader(`{"ok":true}`), 11)
	if err := json.UnmarshalRead(brJSON, &p1); err != nil || !p1.OK || brJSON.Truncated() {
		t.Fatalf("UnmarshalRead exact = (%+v, %v, trunc=%v)", p1, err, brJSON.Truncated())
	}
	var p2 payload
	brJSONOver := NewBoundedReader(strings.NewReader(`{"ok":true}`+strings.Repeat(" ", 32)), 16)
	if err := json.UnmarshalRead(brJSONOver, &p2); !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("UnmarshalRead over err = %v, want ErrBodyTooLarge", err)
	}

	// bufio.Scanner integration (exact line boundary then overflow).
	sc := bufio.NewScanner(NewBoundedReader(strings.NewReader("line1\nline2\n"), 6))
	var lines []string
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	if !errors.Is(sc.Err(), ErrBodyTooLarge) || len(lines) != 1 || lines[0] != "line1" {
		t.Fatalf("Scanner over = (lines=%v, err=%v)", lines, sc.Err())
	}
}

func TestDrainOnClose(t *testing.T) {
	if DrainOnClose(nil, 1024) != nil {
		t.Fatal("DrainOnClose(nil) != nil")
	}
	inner := &trackingReadCloser{r: strings.NewReader("0123456789abcdef")}
	rc := DrainOnClose(inner, 6)
	buf := make([]byte, 2)
	if n, err := rc.Read(buf); err != nil || n != 2 {
		t.Fatalf("Read = (%d, %v)", n, err)
	}
	if err := rc.Close(); err != nil {
		t.Fatalf("Close = %v", err)
	}
	// Second Close is idempotent.
	if err := rc.Close(); err != nil {
		t.Fatalf("second Close = %v", err)
	}
	if !inner.closed || inner.read != 8 {
		t.Fatalf("inner closed=%v read=%d, want true and 8", inner.closed, inner.read)
	}
}

type zeroNilReader struct {
	zerosBeforePayload int
	payload            []byte
	sent               bool
}

func (z *zeroNilReader) Read(p []byte) (int, error) {
	if z.zerosBeforePayload > 0 {
		z.zerosBeforePayload--
		return 0, nil
	}
	if z.payload == nil || z.sent {
		if z.payload == nil {
			return 0, nil
		}
		return 0, io.EOF
	}
	n := copy(p, z.payload)
	z.sent = true
	return n, nil
}

func TestNoProgressReadersReturnErrNoProgress(t *testing.T) {
	if _, _, err := ReadBounded(&zeroNilReader{}, 64); !errors.Is(err, io.ErrNoProgress) {
		t.Fatalf("ReadBounded(0,nil) err = %v, want io.ErrNoProgress", err)
	}
	if _, err := ReadAllBounded(&zeroNilReader{}, 64); !errors.Is(err, io.ErrNoProgress) {
		t.Fatalf("ReadAllBounded(0,nil) err = %v, want io.ErrNoProgress", err)
	}
	if _, err := io.ReadAll(NewBoundedReader(&zeroNilReader{}, 64)); !errors.Is(err, io.ErrNoProgress) {
		t.Fatalf("NewBoundedReader(0,nil) err = %v, want io.ErrNoProgress", err)
	}
	if _, err := io.ReadAll(LimitReader(&zeroNilReader{}, 64)); !errors.Is(err, io.ErrNoProgress) {
		t.Fatalf("LimitReader(0,nil) err = %v, want io.ErrNoProgress", err)
	}

	// A few (0, nil) reads followed by actual payload still succeed.
	data, truncated, err := ReadBounded(&zeroNilReader{zerosBeforePayload: 3, payload: []byte("ok")}, 64)
	if err != nil || truncated || string(data) != "ok" {
		t.Fatalf("transient (0,nil) ReadBounded = (%q, %v, %v), want (ok, false, nil)", data, truncated, err)
	}
}
