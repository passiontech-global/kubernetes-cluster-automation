package verify

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"
)

func sign(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func TestSignature(t *testing.T) {
	body := []byte(`{"zen":"Keep it simple."}`)
	cases := []struct {
		name   string
		secret string
		body   []byte
		header string
		want   bool
	}{
		{"valid", "s3cret", body, sign("s3cret", body), true},
		{"valid empty body", "s3cret", nil, sign("s3cret", nil), true},
		{"wrong secret", "s3cret", body, sign("other", body), false},
		{"tampered body", "s3cret", []byte(`{"x":1}`), sign("s3cret", body), false},
		{"missing header", "s3cret", body, "", false},
		{"missing sha256= prefix", "s3cret", body, sign("s3cret", body)[7:], false},
		{"sha1 scheme", "s3cret", body, "sha1=" + sign("s3cret", body)[7:], false},
		{"not hex", "s3cret", body, "sha256=zzzz", false},
		{"truncated sig", "s3cret", body, sign("s3cret", body)[:20], false},
		// An empty secret verifies nothing — even a signature computed
		// with the (known, hence worthless) empty key must be rejected.
		{"empty secret, empty-key sig", "", body, sign("", body), false},
		{"empty secret, real-key sig", "", body, sign("s3cret", body), false},
		{"empty secret, missing header", "", body, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Signature(tc.secret, tc.body, tc.header); got != tc.want {
				t.Fatalf("Signature=%v want %v", got, tc.want)
			}
		})
	}
}

func TestHasValidSignatureFormat(t *testing.T) {
	body := []byte(`{"zen":"Keep it simple."}`)
	valid := sign("s3cret", body)
	cases := []struct {
		name   string
		secret string
		header string
		want   bool
	}{
		{"well-formed", "s3cret", valid, true},
		{"well-formed wrong sig", "s3cret", sign("other", body), true},
		{"uppercase hex", "s3cret", "sha256=" + strings.ToUpper(valid[7:]), true},
		{"empty secret", "", valid, false},
		{"missing header", "s3cret", "", false},
		{"missing sha256= prefix", "s3cret", valid[7:], false},
		{"sha1 scheme", "s3cret", "sha1=" + valid[7:], false},
		{"not hex", "s3cret", "sha256=" + strings.Repeat("z", 64), false},
		{"short hex", "s3cret", "sha256=" + valid[7:20], false},
		{"long hex", "s3cret", "sha256=" + valid[7:] + "0", false},
		{"hex with newline", "s3cret", "sha256=" + valid[7:71] + "\n000", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := HasValidSignatureFormat(tc.secret, tc.header); got != tc.want {
				t.Fatalf("HasValidSignatureFormat=%v want %v", got, tc.want)
			}
		})
	}
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

func TestSignatureReader(t *testing.T) {
	body := `{"zen":"Keep it simple."}`
	valid := sign("s3cret", []byte(body))

	ok, err := SignatureReader("s3cret", strings.NewReader(body), valid)
	if err != nil || !ok {
		t.Fatalf("SignatureReader valid = (%v, %v), want (true, nil)", ok, err)
	}
	ok, err = SignatureReader("s3cret", strings.NewReader(body), sign("other", []byte(body)))
	if err != nil || ok {
		t.Fatalf("SignatureReader wrong sig = (%v, %v), want (false, nil)", ok, err)
	}
	ok, err = SignatureReader("s3cret", strings.NewReader(body), "bad-header")
	if err != nil || ok {
		t.Fatalf("SignatureReader bad header = (%v, %v), want (false, nil)", ok, err)
	}
	boom := errors.New("read failed")
	ok, err = SignatureReader("s3cret", errReader{err: boom}, valid)
	if !errors.Is(err, boom) || ok {
		t.Fatalf("SignatureReader errReader = (%v, %v), want (false, %v)", ok, err, boom)
	}
}

// TestSignatureReaderLargeBodyConcurrent exercises hmacBufPool under
// -race: bodies larger than the 32 KiB scratch buffer force multiple
// pool checkouts per verify, and concurrent deliveries must each
// hash through a private buffer — a shared-buffer regression would
// corrupt signatures (and the race detector would flag it).
func TestSignatureReaderLargeBodyConcurrent(t *testing.T) {
	body := bytes.Repeat([]byte("delivery-payload-"), 8192) // ~147 KiB
	sig := sign("s3cret", body)
	const callers = 16
	bad := make(chan struct{}, callers)
	var wg sync.WaitGroup
	for range callers {
		wg.Go(func() {
			ok, err := SignatureReader("s3cret",
				bytes.NewReader(body), sig)
			if err != nil || !ok {
				bad <- struct{}{}
			}
		})
	}
	wg.Wait()
	close(bad)
	for range bad {
		t.Fatal("concurrent large-body verify failed")
	}
}

func TestSignatureTee(t *testing.T) {
	body := `{"zen":"Keep it simple."}`
	valid := sign("s3cret", []byte(body))

	var dst bytes.Buffer
	ok, err := SignatureTee("s3cret", strings.NewReader(body), &dst, valid)
	if err != nil || !ok {
		t.Fatalf("SignatureTee valid = (%v, %v), want (true, nil)", ok, err)
	}
	if dst.String() != body {
		t.Fatalf("dst=%q want %q", dst.String(), body)
	}

	dst.Reset()
	ok, err = SignatureTee("s3cret", strings.NewReader(body), &dst, sign("other", []byte(body)))
	if err != nil || ok {
		t.Fatalf("SignatureTee wrong sig = (%v, %v), want (false, nil)", ok, err)
	}

	// Malformed header must fail without reading r or writing dst.
	dst.Reset()
	boom := errors.New("must not read")
	ok, err = SignatureTee("s3cret", errReader{err: boom}, &dst, "bad-header")
	if err != nil || ok {
		t.Fatalf("SignatureTee bad header = (%v, %v), want (false, nil)", ok, err)
	}
	if dst.Len() != 0 {
		t.Fatalf("dst len=%d want 0 on malformed header", dst.Len())
	}

	// Read error surfaces.
	ok, err = SignatureTee("s3cret", errReader{err: boom}, &dst, valid)
	if !errors.Is(err, boom) || ok {
		t.Fatalf("SignatureTee errReader = (%v, %v), want (false, %v)", ok, err, boom)
	}

	// dst == nil behaves identically to SignatureReader.
	ok, err = SignatureTee("s3cret", strings.NewReader(body), nil, valid)
	if err != nil || !ok {
		t.Fatalf("SignatureTee dst=nil = (%v, %v), want (true, nil)", ok, err)
	}
}

func TestSignatureTeeLargeBodyConcurrent(t *testing.T) {
	body := bytes.Repeat([]byte("delivery-tee-payload-"), 8192)
	sig := sign("s3cret", body)
	const callers = 16
	errs := make(chan string, callers)
	var wg sync.WaitGroup
	for range callers {
		wg.Go(func() {
			var dst bytes.Buffer
			ok, err := SignatureTee("s3cret", bytes.NewReader(body), &dst, sig)
			if err != nil || !ok {
				errs <- "verify failed"
				return
			}
			if !bytes.Equal(dst.Bytes(), body) {
				errs <- "dst mismatch"
			}
		})
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Fatal(msg)
	}
}

func TestVerifierCachedSecret(t *testing.T) {
	body := []byte(`{"zen":"Keep it simple."}`)
	valid := sign("s3cret", body)
	v := NewVerifier("s3cret")
	if !v.HasValidSignatureFormat(valid) || v.HasValidSignatureFormat("bad") {
		t.Fatal("Verifier.HasValidSignatureFormat mismatch")
	}
	if !v.Signature(body, valid) || v.Signature(body, sign("other", body)) {
		t.Fatal("Verifier.Signature mismatch")
	}
	if ok, err := v.SignatureReader(bytes.NewReader(body), valid); err != nil || !ok {
		t.Fatalf("Verifier.SignatureReader = (%v, %v), want (true, nil)", ok, err)
	}
	var dst bytes.Buffer
	if ok, err := v.SignatureTee(bytes.NewReader(body), &dst, valid); err != nil || !ok || !bytes.Equal(dst.Bytes(), body) {
		t.Fatalf("Verifier.SignatureTee = (%v, %v, %q), want (true, nil, %q)", ok, err, dst.String(), body)
	}
	empty := NewVerifier("")
	if empty.HasValidSignatureFormat(valid) || empty.Signature(body, sign("", body)) {
		t.Fatal("empty Verifier must fail closed")
	}
}
