// Package verify checks GitHub webhook request signatures.
package verify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"strings"
	"sync"
)

// hmacBufPool recycles the 32 KiB io.CopyBuffer scratch buffer —
// io.Copy's implicit per-call allocation was pure GC churn on the
// unauthenticated request path (every delivery pays one verify).
var hmacBufPool = sync.Pool{
	New: func() any { b := make([]byte, 32<<10); return &b },
}

// signatureDigest decodes the "sha256=<hex>" header into dst — the
// raw signature bytes on the caller's stack, no heap slice. ok=false
// covers every malformed shape — missing prefix, non-hex, wrong
// length — so both verify entry points reject identically before
// touching the body.
func signatureDigest(header string, dst *[sha256.Size]byte) bool {
	got, ok := strings.CutPrefix(header, "sha256=")
	if !ok || len(got) != sha256.Size*2 {
		return false
	}
	// Stage the hex on the stack too — []byte(got) would heap-alloc
	// 64 bytes per request for no reason.
	var tmp [sha256.Size * 2]byte
	copy(tmp[:], got)
	n, err := hex.Decode(dst[:], tmp[:])
	return err == nil && n == sha256.Size
}

// Verifier caches the []byte conversion of the webhook secret so
// per-request HMAC verification avoids allocating a key slice.
type Verifier struct {
	key []byte
}

// NewVerifier constructs a Verifier for secret. An empty secret
// creates a Verifier that always fails closed.
func NewVerifier(secret string) Verifier {
	if secret == "" {
		return Verifier{}
	}
	return Verifier{key: []byte(secret)}
}

// Signature reports whether header is the expected
// "sha256=<hex HMAC-SHA256 of body>" value. Fails closed on empty secret.
func (v Verifier) Signature(body []byte, header string) bool {
	return signatureBytes(v.key, body, header)
}

// SignatureReader verifies header against r incrementally.
func (v Verifier) SignatureReader(r io.Reader, header string) (bool, error) {
	return signatureTeeBytes(v.key, r, nil, header)
}

// SignatureTee verifies header against r while copying r into dst.
func (v Verifier) SignatureTee(r io.Reader, dst io.Writer, header string) (bool, error) {
	return signatureTeeBytes(v.key, r, dst, header)
}

// HasValidSignatureFormat reports whether sigHeader has the
// "sha256=<64 hex>" format and a secret is configured.
func (v Verifier) HasValidSignatureFormat(sigHeader string) bool {
	if len(v.key) == 0 {
		return false
	}
	return hasValidSignatureFormat(sigHeader)
}

// Signature reports whether header is the expected
// "sha256=<hex HMAC-SHA256 of body keyed by secret>" value GitHub
// sends in X-Hub-Signature-256. The comparison is constant-time.
//
// An empty secret is rejected immediately: with no key configured
// nothing can be verified, and an HMAC keyed by the empty string
// would happily validate attacker-forged signatures — the key is no
// secret at all. Fail closed.
func Signature(secret string, body []byte, header string) bool {
	if secret == "" {
		return false
	}
	return signatureBytes([]byte(secret), body, header)
}

func signatureBytes(key, body []byte, header string) bool {
	if len(key) == 0 {
		return false
	}
	var sig [sha256.Size]byte
	if !signatureDigest(header, &sig) {
		return false
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(body)
	var digest [sha256.Size]byte
	mac.Sum(digest[:0])
	return hmac.Equal(sig[:], digest[:])
}

// SignatureReader delegates to SignatureTee with dst=nil: it hashes r
// incrementally instead of requiring the whole body in memory, for
// deliveries whose payload is never parsed (events outside
// resourceTypeForEvent — acknowledged 202 on a valid signature
// alone). The reader should already be bounded (the handler passes
// http.MaxBytesReader); a read error aborts the check and is
// returned so the caller can map it onto 413/400 exactly like the
// buffered path. (matched, err) — matched=false with err=nil means
// "not a valid signature", same verdict Signature returns.
func SignatureReader(secret string, r io.Reader, header string) (bool, error) {
	return SignatureTee(secret, r, nil, header)
}

// SignatureTee verifies header against r while copying r into dst (if
// non-nil) in a single pass using hmacBufPool's 32 KiB scratch buffer.
func SignatureTee(secret string, r io.Reader, dst io.Writer, header string) (bool, error) {
	if secret == "" {
		return false, nil
	}
	return signatureTeeBytes([]byte(secret), r, dst, header)
}

func signatureTeeBytes(key []byte, r io.Reader, dst io.Writer, header string) (bool, error) {
	if len(key) == 0 {
		return false, nil
	}
	var sig [sha256.Size]byte
	if !signatureDigest(header, &sig) {
		return false, nil
	}
	mac := hmac.New(sha256.New, key)
	var sink io.Writer = mac
	if dst != nil {
		sink = io.MultiWriter(dst, mac)
	}
	bufp := hmacBufPool.Get().(*[]byte)
	defer hmacBufPool.Put(bufp)
	if _, err := io.CopyBuffer(sink, r, *bufp); err != nil {
		return false, err
	}
	var digest [sha256.Size]byte
	mac.Sum(digest[:0])
	return hmac.Equal(sig[:], digest[:]), nil
}

// HasValidSignatureFormat reports whether sigHeader is plausibly a
// GitHub X-Hub-Signature-256 value — the "sha256=" prefix followed by
// exactly 64 hex digits — and a secret is configured to check it
// against. It is a cheap pre-filter so unsigned or malformed requests
// can be rejected before the request body is read and allocated; the
// constant-time Signature check still makes the final call once the
// body is known.
func HasValidSignatureFormat(secret, sigHeader string) bool {
	if secret == "" {
		return false
	}
	return hasValidSignatureFormat(sigHeader)
}

func hasValidSignatureFormat(sigHeader string) bool {
	got, ok := strings.CutPrefix(sigHeader, "sha256=")
	if !ok || len(got) != sha256.Size*2 {
		return false
	}
	for i := range len(got) {
		c := got[i]
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F') {
			return false
		}
	}
	return true
}
