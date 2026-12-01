// fuzz_test.go — fuzz tests for HMAC-SHA256 webhook signature verification.
package verify

import (
	"bytes"
	"testing"
)

func FuzzVerifySignature(f *testing.F) {
	f.Add("secret", []byte(`{"ref":"refs/heads/main"}`), "sha256=0000000000000000000000000000000000000000000000000000000000000000")
	f.Add("", []byte("body"), "sha256=abc")
	f.Add("s", []byte{}, "")
	f.Fuzz(func(t *testing.T, secret string, body []byte, sig string) {
		v := NewVerifier(secret)
		_ = v.HasValidSignatureFormat(sig)

		okReader, errReader := v.SignatureReader(bytes.NewReader(body), sig)
		var tee bytes.Buffer
		okTee, errTee := v.SignatureTee(bytes.NewReader(body), &tee, sig)
		if (errReader == nil) != (errTee == nil) || okReader != okTee {
			t.Fatalf("SignatureReader (%v, %v) != SignatureTee (%v, %v)", okReader, errReader, okTee, errTee)
		}
		if errTee == nil && secret != "" && v.HasValidSignatureFormat(sig) && !bytes.Equal(tee.Bytes(), body) {
			t.Fatalf("SignatureTee tee buffer mismatch")
		}
	})
}
