// fuzz_test.go — fuzz tests for repository normalization and resource source decoding.
package concourse

import (
	"bytes"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"strings"
	"testing"
)

func FuzzNormalizeRepo(f *testing.F) {
	seeds := []string{
		"",
		"org/repo",
		"Org/Repo.git",
		"git@github.com:org/repo.git",
		"ssh://git@github.com/org/repo.git",
		"https://github.com/org/repo",
		"https://github.com/org/repo.git/",
		"git@evil.example.com:github.com/org/repo.git",
		"https://user:pass@github.com/org/repo",
		"///",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		got := NormalizeRepo(raw)
		if strings.ToLower(got) != got {
			t.Fatalf("NormalizeRepo(%q) = %q is not lowercase", raw, got)
		}
	})
}

func FuzzSourceUnmarshal(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{}`),
		[]byte(`{"uri":"https://github.com/org/repo"}`),
		[]byte(`{"repository":"org/repo","uri":"https://github.com/org/other"}`),
		[]byte(`{"uri":123,"extra":{"nested":[1,2,3]}}`),
		[]byte(`null`),
		[]byte(`[]`),
		[]byte(`{invalid`),
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(_ *testing.T, data []byte) {
		var s source
		_ = json.UnmarshalDecode(jsontext.NewDecoder(bytes.NewReader(data)), &s)
	})
}
