package nodecond

import "testing"

func FuzzParseAnnoTime(f *testing.F) {
	f.Add("")
	f.Add("2026-12-01T15:00:00Z")
	f.Add("2026-12-01T15:00:00.123456789+07:00")
	f.Add("not-a-time")
	f.Fuzz(func(_ *testing.T, raw string) {
		_, _ = ParseAnnoTime(raw)
	})
}
