package httpx

import "testing"

func FuzzValidateLoopbackAddr(f *testing.F) {
	f.Add("")
	f.Add("127.0.0.1:9116")
	f.Add("[::1]:9116")
	f.Add("localhost:9116")
	f.Add("0.0.0.0:9116")
	f.Add("10.0.0.1:8080")
	f.Fuzz(func(_ *testing.T, addr string) {
		_ = ValidateLoopbackAddr(addr)
	})
}
