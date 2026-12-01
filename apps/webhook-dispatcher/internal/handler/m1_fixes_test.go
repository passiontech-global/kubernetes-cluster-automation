package handler

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"
)

func TestDispatchFanoutReserveReleasedOnPanic(t *testing.T) {
	be := &fakeBackend{
		ensureFn: func(context.Context) error {
			panic("boom inside EnsureIndex")
		},
	}
	h := New(testSecret, be)
	req := signedRequest(t, "push", `{"ref":"refs/heads/main","repository":{"full_name":"org/repo"}}`)
	rec := httptest.NewRecorder()

	func() {
		defer func() {
			if r := recover(); r == nil {
				t.Fatal("expected panic from EnsureIndex")
			}
		}()
		h.ServeHTTP(rec, req)
	}()

	waitCtx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	if rem := h.Wait(waitCtx); rem != 0 {
		t.Fatalf("Wait hung after panic in EnsureIndex (fanoutReserve leaked): remaining=%d", rem)
	}
}
