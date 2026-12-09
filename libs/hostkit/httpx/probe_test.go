package httpx_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

func TestServerBaseContext(t *testing.T) {
	t.Parallel()
	type ctxKey struct{}
	base, cancel := context.WithCancel(context.WithValue(context.Background(), ctxKey{}, "base-val"))
	defer cancel()

	gotVal := make(chan string, 1)
	srv, err := httpx.New("127.0.0.1:0", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v, _ := r.Context().Value(ctxKey{}).(string)
		gotVal <- v
		w.WriteHeader(http.StatusOK)
	}), httpx.Opts{
		BaseContext: func(net.Listener) context.Context { return base },
	})
	if err != nil {
		t.Fatalf("httpx.New: %v", err)
	}
	defer func() { _ = srv.Close() }()
	serveCh := srv.Serve()

	code, _, _, err := httpx.GetBounded(context.Background(), nil, "http://"+srv.Addr(), 2*time.Second, 1024)
	if err != nil || code != http.StatusOK {
		t.Fatalf("GetBounded = (%d, %v), want (200, nil)", code, err)
	}
	if v := <-gotVal; v != "base-val" {
		t.Fatalf("request BaseContext value = %q, want base-val", v)
	}
	if err := srv.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if err := <-serveCh; err != nil {
		t.Fatalf("Serve returned %v, want nil", err)
	}
}

func TestProbeHelpers(t *testing.T) {
	t.Parallel()
	var authHeader atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("healthy"))
		case "/unauth":
			authHeader.Store(r.Header.Get("Authorization"))
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("denied"))
		case "/large":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("0123456789abcdef"))
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	c := srv.Client()

	if !httpx.Probe2xx(ctx, c, srv.URL+"/ok", time.Second) {
		t.Fatal("Probe2xx(/ok) = false, want true")
	}
	if httpx.Probe2xx(ctx, c, srv.URL+"/unauth", time.Second) {
		t.Fatal("Probe2xx(/unauth) = true, want false")
	}
	if !httpx.ProbeAnyCode(ctx, c, srv.URL+"/unauth", time.Second) {
		t.Fatal("ProbeAnyCode(/unauth) = false, want true")
	}
	if httpx.ProbeAnyCode(ctx, c, "http://127.0.0.1:1/unreachable", 200*time.Millisecond) {
		t.Fatal("ProbeAnyCode(unreachable) = true, want false")
	}

	code, body, trunc, err := httpx.GetBounded(ctx, c, srv.URL+"/large", time.Second, 8)
	if err != nil || code != http.StatusOK || !trunc || string(body) != "01234567" {
		t.Fatalf("GetBounded(/large, 8) = (%d, %q, trunc=%v, err=%v)", code, body, trunc, err)
	}

	gotCode, err := httpx.Get(ctx, c, srv.URL+"/unauth", time.Second, func(resp *http.Response) (int, error) {
		return resp.StatusCode, nil
	}, func(req *http.Request) {
		req.Header.Set("Authorization", "Bearer tok-123")
	})
	if err != nil || gotCode != http.StatusUnauthorized {
		t.Fatalf("Get(/unauth) = (%d, %v), want (401, nil)", gotCode, err)
	}
	if got, _ := authHeader.Load().(string); got != "Bearer tok-123" {
		t.Fatalf("Authorization header = %q, want Bearer tok-123", got)
	}

	if _, err := httpx.Get[int](ctx, c, srv.URL+"/ok", time.Second, nil); err == nil {
		t.Fatal("Get with nil verdict should return error")
	}

	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := httpx.Get(cctx, c, srv.URL+"/ok", time.Second, func(*http.Response) (int, error) {
		return 1, nil
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Get with cancelled ctx = %v, want context.Canceled", err)
	}
}

func TestGetTimeoutNotClampedWhenClientNil(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var longDeadline time.Time
	var longHasDeadline bool
	code, err := httpx.Get(context.Background(), nil, srv.URL+"/ok", 60*time.Second, func(resp *http.Response) (int, error) {
		return resp.StatusCode, nil
	}, func(req *http.Request) {
		longDeadline, longHasDeadline = req.Context().Deadline()
	})
	if err != nil || code != http.StatusOK {
		t.Fatalf("Get(60s) = (%d, %v), want (200, nil)", code, err)
	}
	if !longHasDeadline || time.Until(longDeadline) <= 45*time.Second {
		t.Fatalf("60s timeout was clamped: hasDeadline=%v remaining=%v", longHasDeadline, time.Until(longDeadline))
	}

	var defDeadline time.Time
	var defHasDeadline bool
	code, err = httpx.Get(context.Background(), nil, srv.URL+"/ok", 0, func(resp *http.Response) (int, error) {
		return resp.StatusCode, nil
	}, func(req *http.Request) {
		defDeadline, defHasDeadline = req.Context().Deadline()
	})
	if err != nil || code != http.StatusOK {
		t.Fatalf("Get(0) = (%d, %v), want (200, nil)", code, err)
	}
	rem := time.Until(defDeadline)
	if !defHasDeadline || rem < 20*time.Second || rem > 31*time.Second {
		t.Fatalf("default timeout out of range: hasDeadline=%v remaining=%v", defHasDeadline, rem)
	}
}

func TestDefaultProbeClientSameOriginRedirect(t *testing.T) {
	t.Parallel()
	var evilHit atomic.Bool
	evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer evilSrv.Close()

	var authOnSameOrigin atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/same":
			http.Redirect(w, r, "/ok", http.StatusFound)
		case "/ok":
			authOnSameOrigin.Store(r.Header.Get("X-API-Key"))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		case "/cross":
			http.Redirect(w, r, evilSrv.URL+"/steal", http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	code, body, _, err := httpx.GetBounded(context.Background(), nil, srv.URL+"/same", 2*time.Second, 1024, func(r *http.Request) {
		r.Header.Set("X-API-Key", "secret-key")
	})
	if err != nil || code != http.StatusOK || string(body) != "ok" {
		t.Fatalf("same-origin redirect = (%d, %q, %v), want (200, ok, nil)", code, body, err)
	}
	if got, _ := authOnSameOrigin.Load().(string); got != "secret-key" {
		t.Fatalf("same-origin redirect X-API-Key = %q, want secret-key", got)
	}

	if _, _, _, err := httpx.GetBounded(context.Background(), nil, srv.URL+"/cross", 2*time.Second, 1024, func(r *http.Request) {
		r.Header.Set("X-API-Key", "secret-key")
	}); err == nil {
		t.Fatal("expected cross-origin redirect to be refused by defaultProbeClient")
	}
	if evilHit.Load() {
		t.Fatal("cross-origin redirect target was contacted")
	}
}
