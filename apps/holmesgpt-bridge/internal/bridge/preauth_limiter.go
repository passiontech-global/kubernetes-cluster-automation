// preauth_limiter.go — bounded pre-authentication concurrency, per-IP slot
// tracking, byte-budget accounting, and read-deadline enforcement before
// buffering webhook request bodies for HMAC verification.
package bridge

import (
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const (
	defaultMaxPreAuthRequests  = 64
	defaultMaxPreAuthPerIP     = 16
	defaultMaxPreAuthBytes     = 16 << 20 // 16 MiB global pre-auth buffer cap
	defaultMaxPreAuthBytesIP   = 8 << 20  // 8 MiB per-IP pre-auth buffer cap
	defaultPreAuthReadDeadline = 5 * time.Second
)

type preAuthLimiter struct {
	sem           chan struct{}
	bytes         atomic.Int64
	maxBytes      int64
	maxBytesPerIP int64
	ipMu          sync.Mutex
	byIP          map[string]int
	bytesByIP     map[string]int64
	maxPerIP      int
	deadline      time.Duration
	ipResolver    *httpx.ClientIPResolver
}

func newPreAuthLimiter(maxReqs, maxPerIP int, maxBytes, maxBytesPerIP int64, deadline time.Duration) *preAuthLimiter {
	return newPreAuthLimiterWithResolver(maxReqs, maxPerIP, maxBytes, maxBytesPerIP, deadline, nil)
}

func newPreAuthLimiterWithResolver(maxReqs, maxPerIP int, maxBytes, maxBytesPerIP int64, deadline time.Duration, resolver *httpx.ClientIPResolver) *preAuthLimiter {
	if maxReqs <= 0 {
		maxReqs = defaultMaxPreAuthRequests
	}
	if maxPerIP <= 0 {
		maxPerIP = defaultMaxPreAuthPerIP
	}
	if maxBytes <= 0 {
		maxBytes = defaultMaxPreAuthBytes
	}
	if maxBytesPerIP <= 0 {
		maxBytesPerIP = defaultMaxPreAuthBytesIP
	}
	if deadline <= 0 {
		deadline = defaultPreAuthReadDeadline
	}
	return &preAuthLimiter{
		sem:           make(chan struct{}, maxReqs),
		maxBytes:      maxBytes,
		maxBytesPerIP: maxBytesPerIP,
		byIP:          make(map[string]int),
		bytesByIP:     make(map[string]int64),
		maxPerIP:      maxPerIP,
		deadline:      deadline,
		ipResolver:    resolver,
	}
}

func (l *preAuthLimiter) acquire(w http.ResponseWriter, r *http.Request) (func(), string, string, bool) {
	select {
	case l.sem <- struct{}{}:
	default:
		return nil, "", "preauth_sem", false
	}

	ip := l.ipResolver.ClientIP(r)
	l.ipMu.Lock()
	if l.byIP == nil {
		l.byIP = make(map[string]int)
	}
	if l.byIP[ip] >= l.maxPerIP {
		l.ipMu.Unlock()
		<-l.sem
		return nil, ip, "preauth_ip", false
	}
	l.byIP[ip]++
	l.ipMu.Unlock()

	if l.deadline > 0 {
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(l.deadline))
	}

	var released atomic.Bool
	return func() {
		if !released.CompareAndSwap(false, true) {
			return
		}
		l.ipMu.Lock()
		if n := l.byIP[ip]; n <= 1 {
			delete(l.byIP, ip)
		} else {
			l.byIP[ip] = n - 1
		}
		l.ipMu.Unlock()
		<-l.sem
	}, ip, "", true
}

func (l *preAuthLimiter) tryReserveBytes(ip string, n int64) string {
	if n <= 0 {
		return ""
	}
	if ip != "" {
		l.ipMu.Lock()
		if l.bytesByIP == nil {
			l.bytesByIP = make(map[string]int64)
		}
		if l.bytesByIP[ip]+n > l.maxBytesPerIP {
			l.ipMu.Unlock()
			return "preauth_ip_bytes"
		}
		if !l.reserveGlobalBytes(n) {
			l.ipMu.Unlock()
			return "preauth_bytes"
		}
		l.bytesByIP[ip] += n
		l.ipMu.Unlock()
		return ""
	}
	if !l.reserveGlobalBytes(n) {
		return "preauth_bytes"
	}
	return ""
}

func (l *preAuthLimiter) reserveGlobalBytes(n int64) bool {
	for {
		cur := l.bytes.Load()
		if cur+n > l.maxBytes {
			return false
		}
		if l.bytes.CompareAndSwap(cur, cur+n) {
			return true
		}
	}
}

func (l *preAuthLimiter) releaseBytes(ip string, n int64) {
	if n <= 0 {
		return
	}
	if ip != "" {
		l.ipMu.Lock()
		if cur := l.bytesByIP[ip]; cur <= n {
			delete(l.bytesByIP, ip)
		} else {
			l.bytesByIP[ip] = cur - n
		}
		l.ipMu.Unlock()
	}
	l.bytes.Add(-n)
}

type preAuthBudgetError struct {
	reason string
}

func (e *preAuthBudgetError) Error() string {
	return "pre-auth buffer budget exhausted: " + e.reason
}

// cappedBodyWriter appends read chunks into buf without doubling past max and
// charges capacity growth incrementally against reserve when set, avoiding
// reserving defaultMaxBodyBytes upfront for small chunked webhooks.
type cappedBodyWriter struct {
	buf      []byte
	max      int
	reserved int64
	reserve  func(int64) string
}

func (w *cappedBodyWriter) Write(p []byte) (int, error) {
	need := len(w.buf) + len(p)
	if need > cap(w.buf) {
		newCap := max(cap(w.buf)*2, need, 512)
		if w.max > 0 && newCap > w.max {
			newCap = max(w.max, need)
		}
		if w.reserve != nil {
			delta := int64(newCap) - w.reserved
			if delta > 0 {
				if reason := w.reserve(delta); reason != "" {
					return 0, &preAuthBudgetError{reason: reason}
				}
				w.reserved += delta
			}
		}
		grown := make([]byte, len(w.buf), newCap)
		copy(grown, w.buf)
		w.buf = grown
	}
	w.buf = append(w.buf, p...)
	return len(p), nil
}
