// preauth_limiter.go — bounded pre-authentication concurrency, per-IP
// slot tracking, byte-budget accounting, and read-deadline enforcement.
package handler

import (
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// maxPreAuthRequests and maxPreAuthBytes bound concurrent
	// pre-verification buffered reads on handled events so an
	// unauthenticated flood of valid-format bogus signatures cannot
	// bypass reqSem and OOM the process, while keeping reqSem isolated
	// for verified deliveries.
	maxPreAuthRequests  = 256
	maxPreAuthBytes     = 32 << 20 // 32 MiB
	preAuthReadDeadline = 5 * time.Second
)

type preAuthLimiter struct {
	sem      chan struct{}
	bytes    atomic.Int64
	maxBytes int64
	ipMu     sync.Mutex
	byIP     map[string]int
	maxPerIP int
	deadline time.Duration
}

func newPreAuthLimiter(maxPerIP int) *preAuthLimiter {
	if maxPerIP <= 0 {
		maxPerIP = DefaultMaxPreAuthPerIP
	}
	return &preAuthLimiter{
		sem:      make(chan struct{}, maxPreAuthRequests),
		maxBytes: maxPreAuthBytes,
		byIP:     make(map[string]int),
		maxPerIP: maxPerIP,
		deadline: preAuthReadDeadline,
	}
}

func (l *preAuthLimiter) effectiveMaxPerIP() int {
	if l.maxPerIP > 0 {
		return l.maxPerIP
	}
	return DefaultMaxPreAuthPerIP
}

func (l *preAuthLimiter) acquire(w http.ResponseWriter, r *http.Request, resolver *ClientIPResolver) (func(), string, bool) {
	select {
	case l.sem <- struct{}{}:
	default:
		return nil, refusalPreAuthSem, false
	}

	ip := resolver.ClientIP(r)
	limit := l.effectiveMaxPerIP()
	l.ipMu.Lock()
	if l.byIP == nil {
		l.byIP = make(map[string]int)
	}
	cur := l.byIP[ip]
	if cur >= limit {
		l.ipMu.Unlock()
		<-l.sem
		return nil, refusalPreAuthIP, false
	}
	l.byIP[ip] = cur + 1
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
	}, "", true
}

func (l *preAuthLimiter) tryReserveBytes(n int64) bool {
	if n <= 0 {
		return true
	}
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

func (l *preAuthLimiter) releaseBytes(n int64) {
	if n > 0 {
		l.bytes.Add(-n)
	}
}
