// preauth_limiter.go — bounded pre-authentication concurrency, per-IP
// slot tracking, byte-budget accounting, and read-deadline enforcement.
package handler

import (
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const (
	// maxPreAuthRequests and maxPreAuthBytes bound concurrent
	// pre-verification buffered reads on handled events so an
	// unauthenticated flood of valid-format bogus signatures cannot
	// bypass reqSem and OOM the process, while keeping reqSem isolated
	// for verified deliveries.
	maxPreAuthRequests = 256
	maxPreAuthBytes    = 32 << 20 // 32 MiB
	// DefaultMaxPreAuthBytesPerIP caps buffered pre-auth body bytes
	// per client IP so 2-4 unauthenticated 8 MiB requests cannot
	// exhaust the global 32 MiB pre-auth budget.
	DefaultMaxPreAuthBytesPerIP int64 = 16 << 20 // 16 MiB
	preAuthReadDeadline               = 5 * time.Second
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
}

func newPreAuthLimiterWithBytes(maxPerIP int, maxBytesPerIP int64) *preAuthLimiter {
	if maxPerIP <= 0 {
		maxPerIP = DefaultMaxPreAuthPerIP
	}
	if maxBytesPerIP <= 0 {
		maxBytesPerIP = DefaultMaxPreAuthBytesPerIP
	}
	return &preAuthLimiter{
		sem:           make(chan struct{}, maxPreAuthRequests),
		maxBytes:      maxPreAuthBytes,
		maxBytesPerIP: maxBytesPerIP,
		byIP:          make(map[string]int),
		bytesByIP:     make(map[string]int64),
		maxPerIP:      maxPerIP,
		deadline:      preAuthReadDeadline,
	}
}

func (l *preAuthLimiter) effectiveMaxPerIP() int {
	if l.maxPerIP > 0 {
		return l.maxPerIP
	}
	return DefaultMaxPreAuthPerIP
}

func (l *preAuthLimiter) effectiveMaxBytesPerIP() int64 {
	if l.maxBytesPerIP > 0 {
		return l.maxBytesPerIP
	}
	return DefaultMaxPreAuthBytesPerIP
}

func (l *preAuthLimiter) acquire(w http.ResponseWriter, r *http.Request, resolver *httpx.ClientIPResolver) (func(), string, string, bool) {
	select {
	case l.sem <- struct{}{}:
	default:
		return nil, "", refusalPreAuthSem, false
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
		return nil, ip, refusalPreAuthIP, false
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
	}, ip, "", true
}

func (l *preAuthLimiter) tryReserveBytesForIP(ip string, n int64) string {
	if n <= 0 {
		return ""
	}
	if ip != "" {
		limit := l.effectiveMaxBytesPerIP()
		l.ipMu.Lock()
		if l.bytesByIP == nil {
			l.bytesByIP = make(map[string]int64)
		}
		if l.bytesByIP[ip]+n > limit {
			l.ipMu.Unlock()
			return refusalPreAuthIPBytes
		}
		if !l.reserveGlobalBytes(n) {
			l.ipMu.Unlock()
			return refusalPreAuthBytes
		}
		l.bytesByIP[ip] += n
		l.ipMu.Unlock()
		return ""
	}
	if !l.reserveGlobalBytes(n) {
		return refusalPreAuthBytes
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

func (l *preAuthLimiter) releaseBytesForIP(ip string, n int64) {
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
