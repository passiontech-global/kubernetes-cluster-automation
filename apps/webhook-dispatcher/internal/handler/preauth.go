// preauth.go — pre-authentication admission controls, bounded body
// buffering, and HMAC verification paths (delegating IP resolution to
// httpx.ClientIPResolver and pre-auth concurrency/byte budgeting to
// preauth_limiter.go).
package handler

import (
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"net/http"
	"sync"
)

var errPreAuthBudget = errors.New("pre-auth body byte budget exceeded")

// bodyPool recycles the request-body buffers of the five handled
// event types — each delivery can hold up to maxBodyBytes, and
// webhook volume is far higher than GC would reclaim them at. Buffers
// are sliced to [:0] before Put so a pooled slab never leaks stale
// body bytes into the next delivery. New preallocates 16 KiB — the
// typical delivery size — so steady-state traffic stops growing
// pooled buffers; on Put, buffers over 64 KiB are dropped to GC
// instead of being recycled, so one huge delivery cannot pin an
// 8 MiB-class slab in the pool for the process lifetime.
var bodyPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 16<<10)
		return &b
	},
}

// maxPooledBodyCap is the largest buffer bodyPool recycles: a delivery
// that forced the buffer past this size hands its slab back to GC.
const maxPooledBodyCap = 64 << 10

// cappedBodyWriter appends read chunks into buf without doubling
// capacity past max (maxBodyBytes), preventing 8 MiB -> 16 MiB buffer
// amplification, and charges capacity growth against reserve when set.
type cappedBodyWriter struct {
	buf      []byte
	max      int
	reserved int64
	reserve  func(int64) bool
}

func (w *cappedBodyWriter) Write(p []byte) (int, error) {
	need := len(w.buf) + len(p)
	if need > cap(w.buf) {
		newCap := max(cap(w.buf)*2, need)
		if w.max > 0 && newCap > w.max {
			newCap = max(w.max, need)
		}
		if w.reserve != nil {
			delta := int64(newCap) - w.reserved
			if delta > 0 {
				if !w.reserve(delta) {
					return 0, errPreAuthBudget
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

func (h *Handler) acquirePreAuth(w http.ResponseWriter, r *http.Request,
	delivery, eventMetric string) (func(), bool) {
	release, _, ok := h.acquirePreAuthWithIP(w, r, delivery, eventMetric)
	return release, ok
}

func (h *Handler) acquirePreAuthWithIP(w http.ResponseWriter, r *http.Request,
	delivery, eventMetric string) (func(), string, bool) {
	release, ip, reason, ok := h.preAuth.acquire(w, r, h.ipResolver)
	if !ok {
		h.refuseAdmission(w, r, delivery, eventMetric, reason)
		return nil, "", false
	}
	return release, ip, true
}

// isDraining reports whether Wait has initiated shutdown drain so
// ServeHTTP can fail fast with 503 before buffering/hashing a body.
func (h *Handler) isDraining() bool {
	h.drainMu.Lock()
	d := h.draining
	h.drainMu.Unlock()
	return d
}

const (
	refusalDraining       = "draining"
	refusalReqSem         = "req_sem"
	refusalPreAuthSem     = "preauth_sem"
	refusalPreAuthBytes   = "preauth_bytes"
	refusalPreAuthIP      = "preauth_ip"
	refusalPreAuthIPBytes = "preauth_ip_bytes"
)

// refuseAdmission answers 503 for drain, reqSem, or pre-auth saturation.
func (h *Handler) refuseAdmission(w http.ResponseWriter, r *http.Request,
	delivery, eventMetric, reason string) {
	status := "overloaded"
	if reason == refusalDraining {
		status = "draining"
	}
	code := http.StatusServiceUnavailable
	deliveriesTotal.WithLabelValues(eventMetric, status).Inc()
	switch reason {
	case refusalPreAuthSem, refusalPreAuthBytes, refusalPreAuthIP, refusalPreAuthIPBytes:
		preAuthRefusalsTotal.WithLabelValues(reason).Inc()
	}
	logger().Warn("webhook rejected: admission refused",
		"remote_addr", r.RemoteAddr,
		"delivery", delivery, "event", eventMetric,
		"reason", reason, "status", code)
	http.Error(w, "service unavailable", code)
}

// admit registers an HMAC-verified request for the shutdown drain
// and takes an in-flight slot — run AFTER HMAC verification so
// unauthenticated slow-loris requests cannot hold reqSem slots for
// ReadTimeout (10s), while drainMu still ensures Wait cannot observe
// an empty WaitGroup ahead of an in-flight admission. ok=false means
// the caller answers 503; reason reports WHICH refusal (draining vs
// req_sem) for the log and metric label.
func (h *Handler) admit() (ok bool, reason string) {
	select {
	case h.reqSem <- struct{}{}:
	default:
		return false, refusalReqSem
	}
	h.drainMu.Lock()
	defer h.drainMu.Unlock()
	if h.draining {
		<-h.reqSem
		return false, refusalDraining
	}
	h.trackStart()
	return true, ""
}

// release pairs admit — called once per admitted request via defer.
func (h *Handler) release() {
	h.trackDone()
	<-h.reqSem
}

// verifyUnhandled streams an unhandled event through the HMAC check
// without buffering up to 8 MiB, admits the request for shutdown-drain
// tracking, and acknowledges 202.
func (h *Handler) verifyUnhandled(w http.ResponseWriter, r *http.Request,
	delivery, rawGUID, event, eventMetric, sig string) {
	// Gate unauthenticated streaming HMAC reads behind preAuthSem +
	// per-IP limit so an unhandled-event flood cannot bypass pre-auth
	// concurrency limits.
	releasePreAuth, ok := h.acquirePreAuth(w, r, delivery, eventMetric)
	if !ok {
		return
	}
	defer releasePreAuth()

	// Events outside the five handled types are acknowledged on
	// the signature alone — the payload is never parsed, so
	// stream it through the HMAC instead of buffering up to
	// 8 MiB for a delivery that only earns a 202. The response
	// ordering is identical to the buffered path: the
	// MaxBytesReader still produces 413/400 before the 401
	// verdict, and the metric outcomes are the same.
	matched, err := h.verifier.SignatureReader(
		http.MaxBytesReader(w, r.Body, maxBodyBytes), sig)
	releasePreAuth()
	if err != nil {
		h.failBodyRead(w, r, delivery, eventMetric, err)
		return
	}
	if !matched {
		h.rejectSignature(w, r, delivery, eventMetric)
		return
	}
	if ok, reason := h.admit(); !ok {
		h.refuseAdmission(w, r, delivery, eventMetric, reason)
		return
	}
	defer h.release()
	deliveriesTotal.WithLabelValues(eventMetric, "ignored").Inc()
	logger().Info("webhook delivery ignored: unhandled event",
		"remote_addr", r.RemoteAddr,
		"delivery", delivery, "event", event)
	writeZeroMatchedAccepted(w)
}

// readAndVerifyHandled bounds pre-auth buffering, verifies the HMAC
// via SignatureTee, admits the request onto reqSem, decodes the JSON
// payload, and releases the pre-auth buffer/budget before returning.
// When ok is true, the caller owns h.release() via defer.
func (h *Handler) readAndVerifyHandled(w http.ResponseWriter, r *http.Request,
	delivery, event, eventMetric, sig string) (payload, bool) {
	// The five handled events DO parse the payload — bound pre-auth
	// concurrency, per-IP concurrency, and aggregate buffered bytes
	// before borrowing from bodyPool and streaming through SignatureTee
	// so an unauthenticated flood cannot OOM the process, while keeping
	// reqSem isolated.
	releasePreAuthSlot, clientIP, ok := h.acquirePreAuthWithIP(w, r, delivery, eventMetric)
	if !ok {
		return payload{}, false
	}

	bp := bodyPool.Get().(*[]byte)
	cw := cappedBodyWriter{buf: (*bp)[:0], max: maxBodyBytes}
	releaseBuf := func() {
		if bp == nil {
			return
		}
		if cap(cw.buf) <= maxPooledBodyCap {
			*bp = cw.buf[:0]
			if h.onBodyPut != nil {
				h.onBodyPut(bp)
			} else {
				bodyPool.Put(bp)
			}
		}
		cw.buf = nil
		bp = nil
	}
	defer releaseBuf()

	initCap := int64(cap(cw.buf))
	budgetReason := refusalPreAuthBytes
	if reason := h.preAuth.tryReserveBytesForIP(clientIP, initCap); reason != "" {
		releasePreAuthSlot()
		h.refuseAdmission(w, r, delivery, eventMetric, reason)
		return payload{}, false
	}
	cw.reserved = initCap
	cw.reserve = func(delta int64) bool {
		if reason := h.preAuth.tryReserveBytesForIP(clientIP, delta); reason != "" {
			budgetReason = reason
			return false
		}
		return true
	}
	preAuthHeld := true
	releasePreAuth := func() {
		if !preAuthHeld {
			return
		}
		preAuthHeld = false
		if cw.reserved > 0 {
			h.preAuth.releaseBytesForIP(clientIP, cw.reserved)
			cw.reserved = 0
		}
		releasePreAuthSlot()
	}
	defer releasePreAuth()

	matched, err := h.verifier.SignatureTee(
		http.MaxBytesReader(w, r.Body, maxBodyBytes), &cw, sig)
	if err != nil {
		if errors.Is(err, errPreAuthBudget) {
			h.refuseAdmission(w, r, delivery, eventMetric, budgetReason)
			return payload{}, false
		}
		h.failBodyRead(w, r, delivery, eventMetric, err)
		return payload{}, false
	}
	if !matched {
		h.rejectSignature(w, r, delivery, eventMetric)
		return payload{}, false
	}

	// Admission gate after HMAC verification so unauthenticated slow
	// readers cannot exhaust reqSem across ReadTimeout.
	if ok, reason := h.admit(); !ok {
		h.refuseAdmission(w, r, delivery, eventMetric, reason)
		return payload{}, false
	}
	admitted := true
	returnedOK := false
	defer func() {
		if admitted && !returnedOK {
			h.release()
		}
	}()

	var p payload
	err = json.Unmarshal(cw.buf, &p,
		jsontext.AllowInvalidUTF8(true),
		jsontext.AllowDuplicateNames(true),
	)
	// Return the pooled buffer and release pre-auth budget immediately
	// once JSON decode finishes so neither is held across h.accept()'s
	// 7s index wait.
	releaseBuf()
	releasePreAuth()
	if err != nil {
		deliveriesTotal.WithLabelValues(eventMetric, "bad_request").Inc()
		logger().Warn("webhook rejected: malformed JSON payload",
			"remote_addr", r.RemoteAddr,
			"delivery", delivery, "event", event, "error", err,
			"status", http.StatusBadRequest)
		http.Error(w, "bad payload", http.StatusBadRequest)
		return payload{}, false
	}
	if p.Repository.FullName == "" {
		deliveriesTotal.WithLabelValues(eventMetric, "bad_request").Inc()
		logger().Warn("webhook rejected: missing repository.full_name",
			"remote_addr", r.RemoteAddr,
			"delivery", delivery, "event", event,
			"status", http.StatusBadRequest)
		http.Error(w, "bad payload", http.StatusBadRequest)
		return payload{}, false
	}
	returnedOK = true
	return p, true
}
