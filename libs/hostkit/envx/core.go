// core.go — shared internal parsing, bounds checking, and warning
// formatting core behind the lenient (envx.go) and strict (strict.go)
// env-getter families.
package envx

import (
	"math"
	"strconv"
	"strings"
	"time"
)

// maxDurationSeconds is the largest whole-second count a
// time.Duration can hold — the shared overflow bound for the
// bare-integer seconds path in parseDurationBound and DurOr's
// conf-seconds path.
const maxDurationSeconds = math.MaxInt64 / int64(time.Second)

// warnStyle selects the structured kv schema for rejected env values:
// lenient helpers emit "env" while strict ConfigMap helpers emit "key".
type warnStyle struct {
	keyField string
	quiet    bool
}

var (
	silentWarn  = warnStyle{quiet: true}
	lenientWarn = warnStyle{keyField: "env"}
	strictWarn  = warnStyle{keyField: "key"}
)

func (w warnStyle) emit(msg, key, val string, def any, extraKV ...any) {
	if w.quiet {
		return
	}
	kv := make([]any, 0, 6+len(extraKV))
	kv = append(kv, w.keyField, key, "value", val, "default", def)
	kv = append(kv, extraKV...)
	Warnf(msg, kv...)
}

// parseInt parses v as a base-10 int, enforcing an optional inclusive
// lower bound (hasMin => n >= minVal). Empty v returns def silently;
// unparseable or out-of-range values warn according to warn and fall
// back to def.
func parseInt(key, v string, def int, hasMin bool, minVal int, warn warnStyle, msg string) int {
	if v == "" {
		return def
	}
	if n, err := strconv.Atoi(v); err == nil && (!hasMin || n >= minVal) {
		return n
	}
	if hasMin {
		warn.emit(msg, key, v, def, "min", minVal)
	} else {
		warn.emit(msg, key, v, def)
	}
	return def
}

// parseFiniteFloat parses v as float64, rejecting NaN and ±Inf so
// non-finite values cannot silently corrupt threshold comparisons.
func parseFiniteFloat(v string) (float64, bool) {
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}

type floatBounds struct {
	hasMin bool // exclusive lower bound: f > min
	min    float64
	hasMax bool // inclusive upper bound: f <= max
	max    float64
}

// parseFloatBound parses v as a finite float64 and checks optional
// bounds. Empty v returns def silently; unparseable, non-finite, or
// out-of-range values warn according to warn and fall back to def.
func parseFloatBound(key, v string, def float64, bounds floatBounds, warn warnStyle, msg string) float64 {
	if v == "" {
		return def
	}
	if f, ok := parseFiniteFloat(v); ok &&
		(!bounds.hasMin || f > bounds.min) &&
		(!bounds.hasMax || f <= bounds.max) {
		return f
	}
	warn.emit(msg, key, v, def)
	return def
}

type durationOpts struct {
	trimSpace   bool
	allowBareS  bool
	minDuration time.Duration
	warn        warnStyle
	unparseMsg  string
	rangeMsg    string
	overflowMsg string
}

var (
	lenientDurationOpts = durationOpts{
		trimSpace:   true,
		allowBareS:  true,
		minDuration: 1, // strictly positive (> 0)
		warn:        lenientWarn,
		unparseMsg:  "unparseable env duration ignored — using default",
		rangeMsg:    "non-positive env duration ignored — using default",
		overflowMsg: "env duration overflows int64 — using default",
	}
	strictDurationOpts = durationOpts{
		minDuration: time.Second,
		warn:        strictWarn,
		unparseMsg:  "invalid duration env value, using default",
		rangeMsg:    "invalid duration env value, using default",
	}
)

// parseDurationBound parses v according to opts (Go duration and, when
// allowed, bare-integer seconds with int64 overflow protection) and
// enforces opts.minDuration. Empty (or whitespace-only when trimSpace)
// returns def silently.
func parseDurationBound(key, v string, def time.Duration, opts durationOpts) time.Duration {
	if opts.trimSpace {
		v = strings.TrimSpace(v)
	}
	if v == "" {
		return def
	}
	var d time.Duration
	if parsed, err := time.ParseDuration(v); err == nil {
		d = parsed
	} else if opts.allowBareS {
		n, err := strconv.Atoi(v)
		if err != nil {
			opts.warn.emit(opts.unparseMsg, key, v, def)
			return def
		}
		if int64(n) > maxDurationSeconds || int64(n) < -maxDurationSeconds {
			opts.warn.emit(opts.overflowMsg, key, v, def)
			return def
		}
		d = time.Duration(n) * time.Second
	} else {
		opts.warn.emit(opts.unparseMsg, key, v, def)
		return def
	}
	if d < opts.minDuration {
		opts.warn.emit(opts.rangeMsg, key, v, def)
		return def
	}
	return d
}
