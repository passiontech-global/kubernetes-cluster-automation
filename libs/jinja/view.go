// view.go — zero-allocation value-struct adapters (seqView, mapView)
// unifying the engine's sequence (*List, []any, []string) and mapping
// (*OMap, map[string]any, map[string]string) representations.
package jinja

import (
	"maps"
	"slices"
)

type seqKind uint8

const (
	seqNone seqKind = iota
	seqAny
	seqStr
	seqRange
)

// intRange represents an arithmetic integer progression produced by
// range() without eagerly boxing count int64 values into []any.
type intRange struct {
	lo, step int64
	count    int
}

func (r intRange) intAt(i int) int64 {
	return int64(uint64(r.lo) + uint64(i)*uint64(r.step))
}

func (r intRange) contains(v int64) bool {
	_, ok := r.indexOf(v)
	return ok
}

func (r intRange) indexOf(v int64) (int, bool) {
	if r.count <= 0 {
		return 0, false
	}
	if r.step > 0 {
		if v < r.lo {
			return 0, false
		}
		diff := uint64(v) - uint64(r.lo)
		step := uint64(r.step)
		if diff%step != 0 {
			return 0, false
		}
		idx := diff / step
		if idx >= uint64(r.count) {
			return 0, false
		}
		return int(idx), true
	}
	if v > r.lo {
		return 0, false
	}
	diff := uint64(r.lo) - uint64(v)
	step := uint64(-r.step)
	if diff%step != 0 {
		return 0, false
	}
	idx := diff / step
	if idx >= uint64(r.count) {
		return 0, false
	}
	return int(idx), true
}

// seqView adapts *List, []any, []string, and intRange into a uniform
// value struct with zero heap allocations.
type seqView struct {
	kind   seqKind
	anyVal []any
	strVal []string
	rngVal intRange
	isList bool
}

func asSeq(v any) (seqView, bool) {
	switch t := v.(type) {
	case *List:
		if t == nil {
			return seqView{kind: seqAny, isList: true}, true
		}
		return seqView{kind: seqAny, anyVal: t.V, isList: true}, true
	case []any:
		return seqView{kind: seqAny, anyVal: t}, true
	case []string:
		return seqView{kind: seqStr, strVal: t}, true
	case intRange:
		return seqView{kind: seqRange, rngVal: t}, true
	}
	return seqView{}, false
}

func (s seqView) len() int {
	switch s.kind {
	case seqStr:
		return len(s.strVal)
	case seqRange:
		return s.rngVal.count
	default:
		return len(s.anyVal)
	}
}

func (s seqView) at(i int) any {
	switch s.kind {
	case seqStr:
		return s.strVal[i]
	case seqRange:
		return s.rngVal.intAt(i)
	default:
		return s.anyVal[i]
	}
}

// isLiveAlias reports whether sliceAny returns a live backing slice
// (*List.V or []any) rather than a freshly allocated copy.
func (s seqView) isLiveAlias() bool {
	return s.kind == seqAny
}

func (s seqView) sliceAny() []any {
	switch s.kind {
	case seqAny:
		return s.anyVal
	case seqRange:
		if s.rngVal.count == 0 {
			return nil
		}
		out := make([]any, s.rngVal.count)
		for i := range s.rngVal.count {
			out[i] = s.rngVal.intAt(i)
		}
		return out
	default:
		if len(s.strVal) == 0 {
			return nil
		}
		out := make([]any, len(s.strVal))
		for i, x := range s.strVal {
			out[i] = x
		}
		return out
	}
}

func (s seqView) appendTo(dst []any) []any {
	switch s.kind {
	case seqAny:
		return append(dst, s.anyVal...)
	case seqRange:
		for i := range s.rngVal.count {
			dst = append(dst, s.rngVal.intAt(i))
		}
		return dst
	default:
		for _, x := range s.strVal {
			dst = append(dst, x)
		}
		return dst
	}
}

type mapKind uint8

const (
	mapNone mapKind = iota
	mapOMap
	mapAny
	mapStr
)

// mapView adapts *OMap, map[string]any, and map[string]string into a
// uniform value struct with zero heap allocations on len/get; ordered
// or sorted key slices are materialized only when keys() is called.
type mapView struct {
	kind mapKind
	om   *OMap
	anyM map[string]any
	strM map[string]string
}

func asMap(v any) (mapView, bool) {
	switch t := v.(type) {
	case *OMap:
		return mapView{kind: mapOMap, om: t}, true
	case map[string]any:
		return mapView{kind: mapAny, anyM: t}, true
	case map[string]string:
		return mapView{kind: mapStr, strM: t}, true
	}
	return mapView{}, false
}

func (m mapView) len() int {
	switch m.kind {
	case mapOMap:
		return m.om.Len()
	case mapAny:
		return len(m.anyM)
	case mapStr:
		return len(m.strM)
	}
	return 0
}

func (m mapView) get(k string) (any, bool) {
	switch m.kind {
	case mapOMap:
		return m.om.Get(k)
	case mapAny:
		v, ok := m.anyM[k]
		return v, ok
	case mapStr:
		v, ok := m.strM[k]
		return v, ok
	}
	return nil, false
}

// keys returns the mapping's keys in deterministic order (*OMap
// insertion order, plain Go maps sorted lexicographically).
func (m mapView) keys() []string {
	switch m.kind {
	case mapOMap:
		return m.om.Keys()
	case mapAny:
		return slices.Sorted(maps.Keys(m.anyM))
	case mapStr:
		return slices.Sorted(maps.Keys(m.strM))
	}
	return nil
}

func (m mapView) keysAny() []any {
	keys := m.keys()
	if len(keys) == 0 {
		return nil
	}
	out := make([]any, len(keys))
	for i, k := range keys {
		out[i] = k
	}
	return out
}
