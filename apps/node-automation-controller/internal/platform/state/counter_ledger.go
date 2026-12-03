// counter_ledger.go — CounterSeriesLedger: retires emitted Prometheus
// CounterVec label tuples after two consecutive absences from a complete
// cluster census (node rotation cleanup).
package state

import (
	"slices"
	"strings"
)

// CounterSeriesLedger tracks which CounterVec label tuples were emitted per
// entity key (e.g. node name) so entity deletion retires stale series on the
// second consecutive missed complete sweep.
type CounterSeriesLedger struct {
	live   map[string]map[string][]string // entity -> joined tuple -> label values
	missed map[string]struct{}            // entities absent from the previous complete sweep
}

// Mark records that entity emitted the given CounterVec labelValues tuple and
// clears any prior absence mark for entity.
func (l *CounterSeriesLedger) Mark(entity string, labelValues ...string) {
	if l.live == nil {
		l.live = map[string]map[string][]string{}
	}
	series := l.live[entity]
	if series == nil {
		series = map[string][]string{}
		l.live[entity] = series
	}
	k := strings.Join(labelValues, "\x00")
	series[k] = slices.Clone(labelValues)
	delete(l.missed, entity)
}

// Reconcile folds one complete sweep's entity census into the ledger: seen
// entities stay armed, a first absence is carried into missed, and a second
// consecutive absence deletes every recorded label tuple for that entity
// through del. Returns the number of retired entities.
func (l *CounterSeriesLedger) Reconcile(present map[string]bool,
	del func(labelValues ...string) bool) int {
	retired := 0
	for entity, series := range l.live {
		if present[entity] {
			delete(l.missed, entity)
			continue
		}
		if _, missedBefore := l.missed[entity]; missedBefore {
			for _, lv := range series {
				del(lv...)
			}
			retired++
			delete(l.live, entity)
			delete(l.missed, entity)
			continue
		}
		if l.missed == nil {
			l.missed = map[string]struct{}{}
		}
		l.missed[entity] = struct{}{}
	}
	return retired
}
