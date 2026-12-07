// state_persist.go — compact JSON snapshot/hydration of heal.Budget
// and heal.TargetBreaker for cross-restart and leader-failover
// continuity via a dedicated sibling Lease annotation (<4 KiB).
package heal

import (
	json "encoding/json/v2"
	"fmt"
	"time"
)

// MaxPersistedStateBytes caps the serialized heal-state annotation
// payload strictly below 4 KiB so Lease updates stay lightweight.
const MaxPersistedStateBytes = 4096

const persistedStateVersion = 1

// PersistedState is the JSON payload stored on the sibling
// node-automation-controller-heal-state Lease annotation.
type PersistedState struct {
	Version int                     `json:"v"`
	Budget  []int64                 `json:"b,omitempty"`
	Breaker []PersistedBreakerEntry `json:"k,omitempty"`
}

// MarshalState serializes p's active Budget and TargetBreaker windows
// as compact JSON strictly smaller than MaxPersistedStateBytes.
func (p *Policy) MarshalState(now time.Time) ([]byte, error) {
	if p == nil {
		p = &defaultPolicy
	}
	state := PersistedState{Version: persistedStateVersion}
	if b := p.budget.Load(); b != nil {
		stamps := b.Snapshot(now)
		if len(stamps) > 0 {
			state.Budget = make([]int64, len(stamps))
			for i, t := range stamps {
				state.Budget[i] = t.UnixNano()
			}
		}
	}
	if br := p.breaker.Load(); br != nil {
		state.Breaker = br.Snapshot(now)
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return nil, fmt.Errorf("marshal heal state: %w", err)
	}
	// Bound payload strictly under 4 KiB by trimming stalest breaker
	// entries first (Snapshot sorts newest-activity-first), then oldest
	// budget stamps if ever needed.
	for len(raw) >= MaxPersistedStateBytes && len(state.Breaker) > 0 {
		state.Breaker = state.Breaker[:len(state.Breaker)-1]
		raw, err = json.Marshal(state)
		if err != nil {
			return nil, fmt.Errorf("marshal bounded heal state: %w", err)
		}
	}
	for len(raw) >= MaxPersistedStateBytes && len(state.Budget) > 0 {
		state.Budget = state.Budget[1:]
		raw, err = json.Marshal(state)
		if err != nil {
			return nil, fmt.Errorf("marshal bounded heal state: %w", err)
		}
	}
	return raw, nil
}

// HydrateState restores Budget and TargetBreaker windows from compact
// JSON previously produced by MarshalState without firing change hooks.
func (p *Policy) HydrateState(data []byte, now time.Time) error {
	if len(data) == 0 {
		return nil
	}
	var state PersistedState
	if err := json.Unmarshal(data, &state); err != nil {
		return fmt.Errorf("unmarshal heal state: %w", err)
	}
	if state.Version != persistedStateVersion {
		return fmt.Errorf("unsupported heal state version %d", state.Version)
	}
	if p == nil {
		p = &defaultPolicy
	}
	if b := p.budget.Load(); b != nil {
		stamps := make([]time.Time, len(state.Budget))
		for i, ns := range state.Budget {
			stamps[i] = time.Unix(0, ns).UTC()
		}
		b.Hydrate(stamps, now)
	}
	if br := p.breaker.Load(); br != nil {
		br.Hydrate(state.Breaker, now)
	}
	return nil
}

// MarshalState serializes DefaultPolicy()'s Budget and TargetBreaker.
func MarshalState(now time.Time) ([]byte, error) {
	return defaultPolicy.MarshalState(now)
}

// HydrateState restores DefaultPolicy()'s Budget and TargetBreaker.
func HydrateState(data []byte, now time.Time) error {
	return defaultPolicy.HydrateState(data, now)
}
