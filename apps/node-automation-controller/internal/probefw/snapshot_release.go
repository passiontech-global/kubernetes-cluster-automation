// snapshot_release.go — sweep-phase release of heavy memoized slices
// (events, jobs, replicaSets, secretMeta, unstructReads) once the last
// consuming check in the ordered sweep finishes.
package probefw

import (
	"context"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// SweepSliceKind identifies a heavy memoized slice family on sweepSnapshot
// eligible for early mid-sweep release once its last consuming check completes.
type SweepSliceKind uint8

const (
	SliceEvents SweepSliceKind = iota
	SliceJobs
	SliceReplicaSets
	SliceSecretMeta
	SliceUnstructReads
	SliceCRDs
	SliceEndpoints
	SliceConfigMapMeta
)

// SweepReleasePlan maps each ordered sweep check index to the heavy snapshot
// slices whose last consuming check sits at that index.
type SweepReleasePlan struct {
	atIndex map[int][]SweepSliceKind
}

// NewSweepReleasePlan builds a release schedule over the ordered checkNames
// roster from consumers (check name -> consumed slice kinds). Only checks
// present in checkNames are considered, so disabled or -modules-filtered
// rosters automatically compute accurate release points.
func NewSweepReleasePlan(checkNames []string, consumers map[string][]SweepSliceKind) *SweepReleasePlan {
	if len(checkNames) == 0 || len(consumers) == 0 {
		return nil
	}
	lastIdx := map[SweepSliceKind]int{}
	for idx, name := range checkNames {
		for _, kind := range consumers[name] {
			lastIdx[kind] = idx
		}
	}
	if len(lastIdx) == 0 {
		return nil
	}
	atIndex := make(map[int][]SweepSliceKind, len(lastIdx))
	for kind, idx := range lastIdx {
		atIndex[idx] = append(atIndex[idx], kind)
	}
	return &SweepReleasePlan{atIndex: atIndex}
}

// ReleaseAfterCheck releases any heavy snapshot slices whose last consuming
// check in the ordered sweep (completedIdx, with all indices <= completedIdx
// completed) has finished. Safe to call on nil plan or non-sweep ctx.
func ReleaseAfterCheck(ctx context.Context, plan *SweepReleasePlan, completedIdx int) {
	if plan == nil || ctx == nil {
		return
	}
	kinds := plan.atIndex[completedIdx]
	if len(kinds) == 0 {
		return
	}
	s, ok := ctx.Value(sweepCtxKey{}).(*sweepSnapshot)
	if !ok {
		return
	}
	for _, kind := range kinds {
		s.releaseSlice(kind)
	}
}

func (s *sweepSnapshot) releaseSlice(kind SweepSliceKind) {
	switch kind {
	case SliceEvents:
		s.events.verifyAndReset()
	case SliceJobs:
		s.jobs.verifyAndReset()
		s.jobsIdx.reset()
	case SliceReplicaSets:
		s.replicaSets.verifyAndReset()
		s.typedReplicaSets.verifyAndReset()
		s.replicaSetsIdx.reset()
	case SliceSecretMeta:
		s.secretMeta.verifyAndReset()
		s.helmSecretMeta.verifyAndReset()
	case SliceUnstructReads:
		s.verifyAndResetUnstructs()
	case SliceCRDs:
		s.crds.verifyAndReset()
	case SliceEndpoints:
		s.endpoints.verifyAndReset()
	case SliceConfigMapMeta:
		s.configMapMeta.verifyAndReset()
	}
}

func (s *sweepSnapshot) verifyAndResetUnstructs() {
	s.muUnstructs.Lock()
	if len(s.unstructReads) == 0 {
		s.muUnstructs.Unlock()
		return
	}
	memos := make([]*memo[[]unstructured.Unstructured], 0, len(s.unstructReads))
	for _, m := range s.unstructReads {
		memos = append(memos, m)
	}
	s.unstructReads = nil
	s.muUnstructs.Unlock()
	for _, m := range memos {
		m.verifyAndReset()
	}
}
