// objects.go — shared object lifecycle and set-parsing helpers:
// ParseCommaSet, UIDDeleteOptions, and ConfirmAbsent.
package kube

import (
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

// ParseCommaSet splits a comma-separated value into a trimmed,
// non-empty name set. Order is not preserved (set semantics); an
// empty or absent value yields a non-nil empty map so callers may
// insert directly without nil-map panics.
func ParseCommaSet(s string) map[string]bool {
	set := envx.ParseCommaSet(s)
	if set == nil {
		return map[string]bool{}
	}
	return set
}

// UIDDeleteOptions builds DeleteOptions carrying a UID precondition:
// the apiserver rejects the delete if the live object's UID differs
// from the listed/vetted one. propagation is the desired
// DeletionPropagation policy (metav1.DeletePropagationBackground,
// ...Foreground, ...Orphan); pass "" to leave the policy unset and
// take the apiserver default.
func UIDDeleteOptions(uid types.UID, propagation metav1.DeletionPropagation) metav1.DeleteOptions {
	opts := metav1.DeleteOptions{
		Preconditions: &metav1.Preconditions{UID: &uid},
	}
	if propagation != "" {
		opts.PropagationPolicy = &propagation
	}
	return opts
}

// ConfirmAbsent classifies the error from a caller's
// resource-specific live Get into the three-way re-confirm
// verdict:
//
//	gone=true, err=nil   — the apiserver confirmed NotFound; the
//	                       snapshot's absence verdict stands and the
//	                       UID-preconditioned delete may proceed.
//	gone=false, err!=nil — the confirm itself failed (API flap,
//	                       timeout). The caller must keep the object
//	                       (fail closed) and may IncError — a
//	                       tolerated failure, retried next sweep.
//	gone=false, err=nil  — the Get succeeded: the object still
//	                       exists and the snapshot was stale.
func ConfirmAbsent(getErr error) (gone bool, err error) {
	switch {
	case apierrors.IsNotFound(getErr):
		return true, nil
	case getErr != nil:
		return false, getErr
	default:
		return false, nil
	}
}
