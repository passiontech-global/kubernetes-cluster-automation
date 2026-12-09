// pv_test.go — tests for kube.PVPinnedNodes OR-of-AND NodeSelectorTerms resolution.
package kube

import (
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
)

func TestPVPinnedNodes(t *testing.T) {
	if got := PVPinnedNodes(nil); got != nil {
		t.Fatalf("PVPinnedNodes(nil) = %v, want nil", got)
	}
	if got := PVPinnedNodes(&corev1.PersistentVolume{}); got != nil {
		t.Fatalf("PVPinnedNodes(empty) = %v, want nil", got)
	}

	// Single term with ANDed hostname expressions -> intersection.
	// Multiple terms -> ORed union preserving order and deduplicating.
	pv := &corev1.PersistentVolume{
		Spec: corev1.PersistentVolumeSpec{
			NodeAffinity: &corev1.VolumeNodeAffinity{
				Required: &corev1.NodeSelector{
					NodeSelectorTerms: []corev1.NodeSelectorTerm{
						{
							MatchExpressions: []corev1.NodeSelectorRequirement{
								{Key: corev1.LabelHostname, Operator: corev1.NodeSelectorOpIn, Values: []string{"node-a", "node-b", "node-a"}},
								{Key: corev1.LabelHostname, Operator: corev1.NodeSelectorOpIn, Values: []string{"node-b", "node-c"}},
							},
						},
						{
							MatchExpressions: []corev1.NodeSelectorRequirement{
								{Key: corev1.LabelHostname, Operator: corev1.NodeSelectorOpIn, Values: []string{"node-b", "node-d"}},
							},
						},
					},
				},
			},
		},
	}
	got := PVPinnedNodes(pv)
	want := []string{"node-b", "node-d"}
	if !slices.Equal(got, want) {
		t.Fatalf("PVPinnedNodes(OR-of-AND) = %v, want %v", got, want)
	}

	// Any term lacking a hostname In constraint must fail closed (return nil).
	unpinnedTermPV := &corev1.PersistentVolume{
		Spec: corev1.PersistentVolumeSpec{
			NodeAffinity: &corev1.VolumeNodeAffinity{
				Required: &corev1.NodeSelector{
					NodeSelectorTerms: []corev1.NodeSelectorTerm{
						{
							MatchExpressions: []corev1.NodeSelectorRequirement{
								{Key: corev1.LabelHostname, Operator: corev1.NodeSelectorOpIn, Values: []string{"node-a"}},
							},
						},
						{
							MatchExpressions: []corev1.NodeSelectorRequirement{
								{Key: corev1.LabelTopologyZone, Operator: corev1.NodeSelectorOpIn, Values: []string{"eu-central-1"}},
							},
						},
					},
				},
			},
		},
	}
	if got := PVPinnedNodes(unpinnedTermPV); got != nil {
		t.Fatalf("PVPinnedNodes(unpinned term) = %v, want nil", got)
	}
}
