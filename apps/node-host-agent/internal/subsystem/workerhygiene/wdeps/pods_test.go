// pods_test.go — the pod-level helpers: the API-side verdicts
// (PVC consumer, mirror pod, Ready condition) and the verified
// force-delete with its NPD-contract log line.
package wdeps_test

import (
	"context"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

// TestPodHasPVC — PVC AND generic ephemeral volumes both count
// (same dual-mount risk class).
func TestPodHasPVC(t *testing.T) {
	pvcPod := &corev1.Pod{Spec: corev1.PodSpec{Volumes: []corev1.Volume{{
		Name: "data",
		VolumeSource: corev1.VolumeSource{
			PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "pvc"},
		},
	}}}}
	if !wdeps.PodHasPVC(pvcPod) {
		t.Fatal("PVC consumer reported clean")
	}
	ephemeralPod := &corev1.Pod{Spec: corev1.PodSpec{Volumes: []corev1.Volume{{
		Name: "scratch",
		VolumeSource: corev1.VolumeSource{
			Ephemeral: &corev1.EphemeralVolumeSource{},
		},
	}}}}
	if !wdeps.PodHasPVC(ephemeralPod) {
		t.Fatal("ephemeral consumer reported clean")
	}
	plain := &corev1.Pod{Spec: corev1.PodSpec{Volumes: []corev1.Volume{{
		Name: "cfg",
		VolumeSource: corev1.VolumeSource{
			ConfigMap: &corev1.ConfigMapVolumeSource{},
		},
	}}}}
	if wdeps.PodHasPVC(plain) {
		t.Fatal("configmap-only pod reported as PVC consumer")
	}
	if wdeps.PodHasPVC(&corev1.Pod{}) {
		t.Fatal("volume-less pod reported as PVC consumer")
	}
}

// TestIsMirrorPod — kubelet-static mirror pods carry the config
// annotation.
func TestIsMirrorPod(t *testing.T) {
	mirror := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Annotations: map[string]string{"kubernetes.io/config.mirror": "abc"},
	}}
	if !wdeps.IsMirrorPod(mirror) {
		t.Fatal("mirror pod not detected")
	}
	if wdeps.IsMirrorPod(&corev1.Pod{}) {
		t.Fatal("plain pod detected as mirror")
	}
}

// TestPodReady — the Ready condition verdict, absent conditions are
// not ready.
func TestPodReady(t *testing.T) {
	ready := &corev1.Pod{Status: corev1.PodStatus{Conditions: []corev1.PodCondition{
		{Type: corev1.PodReady, Status: corev1.ConditionTrue},
	}}}
	if !wdeps.PodReady(ready) {
		t.Fatal("Ready=True pod reported not ready")
	}
	notReady := &corev1.Pod{Status: corev1.PodStatus{Conditions: []corev1.PodCondition{
		{Type: corev1.PodReady, Status: corev1.ConditionFalse},
	}}}
	if wdeps.PodReady(notReady) {
		t.Fatal("Ready=False pod reported ready")
	}
	other := &corev1.Pod{Status: corev1.PodStatus{Conditions: []corev1.PodCondition{
		{Type: corev1.PodInitialized, Status: corev1.ConditionTrue},
	}}}
	if wdeps.PodReady(other) {
		t.Fatal("no Ready condition must read not ready")
	}
	if wdeps.PodReady(&corev1.Pod{}) {
		t.Fatal("condition-less pod reported ready")
	}
}

// TestForceDeletePod — the API delete carries grace 0 + Background
// propagation, and the NPD-contract log line lands with the
// termination age off the seams clock.
func TestForceDeletePod(t *testing.T) {
	e := fixture(t)
	p := e.TerminatingPod("stuck", "default", wdepstest.UIDA, 20*time.Minute)
	p.UID = types.UID(wdepstest.UIDA)
	if _, err := e.CS.CoreV1().Pods("default").Create(context.Background(), p, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}

	if err := e.D.ForceDeletePod(context.Background(), p); err != nil {
		t.Fatalf("ForceDeletePod: %v", err)
	}
	deletes := wdepstest.DeleteActions(e.CS)
	if len(deletes) != 1 {
		t.Fatalf("deletes=%d want 1", len(deletes))
	}
	opts := deletes[0].GetDeleteOptions()
	if opts.GracePeriodSeconds == nil || *opts.GracePeriodSeconds != 0 {
		t.Fatalf("grace=%v want 0", opts.GracePeriodSeconds)
	}
	if opts.PropagationPolicy == nil || *opts.PropagationPolicy != metav1.DeletePropagationBackground {
		t.Fatalf("propagation=%v want Background", opts.PropagationPolicy)
	}
	if deletes[0].GetName() != "stuck" {
		t.Fatalf("deleted name=%q", deletes[0].GetName())
	}
	log := e.LogLines(t)
	if !strings.Contains(log, "POD-TEARDOWN-FORCE-DELETE: force-delete pod default/stuck (uid 11111111)") ||
		!strings.Contains(log, "- Terminating 1200s, zero live tasks") {
		t.Fatalf("missing contract log line:\n%s", log)
	}
}

func TestCanEvictPod(t *testing.T) {
	isController := true
	plain := func() *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "app",
				Name:      "worker",
				OwnerReferences: []metav1.OwnerReference{{
					Kind:       "ReplicaSet",
					Name:       "worker-rs",
					Controller: &isController,
				}},
			},
		}
	}

	if !wdeps.CanEvictPod(plain(), wdeps.EvictPolicy{RequireController: true, RejectMirror: true, RejectPVC: true}) {
		t.Fatal("plain controller-owned pod should be evictable")
	}
	if wdeps.CanEvictPod(nil, wdeps.EvictPolicy{}) {
		t.Fatal("nil pod must not be evictable")
	}

	term := plain()
	now := metav1.Now()
	term.DeletionTimestamp = &now
	if wdeps.CanEvictPod(term, wdeps.EvictPolicy{}) {
		t.Fatal("terminating pod must not be evictable")
	}

	protNS := plain()
	protNS.Namespace = "kube-system"
	if wdeps.CanEvictPod(protNS, wdeps.EvictPolicy{AllowStatefulOwner: true}) {
		t.Fatal("protected namespace pod must not be evictable")
	}

	crit := plain()
	crit.Spec.PriorityClassName = "system-node-critical"
	if wdeps.CanEvictPod(crit, wdeps.EvictPolicy{AllowStatefulOwner: true}) {
		t.Fatal("critical priority pod must not be evictable")
	}

	db := plain()
	db.Labels = map[string]string{"cnpg.io/instanceRole": "primary"}
	if wdeps.CanEvictPod(db, wdeps.EvictPolicy{AllowStatefulOwner: true}) {
		t.Fatal("DB quorum pod must not be evictable")
	}

	sts := plain()
	sts.OwnerReferences[0].Kind = "StatefulSet"
	if wdeps.CanEvictPod(sts, wdeps.EvictPolicy{}) {
		t.Fatal("StatefulSet pod must not be evictable when AllowStatefulOwner=false")
	}
	if !wdeps.CanEvictPod(sts, wdeps.EvictPolicy{AllowStatefulOwner: true}) {
		t.Fatal("StatefulSet pod should be evictable when AllowStatefulOwner=true")
	}

	ds := plain()
	ds.OwnerReferences[0].Kind = "DaemonSet"
	if !wdeps.OwnedByDaemonSet(ds) || !wdeps.IsEvictProtectedPod(ds) {
		t.Fatal("DaemonSet pod must be OwnedByDaemonSet and IsEvictProtectedPod")
	}
	if wdeps.OwnedByStatefulSet(ds) {
		t.Fatal("DaemonSet must not be in StatefulOwnerKinds")
	}
	if wdeps.CanEvictPod(ds, wdeps.EvictPolicy{AllowStatefulOwner: true}) {
		t.Fatal("DaemonSet pod must never be evictable even when AllowStatefulOwner=true")
	}

	bare := plain()
	bare.OwnerReferences = nil
	if wdeps.CanEvictPod(bare, wdeps.EvictPolicy{RequireController: true}) {
		t.Fatal("ownerless pod must not be evictable when RequireController=true")
	}
	if !wdeps.CanEvictPod(bare, wdeps.EvictPolicy{}) {
		t.Fatal("ownerless pod should be evictable when RequireController=false")
	}

	mirror := plain()
	mirror.Annotations = map[string]string{corev1.MirrorPodAnnotationKey: "hash"}
	if wdeps.CanEvictPod(mirror, wdeps.EvictPolicy{RejectMirror: true}) {
		t.Fatal("mirror pod must not be evictable when RejectMirror=true")
	}

	pvc := plain()
	pvc.Spec.Volumes = []corev1.Volume{{
		Name: "data",
		VolumeSource: corev1.VolumeSource{
			PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "pvc"},
		},
	}}
	if wdeps.CanEvictPod(pvc, wdeps.EvictPolicy{RejectPVC: true}) {
		t.Fatal("PVC pod must not be evictable when RejectPVC=true")
	}
}

func TestWdepsDeletePodNilClientAndNilDeletionTimestampNoPanic(t *testing.T) {
	e := fixture(t)
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "pod-a",
			Namespace: "default",
			UID:       types.UID(wdepstest.UIDA),
		},
	}

	// Valid client + nil DeletionTimestamp must not panic.
	if _, err := e.CS.CoreV1().Pods("default").Create(context.Background(), pod, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := e.D.ForceDeletePod(context.Background(), pod); err != nil {
		t.Fatalf("ForceDeletePod with nil DeletionTimestamp: %v", err)
	}

	// Nil Client must return error and not panic or log POD-TEARDOWN-FORCE-DELETE.
	e2 := fixture(t)
	e2.D.Cfg.Client = nil
	if err := e2.D.ForceDeletePod(context.Background(), pod); err == nil {
		t.Fatal("ForceDeletePod with Client=nil expected error")
	}
	if strings.Contains(e2.LogLines(t), "POD-TEARDOWN-FORCE-DELETE") {
		t.Fatalf("unexpected POD-TEARDOWN-FORCE-DELETE log when Client=nil:\n%s", e2.LogLines(t))
	}
	if err := e2.D.DeletePodGraceful(context.Background(), pod); err == nil {
		t.Fatal("DeletePodGraceful with Client=nil expected error")
	}
	var nilDeps *wdeps.Deps
	if err := nilDeps.ForceDeletePod(context.Background(), pod); err == nil {
		t.Fatal("nil Deps ForceDeletePod expected error")
	}
	if err := nilDeps.DeletePodGraceful(context.Background(), pod); err == nil {
		t.Fatal("nil Deps DeletePodGraceful expected error")
	}
}
