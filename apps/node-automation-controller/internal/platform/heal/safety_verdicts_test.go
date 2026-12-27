package heal

import (
	"slices"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestSafetyVerdictsCrossProcessRoundTripAndFailClosed(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)

	// Auditor side produces all 4 safety verdicts.
	auditor := NewPolicy()
	auditor.ConfigurePartitionGuard(PartitionGuardConfig{Enabled: true, Now: func() time.Time { return now }})
	auditor.SetStatefulDrainSafe(false, []string{"cnpg/db-1 degraded"}, now)
	auditor.SetRegistryAuthDegraded([]string{"ghcr.io"}, now)
	auditor.TripControlPlane("etcd_quorum_lost", 15*time.Minute, now)

	payload, err := auditor.MarshalSafetyVerdicts(now, []string{StormSignalAPIServerRelist, StormSignalImagePull})
	if err != nil {
		t.Fatalf("MarshalSafetyVerdicts: %v", err)
	}

	// Healer side requires cross-process safety verdicts and starts cold -> ALL 4 gates fail CLOSED!
	healer := NewPolicy()
	healer.ConfigurePartitionGuard(PartitionGuardConfig{Enabled: true, Now: func() time.Time { return now }})
	healer.RequireCrossProcessSafety(15 * time.Minute)

	podGHCR := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web-1"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "ghcr.io/org/app:v1"}}},
	}
	podDocker := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web-2"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "docker.io/library/nginx:1"}}},
	}

	if safe, reasons := healer.IsStatefulDrainSafeAt(now, 15*time.Minute); safe || len(reasons) == 0 {
		t.Fatalf("cold healer StatefulDrainSafe = (%v, %v), want fail-closed", safe, reasons)
	}
	if !healer.RegistryFreezeBlocksPod(podDocker, now) {
		t.Fatal("cold healer RegistryFreezeBlocksPod must fail closed")
	}
	if frozen, reason := healer.PartitionFrozen(); !frozen || reason != ReasonSafetyVerdictsStale {
		t.Fatalf("cold healer PartitionFrozen = (%v, %q), want (true, %q)", frozen, reason, ReasonSafetyVerdictsStale)
	}
	if storms := healer.ActiveStormSignals(now); !slices.Contains(storms, StormSignalSafetyVerdictsStale) {
		t.Fatalf("cold healer ActiveStormSignals = %v, want %q", storms, StormSignalSafetyVerdictsStale)
	}

	// Hydrate auditor verdicts into healer -> all 4 gates reflect exact auditor state.
	if err := healer.HydrateSafetyVerdicts(payload, now); err != nil {
		t.Fatalf("HydrateSafetyVerdicts: %v", err)
	}
	if safe, reasons := healer.IsStatefulDrainSafeAt(now, 15*time.Minute); safe || !slices.Contains(reasons, "cnpg/db-1 degraded") {
		t.Fatalf("hydrated StatefulDrainSafe = (%v, %v), want false + cnpg/db-1 degraded", safe, reasons)
	}
	if !healer.RegistryFreezeBlocksPod(podGHCR, now) {
		t.Fatal("hydrated healer must block ghcr.io pod")
	}
	if healer.RegistryFreezeBlocksPod(podDocker, now) {
		t.Fatal("hydrated healer must allow non-degraded docker.io pod when fresh")
	}
	if frozen, reason := healer.PartitionFrozen(); !frozen || reason != "etcd_quorum_lost" {
		t.Fatalf("hydrated PartitionFrozen = (%v, %q), want (true, etcd_quorum_lost)", frozen, reason)
	}
	storms := healer.ActiveStormSignals(now)
	if !slices.Contains(storms, StormSignalAPIServerRelist) || !slices.Contains(storms, StormSignalImagePull) {
		t.Fatalf("hydrated ActiveStormSignals = %v, want relist + image-pull", storms)
	}

	// Clean sweep published by auditor -> healer clears all 4 gates.
	cleanAt := now.Add(time.Minute)
	auditor.SetStatefulDrainSafe(true, nil, cleanAt)
	auditor.SetRegistryAuthDegraded(nil, cleanAt)
	auditor.partition.Load().SyncExternalCPTrips(nil, cleanAt)
	cleanPayload, err := auditor.MarshalSafetyVerdicts(cleanAt, nil)
	if err != nil {
		t.Fatalf("MarshalSafetyVerdicts(clean): %v", err)
	}
	if err := healer.HydrateSafetyVerdicts(cleanPayload, cleanAt); err != nil {
		t.Fatalf("HydrateSafetyVerdicts(clean): %v", err)
	}
	if safe, reasons := healer.IsStatefulDrainSafeAt(cleanAt, 15*time.Minute); !safe || len(reasons) != 0 {
		t.Fatalf("clean StatefulDrainSafe = (%v, %v), want safe", safe, reasons)
	}
	if healer.RegistryFreezeBlocksPod(podGHCR, cleanAt) {
		t.Fatal("clean healer must unblock ghcr.io pod")
	}
	if frozen, reason := healer.PartitionFrozen(); frozen {
		t.Fatalf("clean PartitionFrozen = (%v, %q), want false", frozen, reason)
	}

	// Verdict ages past 15m -> ALL 4 gates fail CLOSED again!
	staleAt := cleanAt.Add(16 * time.Minute)
	if safe, _ := healer.IsStatefulDrainSafeAt(staleAt, 15*time.Minute); safe {
		t.Fatal("stale healer StatefulDrainSafe must fail closed")
	}
	if !healer.RegistryFreezeBlocksPod(podDocker, staleAt) {
		t.Fatal("stale healer RegistryFreezeBlocksPod must fail closed")
	}
	if storms := healer.ActiveStormSignals(staleAt); !slices.Contains(storms, StormSignalSafetyVerdictsStale) {
		t.Fatalf("stale healer ActiveStormSignals = %v, want %q", storms, StormSignalSafetyVerdictsStale)
	}
}

func TestHydrateSafetyVerdictsUnobservedStatefulQuorumFailsClosed(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)

	// Fresh auditor before P07 has run its first sweep: Observed == false.
	auditor := NewPolicy()
	payload, err := auditor.MarshalSafetyVerdicts(now, nil)
	if err != nil {
		t.Fatalf("MarshalSafetyVerdicts: %v", err)
	}

	healer := NewPolicy()
	healer.RequireCrossProcessSafety(15 * time.Minute)
	if err := healer.HydrateSafetyVerdicts(payload, now); err != nil {
		t.Fatalf("HydrateSafetyVerdicts: %v", err)
	}

	// Must NOT fabricate Safe=true before auditor observes P07!
	safe, reasons := healer.IsStatefulDrainSafeAt(now.Add(10*time.Second), 15*time.Minute)
	if safe {
		t.Fatalf("unobserved StatefulQuorum must fail closed, got safe=true reasons=%v", reasons)
	}
	if !slices.Contains(reasons, ReasonStatefulQuorumUnobserved) {
		t.Fatalf("reasons = %v, want %q", reasons, ReasonStatefulQuorumUnobserved)
	}

	// Once auditor runs P07 and publishes Safe=true, healer unblocks.
	obsAt := now.Add(time.Minute)
	auditor.SetStatefulDrainSafe(true, nil, obsAt)
	obsPayload, err := auditor.MarshalSafetyVerdicts(obsAt, nil)
	if err != nil {
		t.Fatalf("MarshalSafetyVerdicts(observed): %v", err)
	}
	if err := healer.HydrateSafetyVerdicts(obsPayload, obsAt); err != nil {
		t.Fatalf("HydrateSafetyVerdicts(observed): %v", err)
	}
	if safe, reasons := healer.IsStatefulDrainSafeAt(obsAt.Add(5*time.Second), 15*time.Minute); !safe || len(reasons) != 0 {
		t.Fatalf("observed Safe=true StatefulDrainSafeAt = (%v, %v), want (true, nil)", safe, reasons)
	}
}
