package npd

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
)

func TestSeedConditions(t *testing.T) {
	m := &Monitor{}
	m.SeedConditions([]corev1.NodeCondition{
		{Type: condKernelDeadlock, Status: corev1.ConditionTrue, Message: "hung task"},
		{Type: condReadonlyFS, Status: corev1.ConditionTrue, Message: "ro mount"},
	})
	if !m.seeded || !m.kernelDeadlock || m.kernelDeadlockMsg != "hung task" || !m.kernelDeadlockEventSent {
		t.Fatalf("unexpected deadlock state after SeedConditions: %+v", m)
	}
	if !m.readonlyFS || m.readonlyFSMsg != "ro mount" {
		t.Fatalf("unexpected readonlyFS state after SeedConditions: %+v", m)
	}

	// Second call is a no-op because m.seeded is true.
	m.kernelDeadlock = false
	m.SeedConditions([]corev1.NodeCondition{
		{Type: condKernelDeadlock, Status: corev1.ConditionTrue, Message: "second"},
	})
	if m.kernelDeadlock {
		t.Fatal("expected second SeedConditions call to be ignored")
	}
}

func TestResetSeededForReboot(t *testing.T) {
	m := &Monitor{}
	m.ResetSeededForReboot()
	m.SeedConditions([]corev1.NodeCondition{
		{Type: condKernelDeadlock, Status: corev1.ConditionTrue, Message: "pre-reboot deadlock"},
		{Type: condReadonlyFS, Status: corev1.ConditionTrue, Message: "pre-reboot ro"},
	})
	if !m.seeded || m.kernelDeadlock || m.readonlyFS {
		t.Fatalf("expected ResetSeededForReboot to suppress pre-reboot seeding, got %+v", m)
	}

	// Post-boot state already latched on the monitor is preserved.
	m2 := &Monitor{kernelDeadlock: true, kernelDeadlockMsg: "post-boot"}
	m2.ResetSeededForReboot()
	if !m2.kernelDeadlock || m2.kernelDeadlockMsg != "post-boot" {
		t.Fatalf("expected post-boot deadlock state preserved, got %+v", m2)
	}
}
