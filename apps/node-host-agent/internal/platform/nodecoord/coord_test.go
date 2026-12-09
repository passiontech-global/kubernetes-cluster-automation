// coord_test.go — the L1↔L3 coordination protocol: cached
// Cluster→Node verdicts, nodes/status + pod stamp writes, and the
// two maintenance gates: HoldLocalAction fails CLOSED on API
// errors (404 alone fails open — destructive heals must never run
// mid-drain) while HoldEmergencyHeal fails OPEN and holds only on
// positively-known maintenance.
package nodecoord

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func TestMaintenanceActiveStamp(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	var gets int
	c := &Coord{
		Now: func() time.Time { return now },
		GetAnnos: func(context.Context) (map[string]string, error) {
			gets++
			return map[string]string{
				nodecond.AnnoClusterMaintenanceUntil: now.Add(10 * time.Minute).Format(time.RFC3339),
			}, nil
		},
	}
	v, err := c.Maintenance(context.Background())
	if err != nil || !v.Active {
		t.Fatalf("verdict = %+v err=%v, want active", v, err)
	}
	// Second call inside CacheTTL must not re-read.
	if _, err := c.Maintenance(context.Background()); err != nil {
		t.Fatal(err)
	}
	if gets != 1 {
		t.Fatalf("gets = %d, want 1 (cache)", gets)
	}
	if !c.HoldLocalAction(context.Background()) {
		t.Fatal("HoldLocalAction false during active maintenance")
	}
}

func TestMaintenanceExpiredStamp(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	c := &Coord{
		Now: func() time.Time { return now },
		GetAnnos: func(context.Context) (map[string]string, error) {
			return map[string]string{
				nodecond.AnnoClusterMaintenanceUntil: now.Add(-time.Minute).Format(time.RFC3339),
			}, nil
		},
	}
	v, err := c.Maintenance(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if v.Active || v.MaintenanceUntil.IsZero() {
		t.Fatalf("verdict = %+v, want inactive with parsed stamp", v)
	}
	if c.HoldLocalAction(context.Background()) {
		t.Fatal("HoldLocalAction true on expired stamp")
	}
}

func TestMaintenanceKuredLock(t *testing.T) {
	c := &Coord{
		GetAnnos: func(context.Context) (map[string]string, error) {
			return map[string]string{nodecond.KuredLockAnno: "node-3"}, nil
		},
	}
	v, err := c.Maintenance(context.Background())
	if err != nil || !v.Active || !v.KuredLocked {
		t.Fatalf("verdict = %+v err=%v, want kured-locked active", v, err)
	}
}

// TestHoldLocalActionFailClosedOnError is the destructive-heal
// contract: a node WITH a Node object whose annotation read fails
// for any non-404 reason (network, timeout, 5xx) must HOLD —
// deleting pvc-* state or evicting pods mid-drain is unrecoverable.
// Only the 404 (standalone controller VM, no Node object) fails
// open, because maintenance is unverifiable there by construction.
func TestHoldLocalActionFailClosedOnError(t *testing.T) {
	notFound := apierrors.NewNotFound(
		schema.GroupResource{Resource: "nodes"}, "ctrl-vm")
	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"404":       {notFound, false},
		"connref":   {errors.New("connection refused"), true},
		"deadline":  {context.DeadlineExceeded, true},
		"forbidden": {apierrors.NewForbidden(schema.GroupResource{Resource: "nodes"}, "n", errors.New("rbac")), true},
		"unavail":   {apierrors.NewServiceUnavailable("apiserver gone"), true},
	} {
		c := &Coord{
			GetAnnos: func(context.Context) (map[string]string, error) {
				return nil, tc.err
			},
		}
		if got := c.HoldLocalAction(context.Background()); got != tc.want {
			t.Fatalf("%s: HoldLocalAction = %v, want %v", name, got, tc.want)
		}
	}
}

// TestHoldEmergencyHealFailsOpenOnError: the self-heal gate must
// never freeze controller/CNI recovery on an unreachable apiserver
// — with no positively-known maintenance it returns false.
func TestHoldEmergencyHealFailsOpenOnError(t *testing.T) {
	c := &Coord{
		GetAnnos: func(context.Context) (map[string]string, error) {
			return nil, errors.New("apiserver gone")
		},
	}
	if c.HoldEmergencyHeal(context.Background()) {
		t.Fatal("HoldEmergencyHeal must fail open with no confirmed state")
	}
}

// TestHoldEmergencyHealHoldsInsideConfirmedWindow: once a verdict
// confirmed a live MaintenanceUntil, an API failure keeps holding
// while now < lastMaintUntil — and fails open once the window
// lapses (unlike HoldLocalAction, which holds on ANY error).
func TestHoldEmergencyHealHoldsInsideConfirmedWindow(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	until := now.Add(10 * time.Minute)
	fail := false
	c := &Coord{
		Now: func() time.Time { return now },
		GetAnnos: func(context.Context) (map[string]string, error) {
			if fail {
				return nil, errors.New("apiserver gone")
			}
			return map[string]string{
				nodecond.AnnoClusterMaintenanceUntil: until.Format(time.RFC3339),
			}, nil
		},
	}
	if !c.HoldEmergencyHeal(context.Background()) {
		t.Fatal("want hold during confirmed window")
	}
	// API dies mid-window → still holds (confirmed window open).
	fail = true
	c.Now = func() time.Time { return now.Add(5 * time.Minute) }
	// Expire the read cache so the error path is exercised.
	c.cachedAt = now.Add(-2 * CacheTTL)
	if !c.HoldEmergencyHeal(context.Background()) {
		t.Fatal("want hold inside confirmed window despite API error")
	}
	// Window lapses → fail open.
	c.Now = func() time.Time { return until.Add(time.Minute) }
	c.cachedAt = now.Add(-2 * CacheTTL)
	if c.HoldEmergencyHeal(context.Background()) {
		t.Fatal("want fail-open after confirmed window lapses")
	}
}

// TestHoldEmergencyHealKuredSurvivesFlap: a SUCCESSFULLY READ kured
// drain lock keeps holding HoldEmergencyHeal through nodecond.KuredHealTTL
// (10m) of apiserver failure — a kured drain legitimately runs for
// minutes — then fails open.
func TestHoldEmergencyHealKuredSurvivesFlap(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	fail := false
	c := &Coord{
		Now: func() time.Time { return t0 },
		GetAnnos: func(context.Context) (map[string]string, error) {
			if fail {
				return nil, errors.New("apiserver gone")
			}
			return map[string]string{nodecond.KuredLockAnno: "node-3"}, nil
		},
	}
	if !c.HoldEmergencyHeal(context.Background()) {
		t.Fatal("want hold on confirmed kured lock")
	}
	// API dies 5m later — inside nodecond.KuredHealTTL the confirmed lock
	// still holds (cachedAt is forced stale so the error path runs).
	fail = true
	c.Now = func() time.Time { return t0.Add(5 * time.Minute) }
	c.cachedAt = t0.Add(-2 * CacheTTL)
	if !c.HoldEmergencyHeal(context.Background()) {
		t.Fatal("want hold through flap inside KuredHealTTL")
	}
	// Past the 10m window the unverifiable lock drops → fail open.
	c.Now = func() time.Time { return t0.Add(nodecond.KuredHealTTL + time.Minute) }
	c.cachedAt = t0.Add(-2 * CacheTTL)
	if c.HoldEmergencyHeal(context.Background()) {
		t.Fatal("want fail-open after KuredHealTTL of API failure")
	}
}

// TestMaintenanceErrorKeepsCachedFalse: the stale-while-error path
// must not overwrite a cached FALSE verdict with Active=true — an
// API error is not evidence of a hold.
func TestMaintenanceErrorKeepsCachedFalse(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	fail := false
	c := &Coord{
		Now: func() time.Time { return t0 },
		GetAnnos: func(context.Context) (map[string]string, error) {
			if fail {
				return nil, errors.New("apiserver gone")
			}
			return map[string]string{}, nil // no maintenance evidence
		},
	}
	if _, err := c.Maintenance(context.Background()); err != nil {
		t.Fatal(err)
	}
	fail = true
	c.Now = func() time.Time { return t0.Add(time.Minute) }
	c.cachedAt = t0.Add(-2 * CacheTTL)
	v, err := c.Maintenance(context.Background())
	if err == nil {
		t.Fatal("want the API error surfaced")
	}
	if v.Active {
		t.Fatalf("cached FALSE verdict promoted to Active on error: %+v", v)
	}
}

func TestStamps(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	var conds []StatusCondition
	var podAnno map[string]string
	var podNS, podName string
	c := &Coord{
		Now: func() time.Time { return now },
		PatchNodeStatus: func(_ context.Context, cond StatusCondition) error {
			conds = append(conds, cond)
			return nil
		},
		PatchPodAnno: func(_ context.Context, ns, name string, annos map[string]string) error {
			podNS, podName, podAnno = ns, name, annos
			return nil
		},
	}
	if err := c.StampLocalRemediation(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(conds) != 1 || conds[0].Type != nodecond.CondLocalRemediation ||
		conds[0].Status != "True" {
		t.Fatalf("remediation condition = %+v", conds)
	}
	if err := c.StampPodHealed(context.Background(), "kube-system", "coredns-abc"); err != nil {
		t.Fatal(err)
	}
	if podNS != "kube-system" || podName != "coredns-abc" {
		t.Fatalf("pod stamp target = %s/%s", podNS, podName)
	}
	if podAnno[nodecond.AnnoLastPodHealedAt] != now.UTC().Format(time.RFC3339) {
		t.Fatalf("healed stamp = %q", podAnno[nodecond.AnnoLastPodHealedAt])
	}
	// StampPodHealed must ALSO refresh the condition heartbeat.
	if len(conds) != 2 {
		t.Fatalf("conditions = %d, want 2 (remediation + healed heartbeat)", len(conds))
	}
}

// TestStampPodHealedPodPatchFailsStillStampsCondition: a missing
// pod (already gone) must not suppress the nodes/status refresh.
func TestStampPodHealedPodPatchFailsStillStampsCondition(t *testing.T) {
	var conds int
	notFound := apierrors.NewNotFound(
		schema.GroupResource{Resource: "pods"}, "gone")
	c := &Coord{
		PatchNodeStatus: func(context.Context, StatusCondition) error {
			conds++
			return nil
		},
		PatchPodAnno: func(context.Context, string, string, map[string]string) error {
			return notFound
		},
	}
	if err := c.StampPodHealed(context.Background(), "ns", "gone"); err != nil {
		t.Fatalf("404 pod patch must be silent, got %v", err)
	}
	if conds != 1 {
		t.Fatalf("condition stamps = %d, want 1", conds)
	}
}

// TestStampLocalRemediationIgnoresNode404: a standalone controller
// VM has no Node object — the status patch 404s and must be silent.
func TestStampLocalRemediationIgnoresNode404(t *testing.T) {
	notFound := apierrors.NewNotFound(
		schema.GroupResource{Resource: "nodes"}, "ctrl-vm")
	c := &Coord{
		PatchNodeStatus: func(context.Context, StatusCondition) error {
			return notFound
		},
	}
	if err := c.StampLocalRemediation(context.Background()); err != nil {
		t.Fatalf("404 node status patch must be silent, got %v", err)
	}
}

func TestStampNilSeam(t *testing.T) {
	c := &Coord{}
	if err := c.StampPodHealed(context.Background(), "ns", "p"); err == nil {
		t.Fatal("expected nil-seam error")
	}
}

func TestMaintenanceSingleflightPanicRecovers(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var calls int
	c := &Coord{
		GetAnnos: func(context.Context) (map[string]string, error) {
			calls++
			if calls == 1 {
				close(started)
				<-release
				panic("boom-fetch")
			}
			return map[string]string{nodecond.KuredLockAnno: "ok"}, nil
		},
	}

	waiterErr := make(chan error, 1)
	go func() {
		defer func() { _ = recover() }()
		_, _ = c.Maintenance(context.Background())
	}()
	<-started

	// Waiter joins the same singleflight.
	go func() {
		_, err := c.Maintenance(context.Background())
		waiterErr <- err
	}()
	// Give waiter a moment to block on <-f.done before panicking leader.
	time.Sleep(15 * time.Millisecond)
	close(release)

	select {
	case err := <-waiterErr:
		if err == nil {
			t.Fatal("waiter expected error from panicked leader")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waiter deadlocked after leader panicked")
	}

	// Subsequent call must start a new flight and succeed (c.flight cleared).
	v, err := c.Maintenance(context.Background())
	if err != nil || !v.KuredLocked {
		t.Fatalf("post-panic Maintenance = (%+v,%v), want KuredLocked=true", v, err)
	}
}

func TestMaintenanceSingleflightCaller1CancelDoesNotPoisonWaiter(t *testing.T) {
	started := make(chan struct{})
	proceed := make(chan struct{})
	c := &Coord{
		GetNode: func(ctx context.Context) (map[string]string, []string, error) {
			close(started)
			<-proceed
			if ctx.Err() != nil {
				return nil, nil, ctx.Err()
			}
			return nil, []string{nodecond.KuredRebootTaintKey}, nil
		},
	}

	ctx1, cancel1 := context.WithCancel(context.Background())
	go func() {
		_, _ = c.Maintenance(ctx1)
	}()
	<-started

	type res struct {
		v   Verdict
		err error
	}
	ch2 := make(chan res, 1)
	go func() {
		v, err := c.Maintenance(context.Background())
		ch2 <- res{v, err}
	}()
	time.Sleep(15 * time.Millisecond)
	cancel1()
	close(proceed)

	select {
	case r := <-ch2:
		if r.err != nil || !r.v.KuredLocked || !r.v.Active {
			t.Fatalf("caller 2 = (%+v,%v), want active KuredLocked", r.v, r.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("caller 2 timed out")
	}
}

func TestNewKubeStampLocalRemediationPreservesLastTransitionTime(t *testing.T) {
	origTransition := metav1.NewTime(time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC))
	origHeartbeat := metav1.NewTime(time.Date(2026, 1, 1, 10, 1, 0, 0, time.UTC))
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w1"},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{
				{
					Type:               corev1.NodeConditionType(nodecond.CondLocalRemediation),
					Status:             corev1.ConditionTrue,
					Reason:             "LocalSelfHeal",
					Message:            "old",
					LastHeartbeatTime:  origHeartbeat,
					LastTransitionTime: origTransition,
				},
			},
		},
	}
	cs := fake.NewClientset(node)
	c := NewKube("w1", cs)
	if err := c.StampLocalRemediation(context.Background()); err != nil {
		t.Fatal(err)
	}
	updated, err := cs.CoreV1().Nodes().Get(context.Background(), "w1", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var found *corev1.NodeCondition
	for i := range updated.Status.Conditions {
		if string(updated.Status.Conditions[i].Type) == nodecond.CondLocalRemediation {
			found = &updated.Status.Conditions[i]
			break
		}
	}
	if found == nil {
		t.Fatal("LocalRemediationInProgress condition missing after StampLocalRemediation")
	}
	if !found.LastTransitionTime.Time.Equal(origTransition.Time) {
		t.Fatalf("LastTransitionTime changed from %v to %v while Status remained True",
			origTransition.Time, found.LastTransitionTime.Time)
	}
	if !found.LastHeartbeatTime.Time.After(origHeartbeat.Time) {
		t.Fatalf("LastHeartbeatTime did not advance: got %v, orig %v",
			found.LastHeartbeatTime.Time, origHeartbeat.Time)
	}
}

func TestNewKubePatchNodeStatusUsesCoordNow(t *testing.T) {
	fixed := time.Date(2030, 5, 6, 7, 8, 9, 0, time.UTC)
	cs := fake.NewClientset(&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "w1"}})
	c := NewKube("w1", cs)
	c.Now = func() time.Time { return fixed }

	if err := c.StampLocalRemediation(context.Background()); err != nil {
		t.Fatal(err)
	}
	updated, err := cs.CoreV1().Nodes().Get(context.Background(), "w1", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(updated.Status.Conditions) != 1 {
		t.Fatalf("conditions=%v want 1", updated.Status.Conditions)
	}
	cond := updated.Status.Conditions[0]
	if !cond.LastHeartbeatTime.Time.Equal(fixed) || !cond.LastTransitionTime.Time.Equal(fixed) {
		t.Fatalf("got hb=%v tr=%v, want %v", cond.LastHeartbeatTime.Time, cond.LastTransitionTime.Time, fixed)
	}
}

func TestHasTaintCachesAndNewKubeChecksSpecUnschedulable(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	var gets int
	c := &Coord{
		Now: func() time.Time { return now },
		GetNode: func(context.Context) (map[string]string, []string, error) {
			gets++
			return nil, []string{TaintNodeUnschedulable}, nil
		},
	}
	ok, err := c.HasTaint(context.Background(), TaintNodeUnschedulable)
	if err != nil || !ok {
		t.Fatalf("HasTaint #1 = (%v, %v), want (true, nil)", ok, err)
	}
	now = now.Add(CacheTTL - time.Second)
	ok, err = c.HasTaint(context.Background(), TaintNodeUnschedulable)
	if err != nil || !ok {
		t.Fatalf("HasTaint #2 = (%v, %v), want (true, nil)", ok, err)
	}
	if gets != 1 {
		t.Fatalf("GetNode called %d times within CacheTTL, want 1", gets)
	}

	// NewKube includes TaintNodeUnschedulable when Spec.Unschedulable is true
	// even if TaintNodesByCondition has not added the taint yet.
	cs := fake.NewClientset(&corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w-unsched"},
		Spec:       corev1.NodeSpec{Unschedulable: true},
	})
	kc := NewKube("w-unsched", cs)
	if !NodeCordoned(context.Background(), kc) {
		t.Fatal("NodeCordoned=false for Spec.Unschedulable=true node")
	}
}

func TestShouldStepClockINC11(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	// TimexOffsetSeconds matches unified convention: + = local fast (tx.Offset < 0),
	// - = local slow (tx.Offset > 0).
	if got := TimexOffsetSeconds(&unix.Timex{Offset: -3_000_000}); got != 3.0 {
		t.Fatalf("TimexOffsetSeconds(-3s kernel) = %v, want +3.0 (fast)", got)
	}
	if got := TimexOffsetSeconds(&unix.Timex{Offset: 3_000_000_000, Status: unix.STA_NANO}); got != -3.0 {
		t.Fatalf("TimexOffsetSeconds(+3s ns kernel) = %v, want -3.0 (slow)", got)
	}
	if got := TimexOffsetSeconds(&unix.Timex{Offset: 0}); got != 0 {
		t.Fatalf("TimexOffsetSeconds(0) = %v, want 0", got)
	}

	// Cordoned worker with active HoldLocalAction must STILL suppress step.
	cordonedHeld := &Coord{
		Now: func() time.Time { return now },
		GetNode: func(context.Context) (map[string]string, []string, error) {
			return map[string]string{
				nodecond.AnnoClusterMaintenanceUntil: now.Add(5 * time.Minute).UTC().Format(time.RFC3339),
			}, []string{TaintNodeUnschedulable}, nil
		},
	}
	if allow, _, reason := ShouldStepClock(context.Background(), cordonedHeld, t.TempDir(), 3.0, true); allow || reason != "maintenance-hold" {
		t.Fatalf("cordoned+held = (%v, %q), want (false, maintenance-hold)", allow, reason)
	}

	// Uncordoned worker with !synced and off==0.0 must fail closed.
	uncordoned := &Coord{
		Now: func() time.Time { return now },
		GetNode: func(context.Context) (map[string]string, []string, error) {
			return map[string]string{}, nil, nil
		},
	}
	if allow, _, reason := ShouldStepClock(context.Background(), uncordoned, t.TempDir(), 0.0, false); allow || reason != "unsynced-offset-unknown" {
		t.Fatalf("uncordoned !synced off=0 = (%v, %q), want (false, unsynced-offset-unknown)", allow, reason)
	}

	// /usr/lib role markers for k0scontroller and kine are strictly slew-only.
	for _, rel := range []string{
		filepath.Join("usr", "lib", "systemd", "system", "k0scontroller.service"),
		filepath.Join("usr", "lib", "systemd", "system", "kine.service"),
	} {
		root := t.TempDir()
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("[Unit]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if allow, _, reason := ShouldStepClock(context.Background(), nil, root, -2.0, true); allow || reason != "control-plane-or-db-slew-only" {
			t.Fatalf("%s: (%v, %q), want slew-only suppression", rel, allow, reason)
		}
	}
}
