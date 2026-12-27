// freeze_test.go — unit tests for the W17-P0-4 emergency freeze kill-switch
// (ConfigMap parsing, 30s caching, transient-error preservation, Verdict.Scope,
// and maintenancestamper AnnoClusterMaintenanceUntil propagation & cleanup).
package maintenance

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func freezeConfigMap(ns string, data map[string]string) *corev1.ConfigMap {
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      FreezeConfigMapName,
		},
		Data: data,
	}
}

func TestEvaluateFreezeConfigMap(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

	cases := []struct {
		name     string
		cm       *corev1.ConfigMap
		wantAct  bool
		wantExp  bool
		wantReas string
		wantErr  bool
	}{
		{
			name: "nil configmap",
			cm:   nil,
		},
		{
			name: "freeze false",
			cm:   freezeConfigMap(DefaultFreezeNamespace, map[string]string{"freeze": "false"}),
		},
		{
			name: "freeze empty",
			cm:   freezeConfigMap(DefaultFreezeNamespace, map[string]string{}),
		},
		{
			name:     "freeze true case-insensitive trimmed without expiresAt",
			cm:       freezeConfigMap(DefaultFreezeNamespace, map[string]string{"freeze": "  TrUe ", "reason": "  2026-12-03 incident  "}),
			wantAct:  true,
			wantReas: "2026-12-03 incident",
		},
		{
			name:     "freeze true with future expiresAt",
			cm:       freezeConfigMap(DefaultFreezeNamespace, map[string]string{"freeze": "true", "expiresAt": now.Add(15 * time.Minute).Format(time.RFC3339), "reason": "canary-halt"}),
			wantAct:  true,
			wantExp:  true,
			wantReas: "canary-halt",
		},
		{
			name: "freeze true with past expiresAt auto-deactivates",
			cm:   freezeConfigMap(DefaultFreezeNamespace, map[string]string{"freeze": "true", "expiresAt": now.Add(-time.Second).Format(time.RFC3339)}),
		},
		{
			name: "freeze true with exact-now expiresAt auto-deactivates",
			cm:   freezeConfigMap(DefaultFreezeNamespace, map[string]string{"freeze": "true", "expiresAt": now.Format(time.RFC3339)}),
		},
		{
			name:    "freeze true with malformed expiresAt safely inactive",
			cm:      freezeConfigMap(DefaultFreezeNamespace, map[string]string{"freeze": "true", "expiresAt": "not-an-rfc3339-time"}),
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, err := EvaluateFreezeConfigMap(tc.cm, now)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr=%v", err, tc.wantErr)
			}
			if st.Active != tc.wantAct || st.HasExpiry != tc.wantExp || st.Reason != tc.wantReas {
				t.Fatalf("got %+v, want Active=%v HasExpiry=%v Reason=%q",
					st, tc.wantAct, tc.wantExp, tc.wantReas)
			}
		})
	}
}

func TestVerdictScopeEmergencyFreezeCacheAndTransientError(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	cs := fake.NewSimpleClientset()
	dyn := maintenanceDynFake()
	var v Verdict

	// 404 NotFound -> not frozen, clear cluster.
	sc, err := v.Scope(ctx, cs, dyn, now)
	if err != nil || sc.Held || sc.ClusterWide {
		t.Fatalf("initial Scope = (%+v, %v), want clear", sc, err)
	}

	// Create active freeze ConfigMap. After 30s freezeCacheTTL, Scope sees it
	// immediately even inside verdictTTL (1m).
	cm := freezeConfigMap(DefaultFreezeNamespace, map[string]string{
		"freeze":    "TRUE",
		"expiresAt": now.Add(2 * time.Minute).Format(time.RFC3339),
		"reason":    "manual-halt",
	})
	if _, err := cs.CoreV1().ConfigMaps(DefaultFreezeNamespace).Create(ctx, cm, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}

	// Within 30s cache window -> still cached clear.
	sc, err = v.Scope(ctx, cs, dyn, now.Add(15*time.Second))
	if err != nil || sc.Held {
		t.Fatalf("within 30s cache expected clear, got (%+v, %v)", sc, err)
	}

	// At +31s -> freeze cache refreshes and reports ClusterWide emergency freeze.
	tFreeze := now.Add(31 * time.Second)
	sc, err = v.Scope(ctx, cs, dyn, tFreeze)
	if err != nil || !sc.Held || !sc.ClusterWide || sc.Signal != SignalEmergencyFreeze || sc.Why != "emergency-freeze:manual-halt" {
		t.Fatalf("expected active emergency freeze Scope, got (%+v, %v)", sc, err)
	}

	// Simulate transient ConfigMap GET error while freeze is active and unexpired:
	// FreezeReader preserves the active freeze briefly (fail-safe).
	var failCM atomic.Bool
	failCM.Store(true)
	cs.PrependReactor("get", "configmaps", func(ktesting.Action) (bool, runtime.Object, error) {
		if failCM.Load() {
			return true, nil, errors.New("transient apiserver timeout")
		}
		return false, nil, nil
	})

	sc, err = v.Scope(ctx, cs, dyn, tFreeze.Add(40*time.Second))
	if err != nil || !sc.Held || !sc.ClusterWide || sc.Signal != SignalEmergencyFreeze {
		t.Fatalf("expected preserved active freeze during transient GET error, got (%+v, %v)", sc, err)
	}

	// Even during a transient GET error, once expiresAt passes, the preserved
	// freeze expires cleanly rather than staying stuck forever.
	sc, err = v.Scope(ctx, cs, dyn, now.Add(2*time.Minute+5*time.Second))
	if err != nil || sc.Held {
		t.Fatalf("expected expired freeze to deactivate even during transient GET error, got (%+v, %v)", sc, err)
	}
}

func TestStampMaintenanceTargetsPropagatesAndClearsEmergencyFreeze(t *testing.T) {
	ctx := t.Context()
	base := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

	w1 := stampTestNode("w1", 0, "")
	w2 := stampTestNode("w2", 0, "")
	manualFar := base.Add(4 * time.Hour).UTC().Format(time.RFC3339)
	wManual := stampTestNode("w3", 0, manualFar)
	cs := fake.NewSimpleClientset(w1, w2, wManual)
	dyn := maintenanceDynFake()
	tracker := &StampTracker{}

	// 1. Indefinite freeze (no expiresAt) -> stamps rolling now + 10m on all nodes.
	cm := freezeConfigMap(DefaultFreezeNamespace, map[string]string{
		"freeze": "true",
		"reason": "stop-automation",
	})
	if _, err := cs.CoreV1().ConfigMaps(DefaultFreezeNamespace).Create(ctx, cm, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	var nodePatchCount atomic.Int32
	cs.PrependReactor("patch", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
		nodePatchCount.Add(1)
		return false, nil, nil
	})
	tracker.StampMaintenanceTargets(ctx, cs, dyn, nil, base)

	wantRolling1 := base.Add(10 * time.Minute).UTC().Format(time.RFC3339)
	for _, name := range []string{"w1", "w2"} {
		n, _ := cs.CoreV1().Nodes().Get(ctx, name, metav1.GetOptions{})
		if got := n.Annotations[nodecond.AnnoClusterMaintenanceUntil]; got != wantRolling1 {
			t.Fatalf("node %s stamp = %q, want %q", name, got, wantRolling1)
		}
	}
	// Longer manual operator stamp on w3 must not be shortened.
	if n3, _ := cs.CoreV1().Nodes().Get(ctx, "w3", metav1.GetOptions{}); n3.Annotations[nodecond.AnnoClusterMaintenanceUntil] != manualFar {
		t.Fatalf("w3 manual stamp modified: %q, want %q", n3.Annotations[nodecond.AnnoClusterMaintenanceUntil], manualFar)
	}

	// 2. Inside 5m refresh floor (+1m -> remaining 9m > 5m): 0 extra node patches!
	nodePatchCount.Store(0)
	tInsideFloor := base.Add(time.Minute)
	tracker.StampMaintenanceTargets(ctx, cs, dyn, nil, tInsideFloor)
	if got := nodePatchCount.Load(); got != 0 {
		t.Fatalf("expected 0 node patches inside 5m refresh floor, got %d", got)
	}

	// 3. Past 5m refresh floor (+6m -> remaining 4m < 5m): renews rolling now + 10m.
	t2 := base.Add(6 * time.Minute)
	tracker.StampMaintenanceTargets(ctx, cs, dyn, nil, t2)
	wantRolling2 := t2.Add(10 * time.Minute).UTC().Format(time.RFC3339)
	for _, name := range []string{"w1", "w2"} {
		n, _ := cs.CoreV1().Nodes().Get(ctx, name, metav1.GetOptions{})
		if got := n.Annotations[nodecond.AnnoClusterMaintenanceUntil]; got != wantRolling2 {
			t.Fatalf("node %s renewed stamp = %q, want %q", name, got, wantRolling2)
		}
	}

	// 4. Far-future expiresAt (+24h) is capped at <=10m rolling so controller
	// restart + early ConfigMap delete cannot strand L1 agents frozen for 24h.
	farExp := t2.Add(24 * time.Hour).UTC()
	cmCur, _ := cs.CoreV1().ConfigMaps(DefaultFreezeNamespace).Get(ctx, FreezeConfigMapName, metav1.GetOptions{})
	cmCur.Data["expiresAt"] = farExp.Format(time.RFC3339)
	if _, err := cs.CoreV1().ConfigMaps(DefaultFreezeNamespace).Update(ctx, cmCur, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	t2b := t2.Add(6 * time.Minute)
	tracker.StampMaintenanceTargets(ctx, cs, dyn, nil, t2b)
	wantCapped := t2b.Add(10 * time.Minute).UTC().Format(time.RFC3339)
	for _, name := range []string{"w1", "w2"} {
		n, _ := cs.CoreV1().Nodes().Get(ctx, name, metav1.GetOptions{})
		if got := n.Annotations[nodecond.AnnoClusterMaintenanceUntil]; got != wantCapped {
			t.Fatalf("node %s far-future capped stamp = %q, want %q", name, got, wantCapped)
		}
	}

	// 5. Short explicit expiresAt (<10m) stamps that exact expiry (and converges
	// downward from the 10m rolling stamp).
	exp := t2b.Add(4 * time.Minute).UTC()
	cmCur, _ = cs.CoreV1().ConfigMaps(DefaultFreezeNamespace).Get(ctx, FreezeConfigMapName, metav1.GetOptions{})
	cmCur.Data["expiresAt"] = exp.Format(time.RFC3339)
	if _, err := cs.CoreV1().ConfigMaps(DefaultFreezeNamespace).Update(ctx, cmCur, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	t3 := t2b.Add(30 * time.Second)
	tracker.StampMaintenanceTargets(ctx, cs, dyn, nil, t3)
	wantExp := exp.Format(time.RFC3339)
	for _, name := range []string{"w1", "w2"} {
		n, _ := cs.CoreV1().Nodes().Get(ctx, name, metav1.GetOptions{})
		if got := n.Annotations[nodecond.AnnoClusterMaintenanceUntil]; got != wantExp {
			t.Fatalf("node %s explicit expiresAt stamp = %q, want %q", name, got, wantExp)
		}
	}

	// 6. Cordon w1, then let freeze expire -> w1 keeps maintenance stamp while w2 clears cleanly!
	w1Cur, _ := cs.CoreV1().Nodes().Get(ctx, "w1", metav1.GetOptions{})
	w1Cur.Spec.Unschedulable = true
	ta := metav1.NewTime(t3)
	w1Cur.Spec.Taints = []corev1.Taint{{Key: kube.UnschedulableTaintKey, TimeAdded: &ta}}
	if _, err := cs.CoreV1().Nodes().Update(ctx, w1Cur, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}

	t4 := exp.Add(time.Second)
	tracker.StampMaintenanceTargets(ctx, cs, dyn, nil, t4)

	n1, _ := cs.CoreV1().Nodes().Get(ctx, "w1", metav1.GetOptions{})
	if got := n1.Annotations[nodecond.AnnoClusterMaintenanceUntil]; got != t4.Add(maintenanceStampTTL).UTC().Format(time.RFC3339) {
		t.Fatalf("cordoned w1 must retain maintenance stamp after freeze expiry, got %q", got)
	}
	n2, _ := cs.CoreV1().Nodes().Get(ctx, "w2", metav1.GetOptions{})
	if got, ok := n2.Annotations[nodecond.AnnoClusterMaintenanceUntil]; ok {
		t.Fatalf("quiet w2 stamp must be cleared after freeze expiry, still %q", got)
	}
	n3, _ := cs.CoreV1().Nodes().Get(ctx, "w3", metav1.GetOptions{})
	if got := n3.Annotations[nodecond.AnnoClusterMaintenanceUntil]; got != manualFar {
		t.Fatalf("manual stamp on w3 must remain untouched, got %q", got)
	}
}

func TestFreezeReaderContextAwareSingleflight(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	cm := freezeConfigMap(DefaultFreezeNamespace, map[string]string{
		"freeze": "true",
		"reason": "ctx-aware-test",
	})
	cs := fake.NewSimpleClientset(cm)

	entered := make(chan struct{})
	release := make(chan struct{})
	var gets atomic.Int32
	cs.PrependReactor("get", "configmaps", func(ktesting.Action) (bool, runtime.Object, error) {
		if gets.Add(1) == 1 {
			close(entered)
			<-release
		}
		return false, nil, nil
	})

	var r FreezeReader

	type readRes struct {
		st  FreezeState
		err error
	}
	leaderCh := make(chan readRes, 1)
	go func() {
		st, err := r.Read(t.Context(), cs, DefaultFreezeNamespace, now)
		leaderCh <- readRes{st: st, err: err}
	}()
	<-entered

	// Caller 2 has a cancelled context: must exit immediately without waiting for
	// the leader's blocked ConfigMap GET.
	waiterCtx, waiterCancel := context.WithCancel(t.Context())
	waiterCh := make(chan readRes, 1)
	go func() {
		st, err := r.Read(waiterCtx, cs, DefaultFreezeNamespace, now)
		waiterCh <- readRes{st: st, err: err}
	}()
	waiterCancel()
	select {
	case res := <-waiterCh:
		if !errors.Is(res.err, context.Canceled) {
			t.Fatalf("cancelled waiter err = %v, want context.Canceled", res.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled waiter blocked on FreezeReader in-flight GET")
	}

	// Caller 3 stays alive and joins the leader's in-flight GET (singleflight).
	joinerCh := make(chan readRes, 1)
	go func() {
		st, err := r.Read(t.Context(), cs, DefaultFreezeNamespace, now)
		joinerCh <- readRes{st: st, err: err}
	}()

	close(release)
	leaderRes := <-leaderCh
	joinerRes := <-joinerCh
	if leaderRes.err != nil || !leaderRes.st.Active || leaderRes.st.Reason != "ctx-aware-test" {
		t.Fatalf("leader result = (%+v, %v), want active ctx-aware-test", leaderRes.st, leaderRes.err)
	}
	if joinerRes.err != nil || !joinerRes.st.Active || joinerRes.st.Reason != "ctx-aware-test" {
		t.Fatalf("joiner result = (%+v, %v), want active ctx-aware-test", joinerRes.st, joinerRes.err)
	}
	if got := gets.Load(); got != 1 {
		t.Fatalf("ConfigMap GET calls = %d, want 1 (singleflight coalesced)", got)
	}
}

func TestVerdictScopeEmergencyFreezeFailClosedColdStartAndPostPreserveTTL(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

	// 1. Cold start non-404 error must fail closed (return error, never clear).
	csCold := fake.NewSimpleClientset()
	csCold.PrependReactor("get", "configmaps", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("apiserver unavailable")
	})
	var vCold Verdict
	if _, err := vCold.Scope(ctx, csCold, maintenanceDynFake(), now); err == nil {
		t.Fatal("cold-start non-404 freeze read error must fail closed")
	}

	// 2. After a prior good 404 read, transient errors past 5m preserve TTL fail closed.
	csStale := fake.NewSimpleClientset()
	var failCM atomic.Bool
	csStale.PrependReactor("get", "configmaps", func(ktesting.Action) (bool, runtime.Object, error) {
		if failCM.Load() {
			return true, nil, errors.New("apiserver timeout")
		}
		return false, nil, nil
	})
	var vStale Verdict
	if sc, err := vStale.Scope(ctx, csStale, maintenanceDynFake(), now); err != nil || sc.Held {
		t.Fatalf("initial 404 Scope = (%+v, %v), want clear", sc, err)
	}
	failCM.Store(true)
	if _, err := vStale.Scope(ctx, csStale, maintenanceDynFake(), now.Add(6*time.Minute)); err == nil {
		t.Fatal("non-404 freeze read error past 5m preserve TTL must fail closed")
	}
}
