package pvc

import (
	"context"
	json "encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func staleMountNode(name string, stale bool) *corev1.Node {
	condStatus := corev1.ConditionFalse
	if stale {
		condStatus = corev1.ConditionTrue
	}
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
				{Type: condNetworkMountStale, Status: condStatus, Message: "NFS mount ESTALE"},
			},
		},
	}
}

func staleMountPod(ns, name, uid, node string, ownerUID types.UID, ready bool, lbls map[string]string, claim string) *corev1.Pod {
	readyStatus := corev1.ConditionFalse
	if ready {
		readyStatus = corev1.ConditionTrue
	}
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
			UID:       types.UID(uid),
			Labels:    lbls,
		},
		Spec: corev1.PodSpec{
			NodeName: node,
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			Conditions: []corev1.PodCondition{
				{Type: corev1.PodReady, Status: readyStatus},
			},
		},
	}
	if ownerUID != "" {
		p.OwnerReferences = []metav1.OwnerReference{
			{
				APIVersion: appsv1.SchemeGroupVersion.String(),
				Kind:       "ReplicaSet",
				Name:       name + "-7f9b",
				UID:        ownerUID,
				Controller: ptr.To(true),
			},
		}
	}
	if claim != "" {
		p.Spec.Volumes = []corev1.Volume{{
			Name: "data",
			VolumeSource: corev1.VolumeSource{
				PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{
					ClaimName: claim,
				},
			},
		}}
	}
	return p
}

func recordEvictions(cs *fake.Clientset) *[]string {
	var mu sync.Mutex
	var evicted []string
	cs.PrependReactor("create", "pods", func(act k8stesting.Action) (bool, runtime.Object, error) {
		ca, ok := act.(k8stesting.CreateAction)
		if !ok || ca.GetSubresource() != "eviction" {
			return false, nil, nil
		}
		ev, ok := ca.GetObject().(*policyv1.Eviction)
		if !ok {
			return false, nil, nil
		}
		mu.Lock()
		evicted = append(evicted, ev.Namespace+"/"+ev.Name)
		mu.Unlock()
		return true, ev, nil
	})
	return &evicted
}

func TestStaleMountEvictGuardDetectOnlyByDefault(t *testing.T) {
	staleMountDetectedGauge.Reset()
	staleMountEvictedTotal.Reset()
	t.Cleanup(func() {
		staleMountDetectedGauge.Reset()
		staleMountEvictedTotal.Reset()
	})
	t.Setenv(EnvStaleMountEvictEnabled, "")

	srv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
		if strings.Contains(q, staleMountPromQuery) {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"pod_uid": "uid-1", "node": "w1", "fstype": "nfs4"},
				Value:  1,
			}}
		}
		return nil
	})

	cs := fake.NewSimpleClientset(
		staleMountNode("w1", false),
		staleMountNode("w2", false),
		staleMountPod("apps", "web-1", "uid-1", "w1", "owner-web", true, nil, ""),
	)
	evicted := recordEvictions(cs)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()

	chk := NewStaleMountEvictGuardCheck(d)
	res := probetest.Drive(t, context.Background(), d, chk)
	if res.Pass {
		t.Fatal("expected FAIL detection when stale mount sample is active")
	}
	if len(*evicted) != 0 {
		t.Fatalf("detect-only default must not evict pods, got %v", *evicted)
	}
	if got := testutil.ToFloat64(staleMountDetectedGauge.WithLabelValues("apps", "web-1", "w1", "nfs4")); got != 1 {
		t.Fatalf("detected gauge = %v, want 1", got)
	}
}

func TestStaleMountEvictGuardPromAbsentFallbackNodeCondition(t *testing.T) {
	staleMountDetectedGauge.Reset()
	t.Cleanup(staleMountDetectedGauge.Reset)
	t.Setenv(EnvStaleMountEvictEnabled, "true")

	cs := fake.NewSimpleClientset(
		staleMountNode("w1", true),
		staleMountNode("w2", false),
		staleMountPod("apps", "web-1", "uid-1", "w1", "owner-web", true, nil, ""),
	)
	evicted := recordEvictions(cs)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	// Explicitly leave Prometheus unconfigured.
	d.Cfg.HTTPContent.URL = ""

	chk := NewStaleMountEvictGuardCheck(d)
	res := probetest.Drive(t, context.Background(), d, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected clean detection FAIL with nil Infra when Prometheus absent, got %+v", res)
	}
	if len(*evicted) != 0 {
		t.Fatalf("node condition without pod_uid proof must not blindly evict pods, got %v", *evicted)
	}
	if got := testutil.ToFloat64(staleMountDetectedGauge.WithLabelValues("", "", "w1", "node_condition")); got != 1 {
		t.Fatalf("node_condition gauge = %v, want 1", got)
	}
}

func TestStaleMountEvictGuardEvictsConfirmedControllerOwnedAndRespectsMaxCapAndGuardrails(t *testing.T) {
	staleMountDetectedGauge.Reset()
	staleMountEvictedTotal.Reset()
	t.Cleanup(func() {
		staleMountDetectedGauge.Reset()
		staleMountEvictedTotal.Reset()
	})
	t.Setenv(EnvStaleMountEvictEnabled, "true")

	srv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
		if strings.Contains(q, staleMountPromQuery) {
			return []probetest.PromTestSample{
				{Labels: map[string]string{"pod_uid": "uid-unowned", "node": "w1", "fstype": "nfs4"}, Value: 1},
				{Labels: map[string]string{"pod_uid": "uid-db-bad", "node": "w1", "fstype": "ceph"}, Value: 1},
				{Labels: map[string]string{"pod_uid": "uid-a", "node": "w1", "fstype": "nfs4"}, Value: 1},
				{Labels: map[string]string{"pod_uid": "uid-b", "node": "w1", "fstype": "nfs4"}, Value: 1},
				{Labels: map[string]string{"pod_uid": "uid-c", "node": "w1", "fstype": "nfs4"}, Value: 1},
			}
		}
		return nil
	})

	dbLbls := map[string]string{kube.DBQuorumLabels[0]: "pg-main"}
	cs := fake.NewSimpleClientset(
		staleMountNode("w1", false),
		staleMountNode("w2", false),
		staleMountNode("w3", false),
		staleMountPod("apps", "orphan-pod", "uid-unowned", "w1", "", true, nil, ""),
		// DB quorum pod with only 1 sibling (<2 Ready siblings) -> skipped!
		staleMountPod("apps", "pg-0", "uid-db-bad", "w1", "owner-pg", true, dbLbls, ""),
		staleMountPod("apps", "pg-1", "uid-db-sib", "w2", "owner-pg", true, dbLbls, ""),
		// 3 normal controller-owned pods -> capped at max 2/sweep!
		staleMountPod("apps", "app-a", "uid-a", "w1", "owner-a", true, nil, ""),
		staleMountPod("apps", "app-b", "uid-b", "w1", "owner-b", true, nil, ""),
		staleMountPod("apps", "app-c", "uid-c", "w1", "owner-c", true, nil, ""),
	)
	evicted := recordEvictions(cs)

	pol := heal.NewPolicy()
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Policy = pol
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()
	base := time.Date(2026, 12, 6, 5, 0, 0, 0, time.UTC)
	probetest.FreezeNow(d, base)

	chk := NewStaleMountEvictGuardCheck(d)
	res1 := probetest.Drive(t, context.Background(), d, chk)
	if res1.Pass {
		t.Fatal("expected FAIL when stale mounts active")
	}
	if len(*evicted) != 2 || (*evicted)[0] != "apps/app-a" || (*evicted)[1] != "apps/app-b" {
		t.Fatalf("evicted = %v, want [apps/app-a apps/app-b] (cap=2, unowned & unhealthy DB skipped)", *evicted)
	}

	// Sweep 2 at T+5m: app-a and app-b in 30m cooldown; app-c now gets evicted.
	probetest.FreezeNow(d, base.Add(5*time.Minute))
	_ = probetest.Drive(t, context.Background(), d, chk)
	if len(*evicted) != 3 || (*evicted)[2] != "apps/app-c" {
		t.Fatalf("expected app-c evicted on second sweep while app-a/b stay cooled down, got %v", *evicted)
	}

	// Healthy DB quorum (>=2 Ready siblings) IS allowed to evict stale pg-0.
	csDB := fake.NewSimpleClientset(
		staleMountNode("w1", false),
		staleMountNode("w2", false),
		staleMountNode("w3", false),
		staleMountPod("apps", "pg-0", "uid-db-ok", "w1", "owner-pg-7f9b", true, dbLbls, ""),
		staleMountPod("apps", "pg-1", "uid-db-s1", "w2", "owner-pg-7f9b", true, dbLbls, ""),
		staleMountPod("apps", "pg-2", "uid-db-s2", "w3", "owner-pg-7f9b", true, dbLbls, ""),
	)
	evDB := recordEvictions(csDB)
	srvDB, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
		if strings.Contains(q, staleMountPromQuery) {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"pod_uid": "uid-db-ok", "node": "w1", "fstype": "ceph"},
				Value:  1,
			}}
		}
		return nil
	})
	dDB := probetest.NewDeps(csDB, probetest.OpDyn())
	dDB.Cfg.HTTPContent.URL = srvDB.URL
	dDB.HTTPClient = srvDB.Client()
	chkDB := NewStaleMountEvictGuardCheck(dDB)
	_ = probetest.Drive(t, context.Background(), dDB, chkDB)
	if len(*evDB) != 1 || (*evDB)[0] != "apps/pg-0" {
		t.Fatalf("expected pg-0 with >=2 Ready siblings evicted safely, got %v", *evDB)
	}
}

func TestStaleMountEvictGuardMultiNodeAndSharedExportHaltEscalates(t *testing.T) {
	staleMountDetectedGauge.Reset()
	t.Cleanup(func() { staleMountDetectedGauge.Reset() })
	t.Setenv(EnvStaleMountEvictEnabled, "true")

	for _, tc := range []struct {
		name   string
		objs   []runtime.Object
		sample []probetest.PromTestSample
		want   string
	}{
		{
			name: "two_nodes_simultaneous_halt",
			objs: []runtime.Object{
				staleMountNode("w1", false),
				staleMountNode("w2", true),
				staleMountPod("apps", "web-1", "uid-1", "w1", "own-1", true, nil, ""),
			},
			sample: []probetest.PromTestSample{
				{Labels: map[string]string{"pod_uid": "uid-1", "node": "w1", "fstype": "nfs4"}, Value: 1},
			},
			want: "multi_node_stale_mount_correlation",
		},
		{
			name: "shared_export_50pct_halt",
			objs: []runtime.Object{
				staleMountNode("w1", false),
				staleMountNode("w2", false),
				staleMountPod("apps", "web-1", "uid-1", "w1", "own-1", true, nil, "shared-nfs"),
				staleMountPod("apps", "web-2", "uid-2", "w2", "own-2", true, nil, "shared-nfs"),
			},
			sample: []probetest.PromTestSample{
				{Labels: map[string]string{"pod_uid": "uid-1", "node": "w1", "fstype": "nfs4", "export": "pvc:apps/shared-nfs"}, Value: 1},
			},
			want: "shared_export_stale_mount_storm",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var (
				mu   sync.Mutex
				evts []heal.EscalationEvent
			)
			escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var ev heal.EscalationEvent
				if json.UnmarshalRead(r.Body, &ev) == nil {
					mu.Lock()
					evts = append(evts, ev)
					mu.Unlock()
				}
				w.WriteHeader(http.StatusAccepted)
			}))
			defer escSrv.Close()

			pol := heal.NewPolicy()
			if err := pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: escSrv.URL}); err != nil {
				t.Fatalf("configure escalation: %v", err)
			}

			srv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
				if strings.Contains(q, staleMountPromQuery) {
					return tc.sample
				}
				return nil
			})
			cs := fake.NewSimpleClientset(tc.objs...)
			evicted := recordEvictions(cs)
			d := probetest.NewDeps(cs, probetest.OpDyn())
			d.Policy = pol
			d.Cfg.HTTPContent.URL = srv.URL
			d.HTTPClient = srv.Client()

			chk := NewStaleMountEvictGuardCheck(d)
			res := probetest.Drive(t, context.Background(), d, chk)
			pol.ShutdownEscalation(context.Background())

			if res.Pass {
				t.Fatal("expected FAIL")
			}
			if len(*evicted) != 0 {
				t.Fatalf("correlated halt must execute 0 evictions, got %v", *evicted)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(evts) != 1 || evts[0].Severity != "error" || evts[0].GuardrailReason != tc.want {
				t.Fatalf("expected 1 error escalation with reason=%q, got %+v", tc.want, evts)
			}
		})
	}
}

func TestStaleMountEvictGuardRespectsDryRunAndMaintenance(t *testing.T) {
	staleMountDetectedGauge.Reset()
	t.Cleanup(func() { staleMountDetectedGauge.Reset() })
	t.Setenv(EnvStaleMountEvictEnabled, "true")

	srv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
		if strings.Contains(q, staleMountPromQuery) {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"pod_uid": "uid-1", "node": "w1", "fstype": "nfs4"},
				Value:  1,
			}}
		}
		return nil
	})
	w1 := staleMountNode("w1", false)
	w1.Spec.Unschedulable = true // Active drain maintenance hold on w1!
	cs := fake.NewSimpleClientset(
		w1,
		staleMountNode("w2", false),
		staleMountPod("apps", "web-1", "uid-1", "w1", "own-1", true, nil, ""),
	)
	var evictAttempts atomic.Int32
	cs.PrependReactor("create", "pods", func(act k8stesting.Action) (bool, runtime.Object, error) {
		if ca, ok := act.(k8stesting.CreateAction); ok && ca.GetSubresource() == "eviction" {
			evictAttempts.Add(1)
		}
		return false, nil, nil
	})

	pol := heal.NewPolicy()
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Policy = pol
	d.Cfg.HTTPContent.URL = srv.URL
	d.HTTPClient = srv.Client()

	chk := NewStaleMountEvictGuardCheck(d)
	_ = probetest.Drive(t, context.Background(), d, chk)
	if evictAttempts.Load() != 0 {
		t.Fatalf("maintenance hold must suppress eviction, got %d", evictAttempts.Load())
	}

	// Clear maintenance, arm dry-run on stale-mount-evict-guard -> still 0 evictions.
	w1.Spec.Unschedulable = false
	_, _ = cs.CoreV1().Nodes().Update(context.Background(), w1, metav1.UpdateOptions{})
	pol.ConfigureDryRun(false, map[string]bool{CheckNameStaleMountEvictGuard: true})
	_ = probetest.Drive(t, context.Background(), d, chk)
	if evictAttempts.Load() != 0 {
		t.Fatalf("dry-run mode must suppress eviction, got %d", evictAttempts.Load())
	}
}

func TestStaleMountEvictGuardCanonicalizesInstanceAndTerminatingPodAttribution(t *testing.T) {
	t.Run("deleted pod sample with instance IP:port on single NetworkMountStale=True node does not false-halt and dedupes promNodesSeen", func(t *testing.T) {
		staleMountDetectedGauge.Reset()
		staleMountEvictedTotal.Reset()
		t.Cleanup(func() {
			staleMountDetectedGauge.Reset()
			staleMountEvictedTotal.Reset()
		})
		t.Setenv(EnvStaleMountEvictEnabled, "true")

		w1 := staleMountNode("w1", true)
		w1.Status.Addresses = []corev1.NodeAddress{
			{Type: corev1.NodeInternalIP, Address: "10.0.0.12"},
			{Type: corev1.NodeHostName, Address: "w1.internal"},
		}
		w2 := staleMountNode("w2", false)
		w2.Status.Addresses = []corev1.NodeAddress{
			{Type: corev1.NodeInternalIP, Address: "10.0.0.13"},
		}

		// Prometheus sample from node-host-agent omits "node" label and carries
		// instance="<InternalIP>:9100" for a pod_uid that was already deleted,
		// alongside an active controller-owned pod on w1.
		srv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
			if strings.Contains(q, staleMountPromQuery) {
				return []probetest.PromTestSample{
					{Labels: map[string]string{"pod_uid": "uid-deleted", "instance": "10.0.0.12:9100", "fstype": "nfs4"}, Value: 1},
					{Labels: map[string]string{"pod_uid": "uid-live", "instance": "10.0.0.12:9100", "fstype": "nfs4"}, Value: 1},
				}
			}
			return nil
		})

		var escMu sync.Mutex
		var escalations []heal.EscalationEvent
		escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var ev heal.EscalationEvent
			if json.UnmarshalRead(r.Body, &ev) == nil {
				escMu.Lock()
				escalations = append(escalations, ev)
				escMu.Unlock()
			}
			w.WriteHeader(http.StatusAccepted)
		}))
		defer escSrv.Close()

		pol := heal.NewPolicy()
		if err := pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: escSrv.URL}); err != nil {
			t.Fatalf("configure escalation: %v", err)
		}

		cs := fake.NewSimpleClientset(
			w1,
			w2,
			staleMountPod("apps", "web-live", "uid-live", "w1", "own-live", true, nil, ""),
		)
		evicted := recordEvictions(cs)
		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.Policy = pol
		d.Cfg.HTTPContent.URL = srv.URL
		d.HTTPClient = srv.Client()

		chk := NewStaleMountEvictGuardCheck(d)
		res := probetest.Drive(t, context.Background(), d, chk)
		pol.ShutdownEscalation(context.Background())

		if res.Pass {
			t.Fatal("expected FAIL detection when stale mount sample is active")
		}
		escMu.Lock()
		gotEsc := len(escalations)
		escMu.Unlock()
		if gotEsc != 0 {
			t.Fatalf("expected 0 escalations (single canonical node w1 must not trip multi_node_stale_mount_correlation), got %+v", escalations)
		}
		if len(*evicted) != 1 || (*evicted)[0] != "apps/web-live" {
			t.Fatalf("evicted = %v, want [apps/web-live] (false multi-node halt blocked eviction)", *evicted)
		}
		if got := testutil.ToFloat64(staleMountDetectedGauge.WithLabelValues("", "", "w1", "node_condition")); got != 0 {
			t.Fatalf("node_condition gauge for w1 = %v, want 0 (promNodesSeen should dedupe canonicalized w1)", got)
		}
	})

	t.Run("terminating pod attributes node and export without becoming eviction candidate and IPv6/Hostname canonicalize", func(t *testing.T) {
		staleMountDetectedGauge.Reset()
		staleMountEvictedTotal.Reset()
		t.Cleanup(func() {
			staleMountDetectedGauge.Reset()
			staleMountEvictedTotal.Reset()
		})
		t.Setenv(EnvStaleMountEvictEnabled, "true")

		w1 := staleMountNode("w1", true)
		w1.Status.Addresses = []corev1.NodeAddress{
			{Type: corev1.NodeInternalIP, Address: "fd00::12"},
			{Type: corev1.NodeHostName, Address: "w1.internal"},
		}
		w2 := staleMountNode("w2", false)
		w2.Status.Addresses = []corev1.NodeAddress{
			{Type: corev1.NodeInternalIP, Address: "fd00::13"},
		}

		termPod := staleMountPod("apps", "term-web", "uid-term", "w1", "own-term", false, nil, "shared-nfs")
		now := metav1.NewTime(time.Date(2026, 12, 6, 5, 0, 0, 0, time.UTC))
		termPod.DeletionTimestamp = &now
		termPod.Finalizers = []string{"kubernetes.io/pvc-protection"}

		// Sample 1: terminating pod on w1 (no export label -> must attribute to w1 & pvc:apps/shared-nfs).
		// Sample 2: deleted pod carrying bracketed IPv6 instance="[fd00::12]:9100" (must canonicalize to w1).
		// Sample 3: deleted pod carrying Hostname instance="w1.internal:9100" (must canonicalize to w1).
		// Note: w2 has no stale mounts; w1 + w2 share pvc:apps/shared-nfs -> 1/2 (>=50%) triggers shared_export_stale_mount_storm,
		// proving terminating pod export attribution worked, while staleNodes remains 1 node (not multi_node_stale_mount_correlation).
		srv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
			if strings.Contains(q, staleMountPromQuery) {
				return []probetest.PromTestSample{
					{Labels: map[string]string{"pod_uid": "uid-term", "instance": "[fd00::12]:9100", "fstype": "nfs4"}, Value: 1},
					{Labels: map[string]string{"pod_uid": "uid-gone-v6", "instance": "[fd00::12]:9100", "fstype": "nfs4"}, Value: 1},
					{Labels: map[string]string{"pod_uid": "uid-gone-host", "instance": "w1.internal:9100", "fstype": "nfs4"}, Value: 1},
				}
			}
			return nil
		})

		var escMu sync.Mutex
		var escalations []heal.EscalationEvent
		escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var ev heal.EscalationEvent
			if json.UnmarshalRead(r.Body, &ev) == nil {
				escMu.Lock()
				escalations = append(escalations, ev)
				escMu.Unlock()
			}
			w.WriteHeader(http.StatusAccepted)
		}))
		defer escSrv.Close()

		pol := heal.NewPolicy()
		if err := pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: escSrv.URL}); err != nil {
			t.Fatalf("configure escalation: %v", err)
		}

		cs := fake.NewSimpleClientset(
			w1,
			w2,
			termPod,
			staleMountPod("apps", "healthy-w2", "uid-w2", "w2", "own-w2", true, nil, "shared-nfs"),
		)
		evicted := recordEvictions(cs)
		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.Policy = pol
		d.Cfg.HTTPContent.URL = srv.URL
		d.HTTPClient = srv.Client()

		chk := NewStaleMountEvictGuardCheck(d)
		res := probetest.Drive(t, context.Background(), d, chk)
		pol.ShutdownEscalation(context.Background())

		if res.Pass {
			t.Fatal("expected FAIL")
		}
		if len(*evicted) != 0 {
			t.Fatalf("terminating pod must not be evicted, got %v", *evicted)
		}
		if got := testutil.ToFloat64(staleMountDetectedGauge.WithLabelValues("", "", "w1", "node_condition")); got != 0 {
			t.Fatalf("node_condition gauge for w1 = %v, want 0 (promNodesSeen should dedupe canonicalized w1)", got)
		}
		escMu.Lock()
		defer escMu.Unlock()
		if len(escalations) != 1 || escalations[0].GuardrailReason != "shared_export_stale_mount_storm" {
			t.Fatalf("expected shared_export_stale_mount_storm (not multi_node_stale_mount_correlation), got %+v", escalations)
		}
	})

	t.Run("FleetFaultCorrelator SharedStorageFault halts single-pod stale mount eviction", func(t *testing.T) {
		staleMountDetectedGauge.Reset()
		staleMountEvictedTotal.Reset()
		t.Cleanup(func() {
			staleMountDetectedGauge.Reset()
			staleMountEvictedTotal.Reset()
		})
		t.Setenv(EnvStaleMountEvictEnabled, "true")

		now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
		srv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
			if strings.Contains(q, staleMountPromQuery) {
				return []probetest.PromTestSample{
					{Labels: map[string]string{"pod_uid": "uid-1", "node": "w1", "fstype": "nfs4"}, Value: 1},
				}
			}
			return nil
		})

		w1 := staleMountNode("w1", false)
		w1.Status.Conditions = append(w1.Status.Conditions, corev1.NodeCondition{
			Type:              corev1.NodeConditionType(nodecond.KernelHungTasks),
			Status:            corev1.ConditionTrue,
			Message:           "wchan_class=remote_storage",
			LastHeartbeatTime: metav1.NewTime(now),
		})
		w2 := staleMountNode("w2", false)
		w2.Status.Conditions = append(w2.Status.Conditions, corev1.NodeCondition{
			Type:              corev1.NodeConditionType(nodecond.StorageFabricDegraded),
			Status:            corev1.ConditionTrue,
			LastHeartbeatTime: metav1.NewTime(now),
		})
		pod1 := staleMountPod("apps", "web-1", "uid-1", "w1", "own-1", true, nil, "pvc-1")

		cs := fake.NewSimpleClientset(w1, w2, pod1)
		evicted := recordEvictions(cs)
		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.Cfg.HTTPContent.URL = srv.URL
		d.HTTPClient = srv.Client()
		probetest.FreezeNow(d, now)

		res := probetest.Drive(t, context.Background(), d, NewStaleMountEvictGuardCheck(d))
		if res.Pass {
			t.Fatal("expected FAIL detection")
		}
		if len(*evicted) != 0 {
			t.Fatalf("SharedStorageFault must halt eviction, got %v", *evicted)
		}
	})

	t.Run("healthy sweep clears tracked targets without tripping on unrelated SharedStorageFault", func(t *testing.T) {
		staleMountDetectedGauge.Reset()
		staleMountEvictedTotal.Reset()
		t.Cleanup(func() {
			staleMountDetectedGauge.Reset()
			staleMountEvictedTotal.Reset()
		})
		now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
		srv, _ := probetest.PromTestServer(t, func(string) []probetest.PromTestSample {
			return nil // zero stale mounts
		})
		// Nodes carry unrelated SharedStorageFault conditions — healthy sweep must
		// NOT call FleetFaultCorrelator or emit a false halt finding.
		w1 := staleMountNode("w1", false)
		w1.Status.Conditions = append(w1.Status.Conditions, corev1.NodeCondition{
			Type:              corev1.NodeConditionType(nodecond.KernelHungTasks),
			Status:            corev1.ConditionTrue,
			Message:           "wchan_class=remote_storage",
			LastHeartbeatTime: metav1.NewTime(now),
		})
		w2 := staleMountNode("w2", false)
		w2.Status.Conditions = append(w2.Status.Conditions, corev1.NodeCondition{
			Type:              corev1.NodeConditionType(nodecond.StorageFabricDegraded),
			Status:            corev1.ConditionTrue,
			LastHeartbeatTime: metav1.NewTime(now),
		})
		cs := fake.NewSimpleClientset(w1, w2)
		pol := heal.NewPolicy()
		pol.ConfigureTargetBreaker(1, time.Hour)
		if ok, _ := pol.TryAcquireTarget(CheckNameStaleMountEvictGuard, "apps/Deployment/web@w1", now); !ok {
			t.Fatal("seed target breaker failed")
		}
		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.Policy = pol
		d.Cfg.HTTPContent.URL = srv.URL
		d.HTTPClient = srv.Client()
		probetest.FreezeNow(d, now)

		st := &staleMountEvictCheck{
			trackedTargets: map[string]bool{"apps/Deployment/web@w1": true},
		}
		chk := probefw.NewManagedCheck(d, probefw.CheckSpec{
			Name:  CheckNameStaleMountEvictGuard,
			Gauge: staleMountDetectedGauge,
			Run:   st.run,
		})
		res := probetest.Drive(t, context.Background(), d, chk)
		if !res.Pass || res.Infra != nil {
			t.Fatalf("healthy sweep with 0 stale mounts must PASS without correlator halt, got %+v", res)
		}
		if len(st.trackedTargets) != 0 {
			t.Fatalf("expected trackedTargets cleared on healthy sweep, got %v", st.trackedTargets)
		}
		if ok, reason := pol.TryAcquireTarget(CheckNameStaleMountEvictGuard, "apps/Deployment/web@w1", now.Add(time.Minute)); !ok {
			t.Fatalf("expected RecordTargetHealthy to reset breaker, got reason=%q", reason)
		}
	})
}
