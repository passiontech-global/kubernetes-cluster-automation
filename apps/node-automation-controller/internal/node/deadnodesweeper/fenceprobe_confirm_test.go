package deadnodesweeper

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ptestutil "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/fencecfg"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/maintenance"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fenceprobe"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

type fakeFenceClient struct {
	state       fenceprobe.PowerState
	powerErr    error
	ambiguous   bool
	closedCount *atomic.Int32
}

func (f *fakeFenceClient) CheckAuth(context.Context) error { return nil }

func (f *fakeFenceClient) ListInstances(context.Context) ([]fenceprobe.Instance, error) {
	return nil, nil
}

func (f *fakeFenceClient) GetPowerStatus(_ context.Context, _ string) (fenceprobe.PowerState, error) {
	if f.powerErr != nil {
		return f.state, f.powerErr
	}
	return f.state, nil
}

func (f *fakeFenceClient) ResolveInstance(_ context.Context, plug string) (fenceprobe.Instance, error) {
	if f.ambiguous {
		return fenceprobe.Instance{}, fmt.Errorf("%w: plug %q matched multiple VMs", fencecfg.ErrAmbiguousInstance, plug)
	}
	if f.powerErr != nil {
		return fenceprobe.Instance{}, f.powerErr
	}
	return fenceprobe.Instance{ID: "id-" + plug, Alias: plug, Names: []string{plug}, Status: f.state}, nil
}

func (f *fakeFenceClient) Close() error {
	if f.closedCount != nil {
		f.closedCount.Add(1)
	}
	return nil
}

func farTemplateCR(ns, name string, nodePlug map[string]any) *unstructured.Unstructured {
	return testutil.Unstructured(
		k8smeta.GVRFenceAgentsRemediationTemplate.GroupVersion().WithKind("FenceAgentsRemediationTemplate"),
		ns, name, map[string]any{
			"spec": map[string]any{
				"template": map[string]any{
					"spec": map[string]any{
						"agent":      "fence_datahub",
						"secretName": "far-cred",
						"nodeparameters": map[string]any{
							"--plug": nodePlug,
						},
					},
				},
			},
		},
	)
}

func farSecret(ns, name string) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Data:       map[string][]byte{"api-key": []byte("super-secret-datahub-key")},
	}
}

func statefulDeadNodeFixture(nodeName string) (*corev1.Node, *corev1.Pod, *corev1.PersistentVolume, *corev1.PersistentVolumeClaim) {
	n := unknownNode(nodeName, 45*time.Minute)
	n.Status.Conditions = append(n.Status.Conditions, corev1.NodeCondition{
		Type:    corev1.NodeConditionType(nodecond.KernelDeadlock),
		Status:  corev1.ConditionTrue,
		Message: "kernel hung task",
	})
	pod := stuckTerminatingPod("db", "pg-0", nodeName, 20*time.Minute)
	pod.Spec.Volumes = []corev1.Volume{{
		Name: "data",
		VolumeSource: corev1.VolumeSource{
			PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data-pg-0"},
		},
	}}
	pvc := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "db", Name: "data-pg-0"},
		Spec:       corev1.PersistentVolumeClaimSpec{VolumeName: "pv-rwo"},
	}
	pv := pvWithModes("pv-rwo", corev1.ReadWriteOnce)
	return n, pod, pv, pvc
}

func captureEscalations(t *testing.T) (*heal.Policy, *[]heal.EscalationEvent, *sync.Mutex) {
	t.Helper()
	var (
		mu   sync.Mutex
		evts []heal.EscalationEvent
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev heal.EscalationEvent
		if json.UnmarshalRead(r.Body, &ev) == nil {
			mu.Lock()
			evts = append(evts, ev)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(srv.Close)

	pol := heal.NewPolicy()
	if err := pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: srv.URL}); err != nil {
		t.Fatalf("configure escalation: %v", err)
	}
	return pol, &evts, &mu
}

func TestDeadNodeSweeperFenceProbePowerOffUnlocksStatefulNodeAndClosesClient(t *testing.T) {
	t.Setenv("DEAD_NODE_SWEEPER_FENCE_UNFENCED_STATEFUL", "false")
	n, pod, pv, pvc := statefulDeadNodeFixture("w1")
	cs := fake.NewSimpleClientset(
		n,
		testutil.Node("w-canary", corev1.ConditionTrue, nil),
		pod, pv, pvc,
		farSecret("medik8s", "far-cred"),
	)
	dyn := deadNodeDynFake(farTemplateCR("medik8s", "datahub-tmpl", map[string]any{"w1": "plug-w1"}))

	var closed atomic.Int32
	s := deadNodeSweeperFor(cs, dyn, func(_ context.Context, node string) (bool, error) {
		return node == "w-canary", nil
	})
	s.queue = "dead-node-sweeper"
	s.fenceClientFactory = func(string, map[string]string) (fenceprobe.StatusLister, error) {
		return &fakeFenceClient{state: fenceprobe.PowerOff, closedCount: &closed}, nil
	}

	before := ptestutil.ToFloat64(metrics.DeadNodeFencedWithoutSNRTotal.WithLabelValues("w1", "true"))
	if err := s.run(ctx); err != nil {
		t.Fatal(err)
	}
	if closed.Load() != 1 {
		t.Fatalf("expected CloseClient called once, got %d", closed.Load())
	}
	got := testutil.GetNode(t, cs, "w1")
	if !kube.HasTaint(got.Spec.Taints, kube.TaintNodeOutOfService) {
		t.Fatal("PowerOff-confirmed dead node with RWO PVC should be tainted out-of-service")
	}
	if after := ptestutil.ToFloat64(metrics.DeadNodeFencedWithoutSNRTotal.WithLabelValues("w1", "true")); after != before+1 {
		t.Fatalf("DeadNodeFencedWithoutSNRTotal = %v, want %v", after, before+1)
	}
}

func TestDeadNodeSweeperFenceProbePowerOffStillRespectsPartitionGuardAndMaintenance(t *testing.T) {
	t.Setenv("DEAD_NODE_SWEEPER_FENCE_UNFENCED_STATEFUL", "false")

	// 1. PartitionGuard frozen -> PowerOff still must NOT taint.
	n1, pod1, pv1, pvc1 := statefulDeadNodeFixture("w1")
	cs1 := fake.NewSimpleClientset(n1, testutil.Node("w-canary", corev1.ConditionTrue, nil), pod1, pv1, pvc1, farSecret("medik8s", "far-cred"))
	dyn1 := deadNodeDynFake(farTemplateCR("medik8s", "datahub-tmpl", map[string]any{"w1": "plug-w1"}))
	s1 := deadNodeSweeperFor(cs1, dyn1, func(_ context.Context, node string) (bool, error) {
		return node == "w-canary", nil
	})
	s1.fenceClientFactory = func(string, map[string]string) (fenceprobe.StatusLister, error) {
		return &fakeFenceClient{state: fenceprobe.PowerOff}, nil
	}
	pol := heal.NewPolicy()
	pol.ConfigurePartitionGuard(heal.DefaultPartitionGuardConfig())
	now := time.Now()
	pol.ObserveClusterNodes([]corev1.Node{
		{ObjectMeta: metav1.ObjectMeta{Name: "w0"}, Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}}},
		{ObjectMeta: metav1.ObjectMeta{Name: "w1"}, Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}}},
		{ObjectMeta: metav1.ObjectMeta{Name: "w-canary"}, Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}}},
	}, now)
	pol.ObserveClusterNodes([]corev1.Node{
		{ObjectMeta: metav1.ObjectMeta{Name: "w0"}, Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionFalse}}}},
		{ObjectMeta: metav1.ObjectMeta{Name: "w1"}, Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionUnknown}}}},
		{ObjectMeta: metav1.ObjectMeta{Name: "w-canary"}, Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}}},
	}, now.Add(time.Minute))
	if frozen, _ := pol.PartitionFrozen(); !frozen {
		t.Fatal("expected test partition guard to be frozen")
	}

	if err := s1.run(heal.WithPolicy(context.Background(), pol)); err != nil {
		t.Fatal(err)
	}
	if kube.HasTaint(testutil.GetNode(t, cs1, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
		t.Fatal("PartitionGuard freeze must still block out-of-service taint even when fenceprobe confirms PowerOff")
	}

	// 2. Maintenance active -> PowerOff still must NOT taint.
	n2, pod2, pv2, pvc2 := statefulDeadNodeFixture("w1")
	fresh := metav1.NewTime(now.Add(-5 * time.Minute))
	n2.Spec.Unschedulable = true
	n2.Spec.Taints = append(n2.Spec.Taints, corev1.Taint{Key: kube.UnschedulableTaintKey, Effect: corev1.TaintEffectNoSchedule, TimeAdded: &fresh})
	cs2 := fake.NewSimpleClientset(n2, testutil.Node("w-canary", corev1.ConditionTrue, nil), pod2, pv2, pvc2, farSecret("medik8s", "far-cred"))
	dyn2 := deadNodeDynFake(farTemplateCR("medik8s", "datahub-tmpl", map[string]any{"w1": "plug-w1"}))
	s2 := deadNodeSweeperFor(cs2, dyn2, func(_ context.Context, node string) (bool, error) {
		return node == "w-canary", nil
	})
	s2.verdict = &maintenance.Verdict{}
	s2.fenceClientFactory = func(string, map[string]string) (fenceprobe.StatusLister, error) {
		return &fakeFenceClient{state: fenceprobe.PowerOff}, nil
	}
	if err := s2.run(ctx); err != nil {
		t.Fatal(err)
	}
	if kube.HasTaint(testutil.GetNode(t, cs2, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
		t.Fatal("active d.Maintenance must still defer out-of-service taint even when fenceprobe confirms PowerOff")
	}
}

func TestDeadNodeSweeperFenceProbeBlocksAndEscalatesOnPowerOnUnknownAndAmbiguous(t *testing.T) {
	t.Setenv("DEAD_NODE_SWEEPER_FENCE_UNFENCED_STATEFUL", "true") // even override must not taint live PowerOn/PowerUnknown/Ambiguous node

	cases := []struct {
		name         string
		templates    []runtime.Object
		client       *fakeFenceClient
		wantReason   string
		wantRedacted bool
	}{
		{
			name:       "PowerOn blocks and escalates",
			templates:  []runtime.Object{farTemplateCR("medik8s", "datahub-tmpl", map[string]any{"w1": "plug-w1"})},
			client:     &fakeFenceClient{state: fenceprobe.PowerOn},
			wantReason: "fenceprobe_power_on",
		},
		{
			name:         "PowerUnknown blocks and escalates with redacted error",
			templates:    []runtime.Object{farTemplateCR("medik8s", "datahub-tmpl", map[string]any{"w1": "plug-w1"})},
			client:       &fakeFenceClient{state: fenceprobe.PowerUnknown, powerErr: fmt.Errorf("%w: https://user:secretpw@api.example/status?token=tok123456", fencecfg.ErrPowerUnknown)},
			wantReason:   "fenceprobe_power_unknown",
			wantRedacted: true,
		},
		{
			name: "ErrAmbiguousTemplate blocks and escalates",
			templates: []runtime.Object{
				farTemplateCR("medik8s", "datahub-a", map[string]any{"w1": "plug-w1"}),
				farTemplateCR("medik8s", "datahub-b", map[string]any{"w1": "plug-w2"}),
			},
			client:     &fakeFenceClient{state: fenceprobe.PowerOff},
			wantReason: "fenceprobe_ambiguous",
		},
		{
			name:       "ErrAmbiguousInstance blocks and escalates",
			templates:  []runtime.Object{farTemplateCR("medik8s", "datahub-tmpl", map[string]any{"w1": "plug-w1"})},
			client:     &fakeFenceClient{ambiguous: true},
			wantReason: "fenceprobe_ambiguous",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pol, evts, mu := captureEscalations(t)
			n, pod, pv, pvc := statefulDeadNodeFixture("w1")
			cs := fake.NewSimpleClientset(n, testutil.Node("w-canary", corev1.ConditionTrue, nil), pod, pv, pvc, farSecret("medik8s", "far-cred"))
			dyn := deadNodeDynFake(tc.templates...)

			var closed atomic.Int32
			tc.client.closedCount = &closed
			s := deadNodeSweeperFor(cs, dyn, func(_ context.Context, node string) (bool, error) {
				return node == "w-canary", nil
			})
			s.queue = "dead-node-sweeper"
			s.fenceClientFactory = func(string, map[string]string) (fenceprobe.StatusLister, error) {
				return tc.client, nil
			}

			if err := s.run(heal.WithPolicy(context.Background(), pol)); err != nil {
				t.Fatal(err)
			}
			pol.ShutdownEscalation(context.Background())

			if kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
				t.Fatal("expected out-of-service taint to be blocked")
			}
			mu.Lock()
			defer mu.Unlock()
			if len(*evts) != 1 || (*evts)[0].GuardrailReason != tc.wantReason {
				t.Fatalf("escalations = %+v, want single %s", *evts, tc.wantReason)
			}
			ev := (*evts)[0]
			if !strings.Contains(ev.EvidenceSummary, "KernelDeadlock=True") {
				t.Fatalf("expected S4 node condition digest in escalation evidence: %q", ev.EvidenceSummary)
			}
			if tc.wantRedacted && (strings.Contains(ev.EvidenceSummary, "secretpw") || strings.Contains(ev.EvidenceSummary, "tok123456")) {
				t.Fatalf("secret leaked in escalation evidence: %q", ev.EvidenceSummary)
			}
		})
	}
}

func TestDeadNodeSweeperFenceProbeFallbacksToStatefulGate(t *testing.T) {
	t.Setenv("DEAD_NODE_SWEEPER_FENCE_UNFENCED_STATEFUL", "false")

	cases := []struct {
		name      string
		dynSetup  func() *dynamicfake.FakeDynamicClient
		withSec   bool
		factoryFn fencecfg.ClientFactory
	}{
		{
			name: "ErrTemplateNotFound selector mismatch falls back cleanly",
			dynSetup: func() *dynamicfake.FakeDynamicClient {
				tmpl := farTemplateCR("medik8s", "other-pool", map[string]any{"w1": "plug-w1"})
				spec := tmpl.Object["spec"].(map[string]any)
				spec["template"].(map[string]any)["spec"].(map[string]any)["nodeSelector"] = map[string]any{"matchLabels": map[string]any{"pool": "gpu"}}
				return deadNodeDynFake(tmpl)
			},
			withSec: true,
		},
		{
			name: "ErrMissingNodeMapping falls back cleanly",
			dynSetup: func() *dynamicfake.FakeDynamicClient {
				return deadNodeDynFake(farTemplateCR("medik8s", "datahub-tmpl", map[string]any{"other-node": "plug-2"}))
			},
			withSec: true,
		},
		{
			name: "403 RBAC ListTemplates falls back cleanly",
			dynSetup: func() *dynamicfake.FakeDynamicClient {
				d := deadNodeDynFake()
				d.PrependReactor("list", "fenceagentsremediationtemplates", func(ktesting.Action) (bool, runtime.Object, error) {
					return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "fence-agents-remediation.medik8s.io", Resource: "fenceagentsremediationtemplates"}, "", errors.New("forbidden"))
				})
				return d
			},
			withSec: false,
		},
		{
			name: "missing credential Secret falls back cleanly",
			dynSetup: func() *dynamicfake.FakeDynamicClient {
				return deadNodeDynFake(farTemplateCR("medik8s", "datahub-tmpl", map[string]any{"w1": "plug-w1"}))
			},
			withSec: false,
		},
		{
			name: "transient ErrProviderUnreachable falls back cleanly",
			dynSetup: func() *dynamicfake.FakeDynamicClient {
				return deadNodeDynFake(farTemplateCR("medik8s", "datahub-tmpl", map[string]any{"w1": "plug-w1"}))
			},
			withSec: true,
			factoryFn: func(string, map[string]string) (fenceprobe.StatusLister, error) {
				return &fakeFenceClient{powerErr: fmt.Errorf("%w: timeout", fencecfg.ErrProviderUnreachable)}, nil
			},
		},
		{
			name: "ErrAuthFailed falls back cleanly",
			dynSetup: func() *dynamicfake.FakeDynamicClient {
				return deadNodeDynFake(farTemplateCR("medik8s", "datahub-tmpl", map[string]any{"w1": "plug-w1"}))
			},
			withSec: true,
			factoryFn: func(string, map[string]string) (fenceprobe.StatusLister, error) {
				return &fakeFenceClient{powerErr: fmt.Errorf("%w: http 401", fencecfg.ErrAuthFailed)}, nil
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Stateful node falls back to stateful safety gate (blocked + unfenced_stateful_blocked escalation).
			pol, evts, mu := captureEscalations(t)
			n, pod, pv, pvc := statefulDeadNodeFixture("w1")
			objs := []runtime.Object{n, testutil.Node("w-canary", corev1.ConditionTrue, nil), pod, pv, pvc}
			if tc.withSec {
				objs = append(objs, farSecret("medik8s", "far-cred"))
			}
			cs := fake.NewSimpleClientset(objs...)
			s := deadNodeSweeperFor(cs, tc.dynSetup(), func(_ context.Context, node string) (bool, error) {
				return node == "w-canary", nil
			})
			s.queue = "dead-node-sweeper"
			s.fenceClientFactory = tc.factoryFn

			if err := s.run(heal.WithPolicy(context.Background(), pol)); err != nil {
				t.Fatal(err)
			}
			pol.ShutdownEscalation(context.Background())

			if kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
				t.Fatal("stateful node on fallback must stay untainted")
			}
			mu.Lock()
			gotEvts := append([]heal.EscalationEvent(nil), *evts...)
			mu.Unlock()
			if len(gotEvts) != 1 || gotEvts[0].GuardrailReason != "unfenced_stateful_blocked" {
				t.Fatalf("expected unfenced_stateful_blocked fallback escalation, got %+v", gotEvts)
			}

			// Stateless node on the exact same fallback path MUST still taint normally.
			cs2Objs := []runtime.Object{
				unknownNode("w2", 45*time.Minute),
				testutil.Node("w-canary", corev1.ConditionTrue, nil),
				stuckTerminatingPod("default", "web", "w2", 20*time.Minute),
			}
			if tc.withSec {
				cs2Objs = append(cs2Objs, farSecret("medik8s", "far-cred"))
			}
			cs2 := fake.NewSimpleClientset(cs2Objs...)
			s2 := deadNodeSweeperFor(cs2, tc.dynSetup(), func(_ context.Context, node string) (bool, error) {
				return node == "w-canary", nil
			})
			s2.queue = "dead-node-sweeper"
			s2.fenceClientFactory = tc.factoryFn
			if err := s2.run(ctx); err != nil {
				t.Fatal(err)
			}
			if !kube.HasTaint(testutil.GetNode(t, cs2, "w2").Spec.Taints, kube.TaintNodeOutOfService) {
				t.Fatal("stateless node on fallback must still taint without breaking cluster")
			}
		})
	}
}

type seqFenceClient struct {
	states      []fenceprobe.PowerState
	errs        []error
	ambiguousAt int // 1-based call index to return ErrAmbiguousInstance
	calls       int
	closedCount *atomic.Int32
}

func (f *seqFenceClient) CheckAuth(context.Context) error { return nil }
func (f *seqFenceClient) ListInstances(context.Context) ([]fenceprobe.Instance, error) {
	return nil, nil
}

func (f *seqFenceClient) ResolveInstance(_ context.Context, plug string) (fenceprobe.Instance, error) {
	f.calls++
	if f.ambiguousAt > 0 && f.calls == f.ambiguousAt {
		return fenceprobe.Instance{}, fmt.Errorf("%w: plug %q matched multiple VMs", fencecfg.ErrAmbiguousInstance, plug)
	}
	idx := f.calls - 1
	var err error
	if idx < len(f.errs) {
		err = f.errs[idx]
	}
	if err != nil {
		return fenceprobe.Instance{}, err
	}
	st := fenceprobe.PowerOff
	if len(f.states) > 0 {
		if idx < len(f.states) {
			st = f.states[idx]
		} else {
			st = f.states[len(f.states)-1]
		}
	}
	return fenceprobe.Instance{ID: "id-" + plug, Alias: plug, Names: []string{plug}, Status: st}, nil
}

func (f *seqFenceClient) GetPowerStatus(_ context.Context, _ string) (fenceprobe.PowerState, error) {
	return fenceprobe.PowerUnknown, nil
}

func (f *seqFenceClient) Close() error {
	if f.closedCount != nil {
		f.closedCount.Add(1)
	}
	return nil
}

func TestDeadNodeSweeperFenceProbeTwoConsecutivePowerOffGrantsOutOfService(t *testing.T) {
	t.Setenv("DEAD_NODE_SWEEPER_FENCE_UNFENCED_STATEFUL", "false")
	n, pod, pv, pvc := statefulDeadNodeFixture("w1")
	cs := fake.NewSimpleClientset(n, testutil.Node("w-canary", corev1.ConditionTrue, nil), pod, pv, pvc, farSecret("medik8s", "far-cred"))
	dyn := deadNodeDynFake(farTemplateCR("medik8s", "datahub-tmpl", map[string]any{"w1": "plug-w1"}))

	var closed atomic.Int32
	client := &seqFenceClient{
		states:      []fenceprobe.PowerState{fenceprobe.PowerOff, fenceprobe.PowerOff},
		closedCount: &closed,
	}
	var slept []time.Duration
	s := deadNodeSweeperFor(cs, dyn, func(_ context.Context, node string) (bool, error) {
		return node == "w-canary", nil
	})
	s.queue = "dead-node-sweeper"
	s.fenceConfirmSleep = func(_ context.Context, d time.Duration) error {
		slept = append(slept, d)
		return nil
	}
	s.fenceClientFactory = func(string, map[string]string) (fenceprobe.StatusLister, error) {
		return client, nil
	}

	if err := s.run(ctx); err != nil {
		t.Fatal(err)
	}
	if client.calls != 2 {
		t.Fatalf("expected 2 consecutive probe reads, got %d", client.calls)
	}
	if closed.Load() != 1 {
		t.Fatalf("expected Close called once, got %d", closed.Load())
	}
	if len(slept) != 1 || slept[0] != defaultFenceConfirmGap {
		t.Fatalf("expected single %v confirm gap sleep, got %v", defaultFenceConfirmGap, slept)
	}
	if !kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
		t.Fatal("2 consecutive PowerOff reads must grant out-of-service taint")
	}
}

func TestDeadNodeSweeperFenceProbeSecondReadFailureRefusesOutOfService(t *testing.T) {
	t.Setenv("DEAD_NODE_SWEEPER_FENCE_UNFENCED_STATEFUL", "false")

	cases := []struct {
		name       string
		client     *seqFenceClient
		cancelGap  bool
		wantReason string
	}{
		{
			name:       "PowerOff then PowerOn blocks and escalates",
			client:     &seqFenceClient{states: []fenceprobe.PowerState{fenceprobe.PowerOff, fenceprobe.PowerOn}},
			wantReason: "fenceprobe_power_on",
		},
		{
			name:       "PowerOff then PowerUnknown blocks and escalates",
			client:     &seqFenceClient{states: []fenceprobe.PowerState{fenceprobe.PowerOff, fenceprobe.PowerUnknown}},
			wantReason: "fenceprobe_power_unknown",
		},
		{
			name:       "PowerOff then ErrAmbiguousInstance blocks and escalates",
			client:     &seqFenceClient{states: []fenceprobe.PowerState{fenceprobe.PowerOff, fenceprobe.PowerOff}, ambiguousAt: 2},
			wantReason: "fenceprobe_ambiguous",
		},
		{
			name: "PowerOff then HTTP 429 error falls back fail-closed",
			client: &seqFenceClient{
				states: []fenceprobe.PowerState{fenceprobe.PowerOff, fenceprobe.PowerOff},
				errs:   []error{nil, fmt.Errorf("%w: HTTP 429 Too Many Requests", fencecfg.ErrProviderUnreachable)},
			},
			wantReason: "unfenced_stateful_blocked",
		},
		{
			name: "PowerOff then HTTP 500 error falls back fail-closed",
			client: &seqFenceClient{
				states: []fenceprobe.PowerState{fenceprobe.PowerOff, fenceprobe.PowerOff},
				errs:   []error{nil, fmt.Errorf("%w: HTTP 500 Internal Server Error", fencecfg.ErrProviderUnreachable)},
			},
			wantReason: "unfenced_stateful_blocked",
		},
		{
			name:       "confirm sleep cancelled fails closed",
			client:     &seqFenceClient{states: []fenceprobe.PowerState{fenceprobe.PowerOff, fenceprobe.PowerOff}},
			cancelGap:  true,
			wantReason: "unfenced_stateful_blocked",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pol, evts, mu := captureEscalations(t)
			n, pod, pv, pvc := statefulDeadNodeFixture("w1")
			cs := fake.NewSimpleClientset(n, testutil.Node("w-canary", corev1.ConditionTrue, nil), pod, pv, pvc, farSecret("medik8s", "far-cred"))
			dyn := deadNodeDynFake(farTemplateCR("medik8s", "datahub-tmpl", map[string]any{"w1": "plug-w1"}))

			s := deadNodeSweeperFor(cs, dyn, func(_ context.Context, node string) (bool, error) {
				return node == "w-canary", nil
			})
			s.queue = "dead-node-sweeper"
			s.fenceConfirmSleep = func(context.Context, time.Duration) error {
				if tc.cancelGap {
					return context.Canceled
				}
				return nil
			}
			s.fenceClientFactory = func(string, map[string]string) (fenceprobe.StatusLister, error) {
				return tc.client, nil
			}

			if err := s.run(heal.WithPolicy(context.Background(), pol)); err != nil {
				t.Fatal(err)
			}
			pol.ShutdownEscalation(context.Background())

			if kube.HasTaint(testutil.GetNode(t, cs, "w1").Spec.Taints, kube.TaintNodeOutOfService) {
				t.Fatalf("%s: expected out-of-service taint to be refused", tc.name)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(*evts) != 1 || (*evts)[0].GuardrailReason != tc.wantReason {
				t.Fatalf("escalations = %+v, want %s", *evts, tc.wantReason)
			}
		})
	}
}
