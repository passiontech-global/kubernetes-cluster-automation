package konnectivitypatcher

import (
	"context"
	"slices"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

type staticDSReader struct {
	ds  *appsv1.DaemonSet
	err error
}

func (s staticDSReader) Get(_ context.Context, _ client.ObjectKey, obj client.Object, _ ...client.GetOption) error {
	if s.err != nil {
		return s.err
	}
	target := obj.(*appsv1.DaemonSet)
	s.ds.DeepCopyInto(target)
	return nil
}

func TestKeepaliveTimeFromEnv(t *testing.T) {
	for _, tc := range []struct {
		name string
		val  string
		want string
	}{
		{"unset defaults to 45s", "", "45s"},
		{"valid 45s", "45s", "45s"},
		{"valid minimum 30s", "30s", "30s"},
		{"valid 60s", "60s", "60s"},
		{"reject 29s below min", "29s", "45s"},
		{"reject 0s", "0s", "45s"},
		{"reject negative", "-10s", "45s"},
		{"reject invalid duration", "not-a-duration", "45s"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("KONNECTIVITY_AGENT_KEEPALIVE_TIME", tc.val)
			if got := keepaliveTimeFromEnv(); got != tc.want {
				t.Fatalf("keepaliveTimeFromEnv() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestKonnectivityKeepaliveAppendAndPreserveK0sFlags(t *testing.T) {
	k0sFlags := []string{
		"--logtostderr=true",
		"--proxy-server-host=10.0.0.1",
		"--proxy-server-port=8132",
		"--ca-cert=/etc/k0s/ca.crt",
		"--agent-cert=/etc/k0s/agent.crt",
	}
	ds := konnectivityDS("system-node-critical", "25m", "32Mi")
	ds.Spec.Template.Spec.Containers[0].Args = slices.Clone(k0sFlags)
	ds.Spec.Template.Spec.Containers[0].Resources.Limits = corev1.ResourceList{
		corev1.ResourceMemory: resource.MustParse("128Mi"),
	}

	cs := fake.NewSimpleClientset(ds)
	var gotType types.PatchType
	cs.PrependReactor("patch", "daemonsets", func(a ktesting.Action) (bool, runtime.Object, error) {
		gotType = a.(ktesting.PatchAction).GetPatchType()
		return false, nil, nil
	})

	r := &konnectivityPatcher{cs: cs}
	res, err := r.Reconcile(t.Context(), reconcile.Request{})
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if res.RequeueAfter == 0 {
		t.Fatal("expected RequeueAfter safety-net interval")
	}
	if gotType != types.JSONPatchType {
		t.Fatalf("patch type = %v, want %v", gotType, types.JSONPatchType)
	}

	got := getKonnectivityDS(t, cs)
	c := konnectivityContainer(t, got)
	wantArgs := append(slices.Clone(k0sFlags), "--keepalive-time=45s")
	if !slices.Equal(c.Args, wantArgs) {
		t.Fatalf("args = %v, want %v", c.Args, wantArgs)
	}
	if lim := c.Resources.Limits.Memory().String(); lim != "128Mi" {
		t.Fatalf("existing memory limit clobbered: got %s, want 128Mi", lim)
	}
}

func TestKonnectivityKeepaliveUpdateWhenDrifted(t *testing.T) {
	for _, tc := range []struct {
		name     string
		envVal   string
		inArgs   []string
		wantArgs []string
	}{
		{
			name:     "equals form drifted",
			envVal:   "45s",
			inArgs:   []string{"--proxy-server-port=8132", "--keepalive-time=1h0m0s", "--v=2"},
			wantArgs: []string{"--proxy-server-port=8132", "--keepalive-time=45s", "--v=2"},
		},
		{
			name:     "two-token space form drifted",
			envVal:   "45s",
			inArgs:   []string{"--proxy-server-port=8132", "--keepalive-time", "1h", "--v=2"},
			wantArgs: []string{"--proxy-server-port=8132", "--keepalive-time=45s", "--v=2"},
		},
		{
			name:     "custom env 60s updates existing",
			envVal:   "60s",
			inArgs:   []string{"--proxy-server-port=8132", "--keepalive-time=45s"},
			wantArgs: []string{"--proxy-server-port=8132", "--keepalive-time=60s"},
		},
		{
			name:     "duplicate keepalive flags collapsed cleanly",
			envVal:   "45s",
			inArgs:   []string{"--keepalive-time=1h", "--proxy-server-port=8132", "--keepalive-time=5m"},
			wantArgs: []string{"--keepalive-time=45s", "--proxy-server-port=8132"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("KONNECTIVITY_AGENT_KEEPALIVE_TIME", tc.envVal)
			ds := konnectivityDS("system-node-critical", "25m", "32Mi")
			ds.Spec.Template.Spec.Containers[0].Args = slices.Clone(tc.inArgs)
			cs := fake.NewSimpleClientset(ds)

			r := &konnectivityPatcher{cs: cs, keepaliveTime: keepaliveTimeFromEnv()}
			if _, err := r.Reconcile(t.Context(), reconcile.Request{}); err != nil {
				t.Fatalf("reconcile: %v", err)
			}
			c := konnectivityContainer(t, getKonnectivityDS(t, cs))
			if !slices.Equal(c.Args, tc.wantArgs) {
				t.Fatalf("args = %v, want %v", c.Args, tc.wantArgs)
			}
		})
	}
}

func TestKonnectivityKeepaliveNoOpWithK0sFlags(t *testing.T) {
	ds := konnectivityDS("system-node-critical", "25m", "32Mi")
	ds.Spec.Template.Spec.Containers[0].Args = []string{
		"--proxy-server-host=10.0.0.1",
		"--keepalive-time=45s",
		"--v=2",
	}
	cs := fake.NewSimpleClientset(ds)
	var patched bool
	forbidDSPatch(cs, &patched)

	r := &konnectivityPatcher{cs: cs}
	if _, err := r.Reconcile(t.Context(), reconcile.Request{}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if patched {
		t.Fatal("patched DS even though priorityClass, requests, and --keepalive-time=45s matched")
	}
}

func TestKonnectivityKeepaliveSkipsUnsettledDaemonSet(t *testing.T) {
	ds := konnectivityDS("", "", "")
	ds.Status.ObservedGeneration = ds.Generation - 1
	cs := fake.NewSimpleClientset(ds)
	var patched bool
	forbidDSPatch(cs, &patched)

	r := &konnectivityPatcher{cs: cs}
	if _, err := r.Reconcile(t.Context(), reconcile.Request{}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if patched {
		t.Fatal("patched unsettled DaemonSet with missing keepalive/requests")
	}
}

func TestKonnectivityKeepaliveRejectsBelow30sAtSetup(t *testing.T) {
	t.Setenv("KONNECTIVITY_AGENT_KEEPALIVE_TIME", "15s")
	cs := fake.NewSimpleClientset(konnectivityDS("system-node-critical", "25m", "32Mi"))
	m := testutil.NewStubManager()
	if err := Setup(shared.Deps{Name: "konnectivity-patcher", Mgr: m, CS: cs}); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if len(m.Added) != 1 {
		t.Fatalf("expected 1 registered controller, got %d", len(m.Added))
	}
	r := &konnectivityPatcher{cs: cs, keepaliveTime: keepaliveTimeFromEnv()}
	if _, err := r.Reconcile(t.Context(), reconcile.Request{}); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	c := konnectivityContainer(t, getKonnectivityDS(t, cs))
	if !slices.Contains(c.Args, "--keepalive-time=45s") {
		t.Fatalf("expected rejected <30s env to fall back to --keepalive-time=45s, got args=%v", c.Args)
	}
}

func TestKonnectivityConfirmDirectAndPreconditionRace(t *testing.T) {
	stale := konnectivityDS("system-node-critical", "25m", "32Mi")
	liveOK := konnectivityDS("system-node-critical", "25m", "32Mi")
	liveOK.Spec.Template.Spec.Containers[0].Args = []string{"--keepalive-time=45s"}

	cs := fake.NewSimpleClientset(liveOK)
	var patched bool
	forbidDSPatch(cs, &patched)

	r := &konnectivityPatcher{cs: cs, reader: staticDSReader{ds: stale}}
	if _, err := r.Reconcile(t.Context(), reconcile.Request{}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if patched {
		t.Fatal("stale cache drift triggered patch when direct CS was already pinned")
	}

	// Precondition 409 Conflict retries cleanly without error propagation;
	// 422 Invalid returns err for exponential backoff + IncError (M5).
	ds := konnectivityDS("system-node-critical", "25m", "32Mi")
	ds.Spec.Template.Spec.Containers[0].Args = []string{"--keepalive-time=1h"}
	csRace := fake.NewSimpleClientset(ds)
	csRace.PrependReactor("patch", "daemonsets", func(_ ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewConflict(
			schema.GroupResource{Group: "apps", Resource: "daemonsets"}, "konnectivity-agent", nil)
	})
	rRace := &konnectivityPatcher{cs: csRace}
	res, err := rRace.Reconcile(t.Context(), reconcile.Request{})
	if err != nil {
		t.Fatalf("expected nil error on 409 Conflict race, got %v", err)
	}
	if res.RequeueAfter != time.Second {
		t.Fatalf("expected 1s retry on 409 race, got %s", res.RequeueAfter)
	}
}
