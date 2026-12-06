package kube_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	discoveryfake "k8s.io/client-go/discovery/fake"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/testhelp"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

func workerOnlyNode(name string) *corev1.Node {
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:   name,
			Labels: map[string]string{"kubernetes.io/hostname": name},
		},
	}
}

func cpNode(name string) *corev1.Node {
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name: name,
			Labels: map[string]string{
				"kubernetes.io/hostname":                name,
				"node-role.kubernetes.io/control-plane": "",
			},
		},
	}
}

func mirrorEndpointSlice(labels, annotations map[string]string) *discoveryv1.EndpointSlice {
	return &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "kubernetes",
			Namespace: "default",
			Labels: func() map[string]string {
				out := map[string]string{"kubernetes.io/service-name": "kubernetes"}
				for k, v := range labels {
					out[k] = v
				}
				return out
			}(),
			Annotations: annotations,
		},
	}
}

func k0sClusterConfigObj(name string, spec map[string]any) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "k0s.k0sproject.io/v1beta1",
			"kind":       "ClusterConfig",
			"metadata": map[string]any{
				"name":      name,
				"namespace": "kube-system",
			},
			"spec": spec,
		},
	}
}

func TestDetectClusterTopologyEnvOverrides(t *testing.T) {
	cases := []struct {
		name     string
		envVal   string
		wantCP   string
		wantMgmt bool
	}{
		{name: "standalone", envVal: "standalone", wantCP: kube.CPHostingSelfHosted, wantMgmt: false},
		{name: "k0smotron-child", envVal: "k0smotron-child", wantCP: kube.CPHostingHostedK0smotron, wantMgmt: false},
		{name: "k0smotron-management", envVal: "k0smotron-management", wantCP: kube.CPHostingSelfHosted, wantMgmt: true},
		{name: "auto_empty_clients", envVal: "auto", wantCP: kube.CPHostingSelfHosted, wantMgmt: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(kube.TopologyEnvKey, tc.envVal)
			mode := kube.TopologyModeFromEnv()
			if mode != tc.envVal {
				t.Fatalf("TopologyModeFromEnv() = %q, want %q", mode, tc.envVal)
			}
			got, transient := kube.DetectClusterTopology(t.Context(), kube.TopologyOpts{})
			if transient {
				t.Fatalf("unexpected transient=true")
			}
			if got.CPHosting != tc.wantCP || got.IsK0smotronManagement != tc.wantMgmt {
				t.Fatalf("got %+v, want CPHosting=%q IsMgmt=%v", got, tc.wantCP, tc.wantMgmt)
			}
		})
	}

	t.Run("invalid_falls_back_to_auto_with_warn", func(t *testing.T) {
		var warned bool
		envx.SetWarnf(func(_ string, _ ...any) { warned = true })
		t.Cleanup(func() { envx.SetWarnf(nil) })

		t.Setenv(kube.TopologyEnvKey, "bogus-mode")
		if got := kube.TopologyModeFromEnv(); got != kube.TopologyModeAuto {
			t.Fatalf("TopologyModeFromEnv() = %q, want %q", got, kube.TopologyModeAuto)
		}
		if !warned {
			t.Fatal("expected envx warning on invalid CLUSTER_CP_TOPOLOGY")
		}
	})
}

func TestDetectClusterTopologyAuto(t *testing.T) {
	t.Run("standalone_k0s_pure_controller_zero_cp_nodes_no_mirror", func(t *testing.T) {
		cs := fake.NewSimpleClientset(workerOnlyNode("worker-1"), workerOnlyNode("worker-2"))
		dyn := testhelp.NewDynamicClient()
		got, transient := kube.DetectClusterTopology(t.Context(), kube.TopologyOpts{
			CS: cs, Dyn: dyn, Mode: kube.TopologyModeAuto,
		})
		if transient || got.CPHosting != kube.CPHostingSelfHosted || got.IsK0smotronManagement {
			t.Fatalf("got (%+v, %v), want self-hosted non-mgmt", got, transient)
		}
	})

	t.Run("standalone_k0s_with_k0s_endpoint_reconciler_lease_even_with_mirror_label", func(t *testing.T) {
		cs := fake.NewSimpleClientset(
			workerOnlyNode("worker-1"),
			mirrorEndpointSlice(map[string]string{
				"endpointslice.kubernetes.io/managed-by": "endpointslicemirroring-controller.k8s.io",
			}, nil),
			&coordinationv1.Lease{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "k0s-endpoint-reconciler",
					Namespace: "kube-node-lease",
				},
			},
		)
		got, _ := kube.DetectClusterTopology(t.Context(), kube.TopologyOpts{
			CS: cs, Mode: kube.TopologyModeAuto,
		})
		if got.CPHosting != kube.CPHostingSelfHosted || got.IsK0smotronManagement {
			t.Fatalf("got %+v, want self-hosted when k0s-endpoint-reconciler lease exists", got)
		}
	})

	t.Run("hosted_child_via_endpointslice_mirror_and_no_lease", func(t *testing.T) {
		cs := fake.NewSimpleClientset(
			workerOnlyNode("worker-1"),
			mirrorEndpointSlice(map[string]string{
				"endpointslice.kubernetes.io/managed-by": "endpointslicemirroring-controller.k8s.io",
			}, nil),
		)
		got, transient := kube.DetectClusterTopology(t.Context(), kube.TopologyOpts{
			CS: cs, Dyn: testhelp.NewDynamicClient(), Mode: kube.TopologyModeAuto,
		})
		if transient || !got.IsHostedControlPlane() || got.IsK0smotronManagement {
			t.Fatalf("got (%+v, %v), want hosted-k0smotron", got, transient)
		}
	})

	t.Run("hosted_child_via_mirror_annotation", func(t *testing.T) {
		cs := fake.NewSimpleClientset(
			workerOnlyNode("worker-1"),
			mirrorEndpointSlice(nil, map[string]string{
				"endpointslice.kubernetes.io/mirror": "true",
			}),
		)
		got, _ := kube.DetectClusterTopology(t.Context(), kube.TopologyOpts{
			CS: cs, Mode: kube.TopologyModeAuto,
		})
		if !got.IsHostedControlPlane() {
			t.Fatalf("got %+v, want hosted-k0smotron", got)
		}
	})

	t.Run("hosted_child_via_clusterconfig_k0smotron_entrypoint", func(t *testing.T) {
		cs := fake.NewSimpleClientset(workerOnlyNode("worker-1"))
		dyn := testhelp.NewDynamicClient(k0sClusterConfigObj("k0s", map[string]any{
			"api": map[string]any{
				"sans": []any{"kmc-child-k0smotron-entrypoint.child-ns.svc"},
			},
		}))
		got, transient := kube.DetectClusterTopology(t.Context(), kube.TopologyOpts{
			CS: cs, Dyn: dyn, Mode: kube.TopologyModeAuto,
		})
		if transient || !got.IsHostedControlPlane() {
			t.Fatalf("got (%+v, %v), want hosted-k0smotron via ClusterConfig", got, transient)
		}
	})

	t.Run("hosted_child_via_clusterconfig_endpoint_reconciler_none", func(t *testing.T) {
		cs := fake.NewSimpleClientset(workerOnlyNode("worker-1"))
		dyn := testhelp.NewDynamicClient(k0sClusterConfigObj("k0s", map[string]any{
			"api": map[string]any{
				"extraArgs": map[string]any{
					"endpoint-reconciler-type": "none",
				},
			},
		}))
		got, _ := kube.DetectClusterTopology(t.Context(), kube.TopologyOpts{
			CS: cs, Dyn: dyn, Mode: kube.TopologyModeAuto,
		})
		if !got.IsHostedControlPlane() {
			t.Fatalf("got %+v, want hosted-k0smotron via endpoint-reconciler-type=none", got)
		}
	})

	t.Run("management_cluster_kcp_crd_stays_self_hosted", func(t *testing.T) {
		cs := fake.NewSimpleClientset(workerOnlyNode("mgmt-worker"))
		fd := cs.Discovery().(*discoveryfake.FakeDiscovery)
		fd.Resources = []*metav1.APIResourceList{
			{
				GroupVersion: "controlplane.cluster.x-k8s.io/v1beta2",
				APIResources: []metav1.APIResource{{Name: "k0smotroncontrolplanes", Kind: "K0smotronControlPlane"}},
			},
		}
		got, transient := kube.DetectClusterTopology(t.Context(), kube.TopologyOpts{
			CS: cs, Mode: kube.TopologyModeAuto,
		})
		if transient || got.CPHosting != kube.CPHostingSelfHosted || !got.IsK0smotronManagement {
			t.Fatalf("got (%+v, %v), want self-hosted + management=true", got, transient)
		}
	})

	t.Run("management_cluster_k0smotron_cluster_crd", func(t *testing.T) {
		cs := fake.NewSimpleClientset(cpNode("mgmt-cp-1"))
		fd := cs.Discovery().(*discoveryfake.FakeDiscovery)
		fd.Resources = []*metav1.APIResourceList{
			{
				GroupVersion: "k0smotron.io/v1beta1",
				APIResources: []metav1.APIResource{{Name: "clusters", Kind: "Cluster"}},
			},
		}
		got, _ := kube.DetectClusterTopology(t.Context(), kube.TopologyOpts{
			CS: cs, Mode: kube.TopologyModeAuto,
		})
		if got.CPHosting != kube.CPHostingSelfHosted || !got.IsK0smotronManagement {
			t.Fatalf("got %+v, want self-hosted + management=true", got)
		}
	})

	t.Run("kubeadm_capi_cluster_not_misclassified_as_k0smotron_management", func(t *testing.T) {
		cs := fake.NewSimpleClientset(cpNode("cp-1"))
		fd := cs.Discovery().(*discoveryfake.FakeDiscovery)
		fd.Resources = []*metav1.APIResourceList{
			{
				GroupVersion: "controlplane.cluster.x-k8s.io/v1beta1",
				APIResources: []metav1.APIResource{{Name: "kubeadmcontrolplanes", Kind: "KubeadmControlPlane"}},
			},
		}
		got, _ := kube.DetectClusterTopology(t.Context(), kube.TopologyOpts{
			CS: cs, Mode: kube.TopologyModeAuto,
		})
		if got.CPHosting != kube.CPHostingSelfHosted || got.IsK0smotronManagement {
			t.Fatalf("got %+v, want non-management", got)
		}
	})

	t.Run("403_on_lease_and_clusterconfig_fails_safe_to_self_hosted", func(t *testing.T) {
		cs := fake.NewSimpleClientset(
			workerOnlyNode("worker-1"),
			mirrorEndpointSlice(map[string]string{
				"endpointslice.kubernetes.io/managed-by": "endpointslicemirroring-controller.k8s.io",
			}, nil),
		)
		cs.PrependReactor("get", "leases", func(_ k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(
				schema.GroupResource{Group: "coordination.k8s.io", Resource: "leases"},
				"k0s-endpoint-reconciler", errors.New("forbidden"))
		})
		dyn := testhelp.NewDynamicClient()
		dyn.PrependReactor("list", "clusterconfigs", func(_ k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(
				schema.GroupResource{Group: "k0s.k0sproject.io", Resource: "clusterconfigs"},
				"", errors.New("forbidden"))
		})
		got, transient := kube.DetectClusterTopology(t.Context(), kube.TopologyOpts{
			CS: cs, Dyn: dyn, Mode: kube.TopologyModeAuto,
		})
		if transient || got.CPHosting != kube.CPHostingSelfHosted {
			t.Fatalf("got (%+v, %v), want fail-safe self-hosted with transient=false on 403", got, transient)
		}
	})
}

func TestTopologyDetectorCacheAndSingleflight(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var mu sync.Mutex
	curTime := now
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curTime
	}

	var listCalls atomic.Int32
	cs := fake.NewSimpleClientset(
		workerOnlyNode("worker-1"),
		mirrorEndpointSlice(map[string]string{
			"endpointslice.kubernetes.io/managed-by": "endpointslicemirroring-controller.k8s.io",
		}, nil),
	)
	cs.PrependReactor("list", "nodes", func(_ k8stesting.Action) (bool, runtime.Object, error) {
		listCalls.Add(1)
		return false, nil, nil
	})

	var observed []kube.ClusterTopology
	var obsMu sync.Mutex
	det := kube.NewTopologyDetector(kube.TopologyOpts{
		CS:       cs,
		Mode:     kube.TopologyModeAuto,
		Now:      nowFn,
		TTL:      15 * time.Minute,
		RetryTTL: 30 * time.Second,
		OnObserve: func(top kube.ClusterTopology) {
			obsMu.Lock()
			observed = append(observed, top)
			obsMu.Unlock()
		},
	})

	ctx := t.Context()
	// Concurrent calls coalesce under singleflight + 15m cache.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got := det.Topology(ctx)
			if !got.IsHostedControlPlane() {
				t.Errorf("got %+v, want hosted-k0smotron", got)
			}
		}()
	}
	wg.Wait()
	if gotCalls := listCalls.Load(); gotCalls != 1 {
		t.Fatalf("node list calls = %d, want 1", gotCalls)
	}

	// Advance 10m: still cached.
	mu.Lock()
	curTime = curTime.Add(10 * time.Minute)
	mu.Unlock()
	_ = det.Topology(ctx)
	if gotCalls := listCalls.Load(); gotCalls != 1 {
		t.Fatalf("after 10m node list calls = %d, want 1", gotCalls)
	}

	// Advance past 15m TTL: refreshes once.
	mu.Lock()
	curTime = curTime.Add(6 * time.Minute)
	mu.Unlock()
	_ = det.Topology(ctx)
	if gotCalls := listCalls.Load(); gotCalls != 2 {
		t.Fatalf("after 16m node list calls = %d, want 2", gotCalls)
	}

	// Transient node list failure uses short 30s retry TTL and fails safe.
	var errMode atomic.Bool
	errCS := fake.NewSimpleClientset(workerOnlyNode("worker-1"))
	var errCalls atomic.Int32
	errCS.PrependReactor("list", "nodes", func(_ k8stesting.Action) (bool, runtime.Object, error) {
		errCalls.Add(1)
		if errMode.Load() {
			return true, nil, errors.New("apiserver timeout")
		}
		return false, nil, nil
	})
	errMode.Store(true)
	errDet := kube.NewTopologyDetector(kube.TopologyOpts{
		CS:       errCS,
		Mode:     kube.TopologyModeAuto,
		Now:      nowFn,
		TTL:      15 * time.Minute,
		RetryTTL: 30 * time.Second,
	})
	got := errDet.Topology(ctx)
	if got.CPHosting != kube.CPHostingSelfHosted {
		t.Fatalf("got %+v, want fail-safe self-hosted", got)
	}
	mu.Lock()
	curTime = curTime.Add(31 * time.Second)
	mu.Unlock()
	errMode.Store(false)
	_ = errDet.Topology(ctx)
	if gotCalls := errCalls.Load(); gotCalls != 2 {
		t.Fatalf("after 31s retry TTL node list calls = %d, want 2", gotCalls)
	}
	_ = context.Background()
}

type failingDiscovery struct {
	discovery.DiscoveryInterfaces
	failGroups    *atomic.Bool
	failResources *atomic.Bool
}

func (d *failingDiscovery) ServerGroups() (*metav1.APIGroupList, error) {
	if d.failGroups != nil && d.failGroups.Load() {
		return nil, errors.New("apiserver discovery timeout")
	}
	return d.DiscoveryInterfaces.ServerGroups()
}

func (d *failingDiscovery) ServerResourcesForGroupVersion(gv string) (*metav1.APIResourceList, error) {
	if d.failResources != nil && d.failResources.Load() {
		return nil, errors.New("apiserver resource discovery timeout")
	}
	return d.DiscoveryInterfaces.ServerResourcesForGroupVersion(gv)
}

type customDiscoveryCS struct {
	kubernetes.Interface
	disc discovery.DiscoveryInterfaces
}

func (c *customDiscoveryCS) Discovery() discovery.DiscoveryInterfaces {
	return c.disc
}

func TestTopologyDetectorTransientManagementAndNilCtx(t *testing.T) {
	t.Run("nil_context_and_discovery_server_groups_retry_ttl", func(t *testing.T) {
		var mu sync.Mutex
		curTime := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
		nowFn := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return curTime
		}

		baseCS := fake.NewSimpleClientset(cpNode("cp-1"))
		fd := baseCS.Discovery().(*discoveryfake.FakeDiscovery)
		var failGroups atomic.Bool
		failGroups.Store(true)
		cs := &customDiscoveryCS{
			Interface: baseCS,
			disc:      &failingDiscovery{DiscoveryInterfaces: fd, failGroups: &failGroups},
		}

		det := kube.NewTopologyDetector(kube.TopologyOpts{
			CS:       cs,
			Mode:     kube.TopologyModeAuto,
			Now:      nowFn,
			TTL:      15 * time.Minute,
			RetryTTL: 30 * time.Second,
		})

		// Nil context must not panic, and transient discovery error must short-cache via RetryTTL.
		var nilCtx context.Context
		got := det.Topology(nilCtx)
		if got.CPHosting != kube.CPHostingSelfHosted || got.IsK0smotronManagement {
			t.Fatalf("got %+v on transient discovery error, want fail-safe self-hosted non-mgmt", got)
		}

		// Recovery while cached within RetryTTL stays false; after 31s (> RetryTTL) it detects mgmt=true.
		fd.Resources = []*metav1.APIResourceList{{
			GroupVersion: "k0smotron.io/v1beta1",
			APIResources: []metav1.APIResource{{Name: "clusters", Kind: "Cluster"}},
		}}
		failGroups.Store(false)

		mu.Lock()
		curTime = curTime.Add(31 * time.Second)
		mu.Unlock()
		got = det.Topology(nilCtx)
		if !got.IsK0smotronManagement || got.CPHosting != kube.CPHostingSelfHosted {
			t.Fatalf("after 31s retry TTL got %+v, want IsK0smotronManagement=true, self-hosted", got)
		}
	})

	t.Run("discovery_group_resources_error_marks_transient", func(t *testing.T) {
		baseCS := fake.NewSimpleClientset(cpNode("cp-1"))
		fd := baseCS.Discovery().(*discoveryfake.FakeDiscovery)
		fd.Resources = []*metav1.APIResourceList{{
			GroupVersion: "k0smotron.io/v1beta1",
			APIResources: []metav1.APIResource{{Name: "clusters", Kind: "Cluster"}},
		}}
		var failResources atomic.Bool
		failResources.Store(true)
		cs := &customDiscoveryCS{
			Interface: baseCS,
			disc:      &failingDiscovery{DiscoveryInterfaces: fd, failResources: &failResources},
		}
		got, transient := kube.DetectClusterTopology(t.Context(), kube.TopologyOpts{
			CS:   cs,
			Mode: kube.TopologyModeAuto,
		})
		if !transient || got.IsK0smotronManagement || got.CPHosting != kube.CPHostingSelfHosted {
			t.Fatalf("got (%+v, transient=%v), want self-hosted non-mgmt with transient=true", got, transient)
		}
	})

	t.Run("dyn_crd_transient_error_marks_transient", func(t *testing.T) {
		cs := fake.NewSimpleClientset(cpNode("cp-1"))
		dyn := testhelp.NewDynamicClient()
		dyn.PrependReactor("get", "customresourcedefinitions", func(_ k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewServiceUnavailable("etcd timeout")
		})
		got, transient := kube.DetectClusterTopology(t.Context(), kube.TopologyOpts{
			CS:   cs,
			Dyn:  dyn,
			Mode: kube.TopologyModeAuto,
		})
		if !transient || got.IsK0smotronManagement || got.CPHosting != kube.CPHostingSelfHosted {
			t.Fatalf("got (%+v, transient=%v), want self-hosted non-mgmt with transient=true", got, transient)
		}
	})
}
