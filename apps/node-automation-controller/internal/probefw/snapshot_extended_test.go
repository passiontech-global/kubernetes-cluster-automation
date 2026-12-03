package probefw

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	nodev1 "k8s.io/api/node/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	schedulingv1 "k8s.io/api/scheduling/v1"
	storagev1 "k8s.io/api/storage/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	ctrlfake "sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/testhelp"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

func TestExtendedSnapshotCensusesAndServicesByNS(t *testing.T) {
	cs := fake.NewSimpleClientset(
		&networkingv1.Ingress{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "app"}},
		&networkingv1.IngressClass{ObjectMeta: metav1.ObjectMeta{Name: "nginx"}},
		&storagev1.StorageClass{ObjectMeta: metav1.ObjectMeta{Name: "fast"}, Provisioner: "ebs.csi.aws.com"},
		&networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "deny-all", Namespace: "app"}},
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "crb-1"}},
		&rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "rb-1", Namespace: "app"}},
		&corev1.ResourceQuota{ObjectMeta: metav1.ObjectMeta{Name: "rq-1", Namespace: "app"}},
		&autoscalingv2.HorizontalPodAutoscaler{ObjectMeta: metav1.ObjectMeta{Name: "hpa-1", Namespace: "app"}},
		&appsv1.ControllerRevision{ObjectMeta: metav1.ObjectMeta{Name: "cr-1", Namespace: "app"}},
		&corev1.LimitRange{ObjectMeta: metav1.ObjectMeta{Name: "lr-1", Namespace: "app"}},
		&schedulingv1.PriorityClass{ObjectMeta: metav1.ObjectMeta{Name: "pc-1"}},
		&nodev1.RuntimeClass{ObjectMeta: metav1.ObjectMeta{Name: "rc-1"}},
		&storagev1.CSINode{ObjectMeta: metav1.ObjectMeta{Name: "node-1"}},
		&storagev1.VolumeAttachment{ObjectMeta: metav1.ObjectMeta{Name: "va-1"}},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "svc-a", Namespace: "app"}},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "svc-b", Namespace: "other"}},
	)

	resources := []string{
		"ingresses",
		"ingressclasses",
		"storageclasses",
		"networkpolicies",
		"clusterrolebindings",
		"rolebindings",
		"resourcequotas",
		"horizontalpodautoscalers",
		"controllerrevisions",
		"limitranges",
		"priorityclasses",
		"runtimeclasses",
		"csinodes",
		"volumeattachments",
		"services",
	}
	counts := make(map[string]*atomic.Int32, len(resources))
	for _, r := range resources {
		var c atomic.Int32
		counts[r] = &c
		counter := &c
		cs.PrependReactor("list", r, func(ktesting.Action) (bool, runtime.Object, error) {
			counter.Add(1)
			return false, nil, nil
		})
	}

	d := &Deps{CS: cs}
	ctx := WithSweepSnapshot(t.Context(), d)

	// Query every extended memo twice within one sweep; each resource should issue 1 LIST.
	for range 2 {
		if items, err := d.AllIngresses(ctx); err != nil || len(items) != 1 {
			t.Fatalf("AllIngresses = (%d, %v), want (1, nil)", len(items), err)
		}
		if items, err := d.AllIngressClasses(ctx); err != nil || len(items) != 1 {
			t.Fatalf("AllIngressClasses = (%d, %v), want (1, nil)", len(items), err)
		}
		if items, err := d.AllStorageClasses(ctx); err != nil || len(items) != 1 {
			t.Fatalf("AllStorageClasses = (%d, %v), want (1, nil)", len(items), err)
		}
		if items, err := d.AllNetworkPolicies(ctx); err != nil || len(items) != 1 {
			t.Fatalf("AllNetworkPolicies = (%d, %v), want (1, nil)", len(items), err)
		}
		if items, err := d.AllClusterRoleBindings(ctx); err != nil || len(items) != 1 {
			t.Fatalf("AllClusterRoleBindings = (%d, %v), want (1, nil)", len(items), err)
		}
		if items, err := d.AllRoleBindings(ctx); err != nil || len(items) != 1 {
			t.Fatalf("AllRoleBindings = (%d, %v), want (1, nil)", len(items), err)
		}
		if items, err := d.AllResourceQuotas(ctx); err != nil || len(items) != 1 {
			t.Fatalf("AllResourceQuotas = (%d, %v), want (1, nil)", len(items), err)
		}
		if items, err := d.AllHPAs(ctx); err != nil || len(items) != 1 {
			t.Fatalf("AllHPAs = (%d, %v), want (1, nil)", len(items), err)
		}
		if items, err := d.AllControllerRevisions(ctx); err != nil || len(items) != 1 {
			t.Fatalf("AllControllerRevisions = (%d, %v), want (1, nil)", len(items), err)
		}
		if items, err := d.AllLimitRanges(ctx); err != nil || len(items) != 1 {
			t.Fatalf("AllLimitRanges = (%d, %v), want (1, nil)", len(items), err)
		}
		if items, err := d.AllPriorityClasses(ctx); err != nil || len(items) != 1 {
			t.Fatalf("AllPriorityClasses = (%d, %v), want (1, nil)", len(items), err)
		}
		if items, err := d.AllRuntimeClasses(ctx); err != nil || len(items) != 1 {
			t.Fatalf("AllRuntimeClasses = (%d, %v), want (1, nil)", len(items), err)
		}
		if items, err := d.AllCSINodes(ctx); err != nil || len(items) != 1 {
			t.Fatalf("AllCSINodes = (%d, %v), want (1, nil)", len(items), err)
		}
		if items, err := d.AllVolumeAttachments(ctx); err != nil || len(items) != 1 {
			t.Fatalf("AllVolumeAttachments = (%d, %v), want (1, nil)", len(items), err)
		}
	}

	appSvcs, err := d.ServicesByNS(ctx, "app")
	if err != nil || len(appSvcs) != 1 || appSvcs[0].Name != "svc-a" {
		t.Fatalf("ServicesByNS(app) = (%v, %v), want [svc-a]", appSvcs, err)
	}
	otherSvcs, err := d.ServicesByNS(ctx, "other")
	if err != nil || len(otherSvcs) != 1 || otherSvcs[0].Name != "svc-b" {
		t.Fatalf("ServicesByNS(other) = (%v, %v), want [svc-b]", otherSvcs, err)
	}
	if emptySvcs, err := d.ServicesByNS(ctx, "missing"); err != nil || len(emptySvcs) != 0 {
		t.Fatalf("ServicesByNS(missing) = (%v, %v), want empty", emptySvcs, err)
	}

	for _, r := range resources {
		if got := counts[r].Load(); got != 1 {
			t.Fatalf("resource %q LIST count = %d, want 1", r, got)
		}
	}

	// InvalidateSweep resets memos so the next lookup issues a fresh LIST.
	d.InvalidateSweep(ctx)
	if items, err := d.AllIngresses(ctx); err != nil || len(items) != 1 {
		t.Fatalf("AllIngresses after invalidate = (%d, %v)", len(items), err)
	}
	if got := counts["ingresses"].Load(); got != 2 {
		t.Fatalf("ingresses LIST count after InvalidateSweep = %d, want 2", got)
	}
}

func TestResetConfigMapsAndSecretsUnlockBeforeReset(t *testing.T) {
	// Hold m.mu directly on one ConfigMap memo and one Secret memo to simulate
	// an in-flight slow apiserver GET, then verify resetConfigMaps/resetSecrets
	// release s.muConfigMaps/s.muSecrets before calling m.reset() so readers
	// for other keys proceed without blocking.
	cs := fake.NewSimpleClientset(
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "cm-fast"}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "sec-fast"}},
	)

	d := &Deps{CS: cs}
	ctx := WithSweepSnapshot(t.Context(), d)
	s := ctx.Value(sweepCtxKey{}).(*sweepSnapshot)

	slowCM := s.configMapMemo(types.NamespacedName{Namespace: "ns", Name: "cm-slow"})
	slowSec := s.secretMemo(types.NamespacedName{Namespace: "ns", Name: "sec-slow"})
	slowCM.mu.Lock()
	slowSec.mu.Lock()

	cmResetDone := make(chan struct{})
	secResetDone := make(chan struct{})
	go func() {
		s.resetConfigMaps()
		close(cmResetDone)
	}()
	go func() {
		s.resetSecrets()
		close(secResetDone)
	}()
	// Give the reset goroutines a moment to snapshot and block on slowCM/slowSec m.mu.
	time.Sleep(20 * time.Millisecond)

	fastDone := make(chan struct{})
	go func() {
		if _, err := d.GetConfigMap(ctx, "ns", "cm-fast"); err != nil {
			t.Errorf("GetConfigMap fast: %v", err)
		}
		if _, err := d.GetSecret(ctx, "ns", "sec-fast"); err != nil {
			t.Errorf("GetSecret fast: %v", err)
		}
		close(fastDone)
	}()

	select {
	case <-fastDone:
	case <-time.After(2 * time.Second):
		slowCM.mu.Unlock()
		slowSec.mu.Unlock()
		t.Fatal("GetConfigMap/GetSecret for unrelated key blocked while resetConfigMaps/resetSecrets waited on slow memo")
	}

	slowCM.mu.Unlock()
	slowSec.mu.Unlock()
	<-cmResetDone
	<-secResetDone
}

func TestInvalidateSweepKeepsPromBackendMemo(t *testing.T) {
	var probes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probes.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if r.FormValue("query") == "count(prometheus_build_info)" {
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1,"1"]}]}}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
	}))
	defer srv.Close()

	d := &Deps{
		CS:         fake.NewSimpleClientset(),
		HTTPClient: srv.Client(),
	}
	d.Cfg.HTTPContent.URL = srv.URL
	ctx := WithSweepSnapshot(t.Context(), d)

	if got := d.PromBackend(ctx); got != promq.BackendPrometheus {
		t.Fatalf("PromBackend() = %v, want BackendPrometheus", got)
	}
	if n := probes.Load(); n == 0 {
		t.Fatal("expected initial PromBackend probe")
	}
	beforeInv := probes.Load()

	d.InvalidateSweep(ctx)

	if got := d.PromBackend(ctx); got != promq.BackendPrometheus {
		t.Fatalf("PromBackend() after InvalidateSweep = %v, want memoized BackendPrometheus", got)
	}
	if afterInv := probes.Load(); afterInv != beforeInv {
		t.Fatalf("InvalidateSweep forced Prometheus backend re-probe: probes %d -> %d", beforeInv, afterInv)
	}
}

func TestSnapshotAllSecretMetaAndAllCRDs(t *testing.T) {
	t.Run("AllSecretMeta memoizes metadata list across sweep", func(t *testing.T) {
		sec := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "s1", UID: "u1"},
			Data:       map[string][]byte{"k": []byte("secret-bytes")},
		}
		cs := fake.NewSimpleClientset(sec)
		meta := testhelp.NewMetaClient(testhelp.MetaObj("v1", "Secret", sec.ObjectMeta))
		var metaLists atomic.Int32
		meta.(interface {
			PrependReactor(string, string, ktesting.ReactionFunc)
		}).PrependReactor("list", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
			metaLists.Add(1)
			return false, nil, nil
		})
		d := &Deps{CS: cs, Meta: meta}
		ctx := WithSweepSnapshot(t.Context(), d)

		got1, err := d.AllSecretMeta(ctx)
		if err != nil || len(got1) != 1 || got1[0].Name != "s1" {
			t.Fatalf("AllSecretMeta 1 = (%v, %v)", got1, err)
		}
		got2, err := d.AllSecretMeta(ctx)
		if err != nil || len(got2) != 1 {
			t.Fatalf("AllSecretMeta 2 = (%v, %v)", got2, err)
		}
		if metaLists.Load() != 1 {
			t.Fatalf("meta secret lists = %d, want 1", metaLists.Load())
		}
	})

	t.Run("AllCRDs prefers NodeReader when enabled and falls back to Dyn with memoization", func(t *testing.T) {
		kube.SetCRDInformerEnabled(true)
		t.Cleanup(func() { kube.SetCRDInformerEnabled(false) })

		scheme := runtime.NewScheme()
		_ = apiextensionsv1.AddToScheme(scheme)
		typedCRD := &apiextensionsv1.CustomResourceDefinition{
			ObjectMeta: metav1.ObjectMeta{Name: "widgets.example.com"},
			Spec: apiextensionsv1.CustomResourceDefinitionSpec{
				Group: "example.com",
				Names: apiextensionsv1.CustomResourceDefinitionNames{Plural: "widgets", Kind: "Widget"},
			},
		}
		reader := ctrlfake.NewClientBuilder().WithScheme(scheme).WithObjects(typedCRD).Build()
		dyn := testhelp.NewDynamicClientWithCRDs()
		var dynLists atomic.Int32
		dyn.PrependReactor("list", "customresourcedefinitions", func(ktesting.Action) (bool, runtime.Object, error) {
			dynLists.Add(1)
			return false, nil, nil
		})
		d := &Deps{CS: fake.NewSimpleClientset(), Dyn: dyn, NodeReader: reader}
		ctx := WithSweepSnapshot(t.Context(), d)

		crds, err := d.AllCRDs(ctx)
		if err != nil || len(crds) != 1 || crds[0].Name != "widgets.example.com" {
			t.Fatalf("AllCRDs via NodeReader = (%v, %v)", crds, err)
		}
		if dynLists.Load() != 0 {
			t.Fatalf("expected 0 dyn lists when NodeReader succeeded, got %d", dynLists.Load())
		}

		// Disable informer and invalidate CRD GVR -> dynamic fallback lists once per sweep.
		kube.SetCRDInformerEnabled(false)
		d.InvalidateUnstructuredGVR(ctx, k8smeta.GVRCustomResourceDefinition)
		crds2, err := d.AllCRDs(ctx)
		if err != nil || len(crds2) != 0 {
			t.Fatalf("AllCRDs dynamic fallback = (%v, %v)", crds2, err)
		}
		if _, err := d.AllCRDs(ctx); err != nil {
			t.Fatalf("AllCRDs memoized 2: %v", err)
		}
		if dynLists.Load() != 1 {
			t.Fatalf("expected 1 memoized dyn CRD list, got %d", dynLists.Load())
		}
	})
}

func TestListOptionalCRD(t *testing.T) {
	gvr := schema.GroupVersionResource{Group: "cilium.io", Version: "v2", Resource: "ciliumnetworkpolicies"}
	item := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "cilium.io/v2",
			"kind":       "CiliumNetworkPolicy",
			"metadata":   map[string]any{"namespace": "app", "name": "p1"},
		},
	}

	t.Run("CRD absent returns available=false, blocked=false", func(t *testing.T) {
		absentGVR := schema.GroupVersionResource{Group: "unregistered.example.com", Version: "v1", Resource: "missingcrds"}
		dyn := testhelp.NewDynamicClient()
		d := &Deps{CS: fake.NewSimpleClientset(), Dyn: dyn}
		var rep SweepReport
		items, avail, blocked := d.ListOptionalCRD(t.Context(), logr.Discard(), absentGVR, OptionalCRDOpts{Kind: "MissingCRD", Rep: &rep})
		if len(items) != 0 || avail || blocked || rep.Err() != nil {
			t.Fatalf("got (%d,%v,%v,%v)", len(items), avail, blocked, rep.Err())
		}
	})

	t.Run("403 Forbidden carries ledger without InfraErr", func(t *testing.T) {
		dyn := testhelp.NewDynamicClient(item)
		dyn.PrependReactor("list", "ciliumnetworkpolicies", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: gvr.Group, Resource: gvr.Resource}, "", errors.New("denied"))
		})
		d := &Deps{CS: fake.NewSimpleClientset(), Dyn: dyn}
		var ledger state.GaugeLedger[string]
		ledger.Reconcile(map[string][]string{"k1": {"k1"}}, nil)
		var rep, sum SweepReport
		_, avail, blocked := d.ListOptionalCRD(t.Context(), logr.Discard(), gvr, OptionalCRDOpts{
			Kind:       "CiliumNetworkPolicy",
			Rep:        &rep,
			SummaryRep: &sum,
			Ledger:     &ledger,
		})
		if avail || !blocked || sum.Err() != nil {
			t.Fatalf("403 got (%v,%v,%v)", avail, blocked, sum.Err())
		}
		if len(sum.findings) != 1 {
			t.Fatalf("expected carried ledger finding on 403, got %v", sum.findings)
		}
	})

	t.Run("transient error records InfraErr and carries ledger", func(t *testing.T) {
		dyn := testhelp.NewDynamicClient(item)
		dyn.PrependReactor("list", "ciliumnetworkpolicies", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewInternalError(errors.New("boom"))
		})
		d := &Deps{CS: fake.NewSimpleClientset(), Dyn: dyn}
		var ledger state.GaugeLedger[string]
		ledger.Reconcile(map[string][]string{"k1": {"k1"}}, nil)
		var rep SweepReport
		_, avail, blocked := d.ListOptionalCRD(t.Context(), logr.Discard(), gvr, OptionalCRDOpts{
			Kind:   "CiliumNetworkPolicy",
			Rep:    &rep,
			Ledger: &ledger,
		})
		if avail || !blocked || rep.Err() == nil || len(rep.findings) != 1 {
			t.Fatalf("err got avail=%v blocked=%v err=%v findings=%v", avail, blocked, rep.Err(), rep.findings)
		}
	})

	t.Run("CarryPred scopes carried ledger tuples", func(t *testing.T) {
		dyn := testhelp.NewDynamicClient(item)
		dyn.PrependReactor("list", "ciliumnetworkpolicies", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: gvr.Group, Resource: gvr.Resource}, "", errors.New("denied"))
		})
		d := &Deps{CS: fake.NewSimpleClientset(), Dyn: dyn}
		var ledger state.GaugeLedger[string]
		ledger.Reconcile(map[string][]string{
			"k1": {"KindA", "k1"},
			"k2": {"KindB", "k2"},
		}, nil)
		var rep, sum SweepReport
		_, avail, blocked := d.ListOptionalCRD(t.Context(), logr.Discard(), gvr, OptionalCRDOpts{
			Kind:       "CiliumNetworkPolicy",
			Rep:        &rep,
			SummaryRep: &sum,
			Ledger:     &ledger,
			CarryPred:  func(_ string, lv []string) bool { return len(lv) > 0 && lv[0] == "KindB" },
		})
		if avail || !blocked || len(sum.findings) != 1 || len(rep.current) != 1 || rep.current["k2"] == nil || rep.current["k1"] != nil {
			t.Fatalf("CarryPred got avail=%v blocked=%v findings=%v current=%v", avail, blocked, sum.findings, rep.current)
		}
	})

	t.Run("present CRD returns items", func(t *testing.T) {
		dyn := testhelp.NewDynamicClient(item)
		d := &Deps{CS: fake.NewSimpleClientset(), Dyn: dyn}
		items, avail, blocked := d.ListOptionalCRD(t.Context(), logr.Discard(), gvr, OptionalCRDOpts{Kind: "CiliumNetworkPolicy"})
		if !avail || blocked || len(items) != 1 {
			t.Fatalf("present got (%d,%v,%v)", len(items), avail, blocked)
		}
	})
}
