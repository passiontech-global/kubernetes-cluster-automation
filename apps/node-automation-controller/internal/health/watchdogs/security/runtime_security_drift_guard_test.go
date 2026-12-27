package security

import (
	json "encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	actest "github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func secTestDyn(objs ...runtime.Object) dynamic.Interface {
	kinds := actest.DynListKinds()
	kinds[k8smeta.GVRFluxImagePolicyV1] = "ImagePolicyList"
	kinds[k8smeta.GVRFluxImagePolicyV1Beta2] = "ImagePolicyList"
	return actest.NewFakeDyn(kinds, objs...)
}

func TestRuntimeSecurityDriftGuardPodViolationsAndAllowlists(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_SECURITY_DRIFT_ALLOW_NAMESPACES", "custom-infra-*")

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
	defer srv.Close()

	pol := heal.NewPolicy()
	if err := pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: srv.URL}); err != nil {
		t.Fatal(err)
	}

	// Offending pod in user namespace: privileged + hostPID + CAP_SYS_ADMIN + sensitive hostPath.
	badPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "evil-pod", UID: types.UID("p-evil")},
		Spec: corev1.PodSpec{
			HostPID: true,
			Containers: []corev1.Container{{
				Name: "main",
				SecurityContext: &corev1.SecurityContext{
					Privileged: ptr.To(true),
					Capabilities: &corev1.Capabilities{
						Add: []corev1.Capability{"CAP_SYS_ADMIN"},
					},
				},
			}},
			Volumes: []corev1.Volume{{
				Name:         "sock",
				VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/run/docker.sock"}},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	// InitContainer hostIPC + /etc hostPath.
	initBad := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "init-bad", UID: types.UID("p-init")},
		Spec: corev1.PodSpec{
			HostIPC: true,
			InitContainers: []corev1.Container{{
				Name: "setup",
				SecurityContext: &corev1.SecurityContext{
					Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"SYS_ADMIN"}},
				},
			}},
			Volumes: []corev1.Volume{{
				Name:         "etc",
				VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/etc/ssl"}},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	// Safe non-sensitive hostPath pod.
	safePod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "safe-pod", UID: types.UID("p-safe")},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "app"}},
			Volumes: []corev1.Volume{{
				Name:         "logs",
				VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/log/app"}},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	// Exempted via default allowlist (csi-ceph, node-ops), env allowlist (custom-infra-1), and annotation.
	csiPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "csi-ceph", Name: "nodeplugin", UID: types.UID("p-csi")},
		Spec: corev1.PodSpec{
			HostPID:    true,
			Containers: []corev1.Container{{Name: "csi", SecurityContext: &corev1.SecurityContext{Privileged: ptr.To(true)}}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	envAllowPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "custom-infra-1", Name: "agent", UID: types.UID("p-env")},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "agent", SecurityContext: &corev1.SecurityContext{Privileged: ptr.To(true)}}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	annoExemptPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "apps",
			Name:        "authorized-debug",
			UID:         types.UID("p-exempt"),
			Annotations: map[string]string{kube.AnnoSecurityAuditExempt: "true"},
		},
		Spec: corev1.PodSpec{
			HostPID:    true,
			Containers: []corev1.Container{{Name: "dbg", SecurityContext: &corev1.SecurityContext{Privileged: ptr.To(true)}}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	terminalPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "done-pod", UID: types.UID("p-done")},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "job", SecurityContext: &corev1.SecurityContext{Privileged: ptr.To(true)}}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodSucceeded},
	}

	cs := fake.NewSimpleClientset(badPod, initBad, safePod, csiPod, envAllowPod, annoExemptPod, terminalPod)
	mutated := false
	cs.PrependReactor("delete", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		mutated = true
		return false, nil, nil
	})

	p := probetest.NewDeps(cs, secTestDyn())
	p.Policy = pol
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	probetest.FreezeNow(p, now)

	res := probetest.Drive(t, t.Context(), p, NewRuntimeSecurityDriftGuard(p))
	pol.ShutdownEscalation(t.Context())
	if res.Pass {
		t.Fatal("expected check to fail when non-allowlisted pods violate security baseline")
	}
	if mutated {
		t.Fatal("runtime-security-drift-guard must be strictly observe-only (no pod deletes)")
	}

	wantBadReason := "CAP_SYS_ADMIN+hostIPC+SYS_ADMIN" // check actual sorted reasons below
	_ = wantBadReason
	if got := testutil.ToFloat64(runtimeSecurityPodDriftGauge.WithLabelValues("apps", "evil-pod", "CAP_SYS_ADMIN+hostPID+hostPath:/var/run/docker.sock+privileged")); got != 1 {
		t.Fatalf("evil-pod gauge = %v, want 1", got)
	}
	if got := testutil.ToFloat64(runtimeSecurityPodDriftGauge.WithLabelValues("apps", "init-bad", "CAP_SYS_ADMIN+hostIPC+hostPath:/etc/ssl")); got != 1 {
		t.Fatalf("init-bad gauge = %v, want 1", got)
	}
	if runtimeSecurityPodDriftGauge.DeleteLabelValues("apps", "safe-pod", "") {
		t.Fatal("safe-pod should not be flagged")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(evts) != 2 {
		t.Fatalf("expected 2 escalations (evil-pod, init-bad), got %d: %+v", len(evts), evts)
	}
	for _, ev := range evts {
		if ev.SourceModule != CheckNameRuntimeSecurityDriftGuard {
			t.Fatalf("SourceModule = %q, want %q", ev.SourceModule, CheckNameRuntimeSecurityDriftGuard)
		}
	}
}

func TestRuntimeSecurityDriftGuardRBACAndImageDigestHeavyCadence(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_SECURITY_DRIFT_ALLOW_ADMINS", "User:breakglass-admin")

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	crbAllowed := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "masters-admin", UID: types.UID("crb-1")},
		RoleRef:    rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "cluster-admin"},
		Subjects: []rbacv1.Subject{
			{Kind: rbacv1.GroupKind, Name: "system:masters"},
			{Kind: rbacv1.UserKind, Name: "breakglass-admin"},
		},
	}
	crbRogue := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "rogue-admin-binding", UID: types.UID("crb-2")},
		RoleRef:    rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "cluster-admin"},
		Subjects: []rbacv1.Subject{
			{Kind: rbacv1.ServiceAccountKind, Namespace: "apps", Name: "ci-deployer"},
		},
	}

	podAnnoDrift := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "apps",
			Name:        "api-v1",
			UID:         types.UID("p-anno"),
			Annotations: map[string]string{kube.AnnoExpectedImageDigest: "sha256:aaaa1111"},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:    "api",
				Image:   "ghcr.io/org/api:v1",
				ImageID: "docker-pullable://ghcr.io/org/api@sha256:bbbb2222",
			}},
		},
	}

	podPolicyDrift := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps",
			Name:      "worker-v1",
			UID:       types.UID("p-pol"),
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:    "worker",
				Image:   "ghcr.io/org/worker:1.0.0",
				ImageID: "docker-pullable://ghcr.io/org/worker@sha256:9999dead",
			}},
		},
	}

	imgPolicy := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "image.toolkit.fluxcd.io/v1",
		"kind":       "ImagePolicy",
		"metadata":   map[string]any{"namespace": "apps", "name": "worker-policy"},
		"status": map[string]any{
			"latestRef": map[string]any{
				"name":   "ghcr.io/org/worker",
				"tag":    "1.0.1",
				"digest": "sha256:1111beef",
			},
			"conditions": []any{
				map[string]any{"type": "Ready", "status": "True"},
			},
		},
	}}

	cs := fake.NewSimpleClientset(crbAllowed, crbRogue, podAnnoDrift, podPolicyDrift)
	crbListCalls := 0
	cs.PrependReactor("list", "clusterrolebindings", func(ktesting.Action) (bool, runtime.Object, error) {
		crbListCalls++
		return false, nil, nil
	})
	rbacMutated := false
	cs.PrependReactor("delete", "clusterrolebindings", func(ktesting.Action) (bool, runtime.Object, error) {
		rbacMutated = true
		return false, nil, nil
	})

	p := probetest.NewDeps(cs, secTestDyn(imgPolicy))
	probetest.FreezeNow(p, now)
	chk := NewRuntimeSecurityDriftGuard(p)

	// Sweep 1 (T=0): HeavyCadence runs and detects RBAC + both digest drifts.
	res1 := probetest.Drive(t, t.Context(), p, chk)
	if res1.Pass {
		t.Fatal("expected check to fail on RBAC and image digest drift")
	}
	if rbacMutated {
		t.Fatal("must never mutate ClusterRoleBindings")
	}
	if crbListCalls != 1 {
		t.Fatalf("crbListCalls = %d, want 1", crbListCalls)
	}
	if got := testutil.ToFloat64(rbacAdminDriftGauge.WithLabelValues("rogue-admin-binding", "ServiceAccount:apps/ci-deployer")); got != 1 {
		t.Fatalf("rbacAdminDriftGauge = %v, want 1", got)
	}
	if got := testutil.ToFloat64(imageDigestDriftGauge.WithLabelValues("apps", "api-v1", "api")); got != 1 {
		t.Fatalf("api-v1 imageDigestDriftGauge = %v, want 1", got)
	}
	if got := testutil.ToFloat64(imageDigestDriftGauge.WithLabelValues("apps", "worker-v1", "worker")); got != 1 {
		t.Fatalf("worker-v1 imageDigestDriftGauge = %v, want 1", got)
	}

	// Sweep 2 (T+5m): HeavyCadence NOT due -> ClusterRoleBindings NOT re-listed, cached tuples preserved.
	probetest.FreezeNow(p, now.Add(5*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass {
		t.Fatal("expected cached heavy cadence failure to remain FAIL between 30m sweeps")
	}
	if crbListCalls != 1 {
		t.Fatalf("expected crbListCalls still 1 within 30m HeavyCadence, got %d", crbListCalls)
	}
	if got := testutil.ToFloat64(rbacAdminDriftGauge.WithLabelValues("rogue-admin-binding", "ServiceAccount:apps/ci-deployer")); got != 1 {
		t.Fatalf("cached rbacAdminDriftGauge dropped early: %v", got)
	}

	// Remediate drift and advance past 30m HeavyCadence -> next scan clears gauges and passes.
	_ = cs.RbacV1().ClusterRoleBindings().Delete(t.Context(), "rogue-admin-binding", metav1.DeleteOptions{})
	podAnnoDrift.Status.ContainerStatuses[0].ImageID = "docker-pullable://ghcr.io/org/api@sha256:aaaa1111"
	_, _ = cs.CoreV1().Pods("apps").UpdateStatus(t.Context(), podAnnoDrift, metav1.UpdateOptions{})
	podPolicyDrift.Status.ContainerStatuses[0].ImageID = "docker-pullable://ghcr.io/org/worker@sha256:1111beef"
	_, _ = cs.CoreV1().Pods("apps").UpdateStatus(t.Context(), podPolicyDrift, metav1.UpdateOptions{})

	probetest.FreezeNow(p, now.Add(31*time.Minute))
	res3 := probetest.Drive(t, t.Context(), p, chk)
	if !res3.Pass {
		t.Fatalf("expected check to pass after remediation at T+31m: %+v", res3)
	}
	if crbListCalls != 2 {
		t.Fatalf("expected crbListCalls=2 after 30m HeavyCadence, got %d", crbListCalls)
	}
	if rbacAdminDriftGauge.DeleteLabelValues("rogue-admin-binding", "ServiceAccount:apps/ci-deployer") {
		t.Fatal("expected stale RBAC drift gauge deleted after remediation")
	}
	if imageDigestDriftGauge.DeleteLabelValues("apps", "api-v1", "api") {
		t.Fatal("expected stale digest drift gauge deleted after remediation")
	}
}

func TestRuntimeSecurityDriftGuard403RBACGraceful(t *testing.T) {
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("list", "clusterrolebindings", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "rbac.authorization.k8s.io", Resource: "clusterrolebindings"}, "", nil)
	})
	p := probetest.NewDeps(cs, secTestDyn())
	res := probetest.Drive(t, t.Context(), p, NewRuntimeSecurityDriftGuard(p))
	if !res.Pass || res.Infra != nil {
		t.Fatalf("403 RBAC on ClusterRoleBinding list must degrade gracefully: %+v", res)
	}
}

func TestRuntimeSecurityDriftGuardMeshedSidecarRBACAndRunHostPath(t *testing.T) {
	runtimeSecurityPodDriftGauge.Reset()
	rbacAdminDriftGauge.Reset()
	imageDigestDriftGauge.Reset()
	t.Cleanup(func() {
		runtimeSecurityPodDriftGauge.Reset()
		rbacAdminDriftGauge.Reset()
		imageDigestDriftGauge.Reset()
	})
	t.Setenv("NODE_AUTOMATION_SECURITY_DRIFT_ALLOW_ADMINS", "User:breakglass-admin,ServiceAccount:ops/deployer")

	// 1. /run hostPath must be flagged (e.g. /run/k0s/containerd.sock).
	runSockPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "run-sock", UID: "p-run"},
		Spec: corev1.PodSpec{
			Volumes: []corev1.Volume{{
				Name:         "cri",
				VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/run/k0s/containerd.sock"}},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	// 2. Linkerd-meshed Pod with explicit ImagePolicy + bare "*" annotation:
	// sidecar linkerd-proxy & initContainer linkerd-init must NOT false-positive,
	// while EphemeralContainerStatuses with a repo-matched ImagePolicy drift MUST fire!
	meshedPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps",
			Name:      "meshed-web",
			UID:       "p-mesh",
			Annotations: map[string]string{
				fluxImagePolicyAnno:          "apps/web-policy",
				kube.AnnoExpectedImageDigest: "sha256:aaaa1111",
			},
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{Name: "web", Image: "ghcr.io/org/web:v1"},
				{Name: "linkerd-proxy", Image: "cr.l5d.io/linkerd/proxy:edge-24"},
			},
			InitContainers: []corev1.Container{
				{Name: "linkerd-init", Image: "cr.l5d.io/linkerd/proxy-init:v2"},
			},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{
				{Name: "web", Image: "ghcr.io/org/web:v1", ImageID: "docker-pullable://ghcr.io/org/web@sha256:aaaa1111"},
				{Name: "linkerd-proxy", Image: "cr.l5d.io/linkerd/proxy:edge-24", ImageID: "docker-pullable://cr.l5d.io/linkerd/proxy@sha256:cccc3333"},
			},
			InitContainerStatuses: []corev1.ContainerStatus{
				{Name: "linkerd-init", Image: "cr.l5d.io/linkerd/proxy-init:v2", ImageID: "docker-pullable://cr.l5d.io/linkerd/proxy-init@sha256:dddd4444"},
			},
			EphemeralContainerStatuses: []corev1.ContainerStatus{
				{Name: "debug", Image: "ghcr.io/org/debug:v1", ImageID: "docker-pullable://ghcr.io/org/debug@sha256:bad00000"},
			},
		},
	}

	webPolicy := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "image.toolkit.fluxcd.io/v1",
		"kind":       "ImagePolicy",
		"metadata":   map[string]any{"namespace": "apps", "name": "web-policy"},
		"status": map[string]any{
			"latestRef": map[string]any{
				"name":   "ghcr.io/org/web",
				"digest": "sha256:aaaa1111",
			},
			"conditions": []any{map[string]any{"type": "Ready", "status": "True"}},
		},
	}}
	debugPolicy := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "image.toolkit.fluxcd.io/v1",
		"kind":       "ImagePolicy",
		"metadata":   map[string]any{"namespace": "apps", "name": "debug-policy"},
		"status": map[string]any{
			"latestRef": map[string]any{
				"name":   "ghcr.io/org/debug",
				"digest": "sha256:9999good",
			},
			"conditions": []any{map[string]any{"type": "Ready", "status": "True"}},
		},
	}}

	// 3. RBAC bare-name bypass check: ServiceAccount named "system:masters" or "breakglass-admin" MUST be flagged,
	// while Kind-qualified Group:system:masters and ServiceAccount:ops/deployer are allowed.
	crbRogueBare := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "rogue-sa-bypass", UID: "crb-bypass"},
		RoleRef:    rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "cluster-admin"},
		Subjects: []rbacv1.Subject{
			{Kind: rbacv1.ServiceAccountKind, Namespace: "evil", Name: "system:masters"},
			{Kind: rbacv1.ServiceAccountKind, Namespace: "evil", Name: "breakglass-admin"},
			{Kind: rbacv1.ServiceAccountKind, Namespace: "ops", Name: "deployer"},
		},
	}

	cs := fake.NewSimpleClientset(runSockPod, meshedPod, crbRogueBare)
	p := probetest.NewDeps(cs, secTestDyn(webPolicy, debugPolicy))
	probetest.FreezeNow(p, time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC))

	res := probetest.Drive(t, t.Context(), p, NewRuntimeSecurityDriftGuard(p))
	if res.Pass {
		t.Fatal("expected FAIL for /run hostPath, RBAC SA bypass, and ephemeral container digest drift")
	}
	if got := testutil.ToFloat64(runtimeSecurityPodDriftGauge.WithLabelValues("apps", "run-sock", "hostPath:/run/k0s/containerd.sock")); got != 1 {
		t.Fatalf("/run hostPath gauge = %v, want 1", got)
	}
	if got := testutil.ToFloat64(rbacAdminDriftGauge.WithLabelValues("rogue-sa-bypass", "ServiceAccount:evil/system:masters")); got != 1 {
		t.Fatalf("SA named system:masters must be flagged, got %v", got)
	}
	if got := testutil.ToFloat64(rbacAdminDriftGauge.WithLabelValues("rogue-sa-bypass", "ServiceAccount:evil/breakglass-admin")); got != 1 {
		t.Fatalf("SA named breakglass-admin must be flagged, got %v", got)
	}
	if rbacAdminDriftGauge.DeleteLabelValues("rogue-sa-bypass", "ServiceAccount:ops/deployer") {
		t.Fatal("allowlisted ServiceAccount:ops/deployer must not be flagged")
	}
	if imageDigestDriftGauge.DeleteLabelValues("apps", "meshed-web", "linkerd-proxy") {
		t.Fatal("linkerd-proxy sidecar must NOT false-positive on app ImagePolicy or bare * annotation")
	}
	if imageDigestDriftGauge.DeleteLabelValues("apps", "meshed-web", "linkerd-init") {
		t.Fatal("linkerd-init initContainer must NOT false-positive on app ImagePolicy")
	}
	if got := testutil.ToFloat64(imageDigestDriftGauge.WithLabelValues("apps", "meshed-web", "debug")); got != 1 {
		t.Fatalf("ephemeral container digest drift gauge = %v, want 1", got)
	}
}

func TestRuntimeSecurityDriftGuardK0smotronHAProxyTargetedAllowlist(t *testing.T) {
	// 1. default/k0smotron-haproxy-* mounting ONLY /etc/haproxy/certs is allowed cleanly.
	allowedHAProxy := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "k0smotron-haproxy-4f2b8", UID: types.UID("haproxy-ok")},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "haproxy"}},
			Volumes: []corev1.Volume{{
				Name:         "certs",
				VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/etc/haproxy/certs/"}},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	csOK := fake.NewSimpleClientset(allowedHAProxy)
	pOK := probetest.NewDeps(csOK, secTestDyn())
	probetest.FreezeNow(pOK, time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC))
	resOK := probetest.Drive(t, t.Context(), pOK, NewRuntimeSecurityDriftGuard(pOK))
	if !resOK.Pass {
		t.Fatalf("default/k0smotron-haproxy-* with /etc/haproxy/certs should pass, got: %s", resOK.Why)
	}

	// 2. Narrow allowlist must NOT exempt:
	//    (a) other pods in default namespace even with /etc/haproxy/certs,
	//    (b) k0smotron-haproxy-* in another namespace, or
	//    (c) default/k0smotron-haproxy-* mounting an unrelated sensitive hostPath or privileged=true.
	otherDefault := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "rogue-pod", UID: types.UID("rogue-def")},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "app"}},
			Volumes: []corev1.Volume{{
				Name:         "certs",
				VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/etc/haproxy/certs"}},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	otherNS := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "k0smotron-haproxy-1", UID: types.UID("haproxy-apps")},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "haproxy"}},
			Volumes: []corev1.Volume{{
				Name:         "certs",
				VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/etc/haproxy/certs"}},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	extraBadHAProxy := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "k0smotron-haproxy-9x", UID: types.UID("haproxy-bad")},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name:            "haproxy",
				SecurityContext: &corev1.SecurityContext{Privileged: ptr.To(true)},
			}},
			Volumes: []corev1.Volume{
				{Name: "certs", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/etc/haproxy/certs"}}},
				{Name: "shadow", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/etc/shadow"}}},
			},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	csBad := fake.NewSimpleClientset(otherDefault, otherNS, extraBadHAProxy)
	pBad := probetest.NewDeps(csBad, secTestDyn())
	probetest.FreezeNow(pBad, time.Date(2026, 12, 9, 12, 1, 0, 0, time.UTC))
	resBad := probetest.Drive(t, t.Context(), pBad, NewRuntimeSecurityDriftGuard(pBad))
	if resBad.Pass {
		t.Fatal("expected FAIL when non-allowlisted default pods or extra sensitive mounts exist")
	}
	if got := testutil.ToFloat64(runtimeSecurityPodDriftGauge.WithLabelValues("default", "rogue-pod", "hostPath:/etc/haproxy/certs")); got != 1 {
		t.Fatalf("default/rogue-pod gauge = %v, want 1", got)
	}
	if got := testutil.ToFloat64(runtimeSecurityPodDriftGauge.WithLabelValues("apps", "k0smotron-haproxy-1", "hostPath:/etc/haproxy/certs")); got != 1 {
		t.Fatalf("apps/k0smotron-haproxy-1 gauge = %v, want 1", got)
	}
	if got := testutil.ToFloat64(runtimeSecurityPodDriftGauge.WithLabelValues("default", "k0smotron-haproxy-9x", "hostPath:/etc/shadow+privileged")); got != 1 {
		t.Fatalf("default/k0smotron-haproxy-9x extra violations gauge = %v, want 1", got)
	}
}

func TestRuntimeSecurityDriftGuardVibaseBuildkitdAndAllowPodsEnv(t *testing.T) {
	runtimeSecurityPodDriftGauge.Reset()
	imageDigestDriftGauge.Reset()
	t.Cleanup(func() {
		runtimeSecurityPodDriftGauge.Reset()
		imageDigestDriftGauge.Reset()
	})

	// 1. Built-in narrow VAP-aligned exemption: vibase-dev/vibase-buildkitd-dev-*
	//    running only container "buildkitd" with moby/buildkit:* and privileged: true
	//    must pass cleanly with zero env var configuration.
	validBuildkit := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "vibase-dev",
			Name:      "vibase-buildkitd-dev-6f9c7b5d8f-abcde",
			UID:       types.UID("bk-ok"),
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name:            "buildkitd",
				Image:           "moby/buildkit:v0.20.2",
				SecurityContext: &corev1.SecurityContext{Privileged: ptr.To(true)},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	csOK := fake.NewSimpleClientset(validBuildkit)
	pOK := probetest.NewDeps(csOK, secTestDyn())
	probetest.FreezeNow(pOK, time.Date(2026, 12, 18, 6, 0, 0, 0, time.UTC))
	resOK := probetest.Drive(t, t.Context(), pOK, NewRuntimeSecurityDriftGuard(pOK))
	if !resOK.Pass {
		t.Fatalf("vibase-dev/vibase-buildkitd-dev-* with moby/buildkit:* privileged should pass, got: %s", resOK.Why)
	}

	// 2. Built-in exemption MUST NOT mask:
	//    (a) other privileged pods in vibase-dev,
	//    (b) vibase-buildkitd-dev-* running a non-buildkit image or extra sidecar,
	//    (c) vibase-buildkitd-dev-* adding hostPID or sensitive hostPath or CAP_SYS_ADMIN.
	otherVibasePod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "vibase-dev", Name: "vibase-api-123", UID: types.UID("vb-other")},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name:            "api",
				Image:           "ghcr.io/org/api:v1",
				SecurityContext: &corev1.SecurityContext{Privileged: ptr.To(true)},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	wrongImageBuildkit := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "vibase-dev", Name: "vibase-buildkitd-dev-spoof", UID: types.UID("bk-img")},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name:            "buildkitd",
				Image:           "alpine:3.20",
				SecurityContext: &corev1.SecurityContext{Privileged: ptr.To(true)},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	extraViolationBuildkit := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "vibase-dev", Name: "vibase-buildkitd-dev-extra", UID: types.UID("bk-extra")},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name:  "buildkitd",
				Image: "moby/buildkit:v0.20.2",
				SecurityContext: &corev1.SecurityContext{
					Privileged:   ptr.To(true),
					Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"SYS_ADMIN"}},
				},
			}},
			Volumes: []corev1.Volume{{
				Name:         "etc",
				VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/etc/shadow"}},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	csBad := fake.NewSimpleClientset(otherVibasePod, wrongImageBuildkit, extraViolationBuildkit)
	pBad := probetest.NewDeps(csBad, secTestDyn())
	probetest.FreezeNow(pBad, time.Date(2026, 12, 18, 6, 1, 0, 0, time.UTC))
	resBad := probetest.Drive(t, t.Context(), pBad, NewRuntimeSecurityDriftGuard(pBad))
	if resBad.Pass {
		t.Fatal("expected FAIL for non-matching vibase-dev pods and extra violations on buildkitd")
	}
	if got := testutil.ToFloat64(runtimeSecurityPodDriftGauge.WithLabelValues("vibase-dev", "vibase-api-123", "privileged")); got != 1 {
		t.Fatalf("vibase-api-123 gauge = %v, want 1", got)
	}
	if got := testutil.ToFloat64(runtimeSecurityPodDriftGauge.WithLabelValues("vibase-dev", "vibase-buildkitd-dev-spoof", "privileged")); got != 1 {
		t.Fatalf("vibase-buildkitd-dev-spoof gauge = %v, want 1", got)
	}
	if got := testutil.ToFloat64(runtimeSecurityPodDriftGauge.WithLabelValues("vibase-dev", "vibase-buildkitd-dev-extra", "CAP_SYS_ADMIN+hostPath:/etc/shadow")); got != 1 {
		t.Fatalf("vibase-buildkitd-dev-extra extra violations gauge = %v, want 1", got)
	}

	// 3. Configurable NODE_AUTOMATION_SECURITY_DRIFT_ALLOW_PODS:
	//    - Allows exact and prefix matches (concourse-buildkit/buildkitd-*, custom-ns/exact-pod).
	//    - Rejects blanket wildcards (*/*, custom-ns/*).
	//    - Keeps image digest drift auditing active on allowlisted pods.
	t.Run("configurable ALLOW_PODS rejects blanket wildcards and preserves digest audit", func(t *testing.T) {
		runtimeSecurityPodDriftGauge.Reset()
		imageDigestDriftGauge.Reset()
		t.Setenv("NODE_AUTOMATION_SECURITY_DRIFT_ALLOW_PODS", "*/*,apps/*,concourse-buildkit/buildkitd-*,apps/exact-priv")

		allowedPrefixPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:   "concourse-buildkit",
				Name:        "buildkitd-0",
				UID:         types.UID("cb-0"),
				Annotations: map[string]string{kube.AnnoExpectedImageDigest: "sha256:aaaa1111"},
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{
					Name:            "buildkitd",
					Image:           "moby/buildkit:v0.20.2",
					SecurityContext: &corev1.SecurityContext{Privileged: ptr.To(true)},
				}},
			},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				ContainerStatuses: []corev1.ContainerStatus{{
					Name:    "buildkitd",
					Image:   "moby/buildkit:v0.20.2",
					ImageID: "docker-pullable://moby/buildkit@sha256:bbbb2222",
				}},
			},
		}
		allowedExactPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "exact-priv", UID: types.UID("exact-1")},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{
					Name:            "worker",
					SecurityContext: &corev1.SecurityContext{Privileged: ptr.To(true)},
				}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}
		unmatchedAppsPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "rogue-priv", UID: types.UID("rogue-1")},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{
					Name:            "rogue",
					SecurityContext: &corev1.SecurityContext{Privileged: ptr.To(true)},
				}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}

		csEnv := fake.NewSimpleClientset(allowedPrefixPod, allowedExactPod, unmatchedAppsPod)
		pEnv := probetest.NewDeps(csEnv, secTestDyn())
		probetest.FreezeNow(pEnv, time.Date(2026, 12, 18, 6, 5, 0, 0, time.UTC))
		resEnv := probetest.Drive(t, t.Context(), pEnv, NewRuntimeSecurityDriftGuard(pEnv))
		if resEnv.Pass {
			t.Fatal("expected FAIL from rogue-priv and buildkitd-0 digest drift")
		}
		if runtimeSecurityPodDriftGauge.DeleteLabelValues("concourse-buildkit", "buildkitd-0", "privileged") {
			t.Fatal("allowlisted concourse-buildkit/buildkitd-0 should not trigger pod security drift")
		}
		if runtimeSecurityPodDriftGauge.DeleteLabelValues("apps", "exact-priv", "privileged") {
			t.Fatal("allowlisted apps/exact-priv should not trigger pod security drift")
		}
		if got := testutil.ToFloat64(runtimeSecurityPodDriftGauge.WithLabelValues("apps", "rogue-priv", "privileged")); got != 1 {
			t.Fatalf("blanket apps/* must be ignored so apps/rogue-priv still flags, got %v", got)
		}
		if got := testutil.ToFloat64(imageDigestDriftGauge.WithLabelValues("concourse-buildkit", "buildkitd-0", "buildkitd")); got != 1 {
			t.Fatalf("image digest drift audit must still run on ALLOW_PODS pods, got %v (why=%q)", got, resEnv.Why)
		}
	})
}

func TestRuntimeSecurityDriftGuardCRB403CarriesFindingAndCachesDetail(t *testing.T) {
	rbacAdminDriftGauge.Reset()
	t.Cleanup(rbacAdminDriftGauge.Reset)

	base := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)
	crb := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "rogue-admin-binding"},
		RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "cluster-admin"},
		Subjects:   []rbacv1.Subject{{Kind: "User", Name: "rogue-user"}},
	}
	forbidCRB := false
	cs := fake.NewSimpleClientset(crb)
	cs.PrependReactor("list", "clusterrolebindings", func(ktesting.Action) (bool, runtime.Object, error) {
		if forbidCRB {
			return true, nil, apierrors.NewForbidden(rbacv1.Resource("clusterrolebindings"), "", errors.New("rbac"))
		}
		return false, nil, nil
	})
	p := probetest.NewDeps(cs, secTestDyn())
	chk := NewRuntimeSecurityDriftGuard(p)

	// Sweep 1 (due): detects rogue-admin-binding -> FAIL and gauge=1.
	probetest.FreezeNow(p, base)
	res1 := probetest.Drive(t, t.Context(), p, chk)
	if res1.Pass {
		t.Fatalf("sweep 1 expected FAIL on rogue cluster-admin CRB, got %+v", res1)
	}

	// Sweep 2 (+31m, due again): CRB list 403 -> must FAIL with carried finding (not PASS while gauge=1).
	forbidCRB = true
	probetest.FreezeNow(p, base.Add(31*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass {
		t.Fatalf("sweep 2 on CRB 403 must FAIL with carried finding, got %+v", res2)
	}

	// Sweep 3 (+35m, inside 30m heavy cadence): cachedHeavyDetail must still FAIL.
	probetest.FreezeNow(p, base.Add(35*time.Minute))
	res3 := probetest.Drive(t, t.Context(), p, chk)
	if res3.Pass {
		t.Fatalf("sweep 3 inside heavy cadence must retain carried CRB finding, got %+v", res3)
	}
}
