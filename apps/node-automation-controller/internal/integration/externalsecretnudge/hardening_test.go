// hardening_test.go — focused unit tests for P2 #13 in externalsecretnudge:
// tightened isESOControllerPod matching, force-sync per-sweep cap + 403 skip,
// and non-nil Obj dry-run/budget handling in connect_pod_heal.go.
package externalsecretnudge

import (
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestP2IsESOControllerPodRejectsUnrelatedControllers(t *testing.T) {
	owner := []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "rs-1", Controller: ptr.To(true)}}
	mk := func(name string, labels map[string]string) *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:       esoNamespace,
				Name:            name,
				Labels:          labels,
				OwnerReferences: owner,
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}
	}

	cases := []struct {
		name string
		pod  *corev1.Pod
		want bool
	}{
		{"eso controller with standard labels", mk("external-secrets-abc", map[string]string{"app.kubernetes.io/name": "external-secrets", "app.kubernetes.io/component": "controller"}), true},
		{"eso controller by name prefix without labels", mk("external-secrets-5d4f7-xyz", nil), true},
		{"eso controller by instance+component", mk("eso-ctrl-0", map[string]string{"app.kubernetes.io/instance": "external-secrets", "app.kubernetes.io/component": "controller"}), true},
		{"unrelated pod with component=controller only", mk("reloader-controller-1", map[string]string{"app.kubernetes.io/component": "controller"}), false},
		{"unrelated pod with other app.kubernetes.io/name and component=controller", mk("external-secrets-helper-1", map[string]string{"app.kubernetes.io/name": "vault-agent", "app.kubernetes.io/component": "controller"}), false},
		{"eso webhook excluded", mk("external-secrets-webhook-1", map[string]string{"app.kubernetes.io/name": "external-secrets", "app.kubernetes.io/component": "webhook"}), false},
		{"eso cert-controller excluded", mk("external-secrets-cert-controller-1", map[string]string{"app.kubernetes.io/name": "external-secrets", "app.kubernetes.io/component": "cert-controller"}), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isESOControllerPod(tc.pod); got != tc.want {
				t.Fatalf("isESOControllerPod(%s) = %v, want %v", tc.pod.Name, got, tc.want)
			}
		})
	}
}

func TestP2ForceSyncNudgeCapAnd403Skip(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	store := makeStoreObj("ClusterSecretStore", "", "ok-store", "True", "Ready")

	// 1. Cap at esForceSyncMaxPerSweep (20) when 25 stuck ESs (below 50% storm threshold with 30 healthy ESs).
	var objs []runtime.Object
	objs = append(objs, store)
	for i := range 25 {
		es := makeESObj("apps", fmt.Sprintf("stuck-%02d", i), "ClusterSecretStore", "ok-store", "", "", "", "False", "sync err")
		es.SetCreationTimestamp(metav1.NewTime(now.Add(-time.Hour)))
		objs = append(objs, es)
	}
	for i := range 30 {
		es := makeESObj("apps", fmt.Sprintf("ok-%02d", i), "ClusterSecretStore", "ok-store", "", "", "", "True", "SecretSynced")
		es.SetCreationTimestamp(metav1.NewTime(now.Add(-time.Hour)))
		objs = append(objs, es)
	}

	dyn := testutil.NewDynamicClient(objs...)
	var patches atomic.Int32
	dyn.PrependReactor("patch", "externalsecrets", func(ktesting.Action) (bool, runtime.Object, error) {
		patches.Add(1)
		return false, nil, nil
	})
	n := &externalSecretNudge{
		cs:         fake.NewSimpleClientset(),
		dyn:        dyn,
		queue:      "es-nudge-cap-test",
		now:        func() time.Time { return now },
		storeReady: map[string]bool{"ClusterSecretStore/ok-store": true},
	}
	if err := n.run(t.Context()); err != nil {
		t.Fatalf("run: %v", err)
	}
	if got := patches.Load(); got != esForceSyncMaxPerSweep {
		t.Fatalf("force-sync patches = %d, want cap %d", got, esForceSyncMaxPerSweep)
	}

	// 2. 403 Forbidden on ES patch skips without IncError.
	es403 := makeESObj("apps", "stuck-403", "ClusterSecretStore", "ok-store", "", "", "", "False", "sync err")
	es403.SetCreationTimestamp(metav1.NewTime(now.Add(-time.Hour)))
	esOK := makeESObj("apps", "ok-1", "ClusterSecretStore", "ok-store", "", "", "", "True", "SecretSynced")
	dyn403 := testutil.NewDynamicClient(store, es403, esOK)
	dyn403.PrependReactor("patch", "externalsecrets", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "external-secrets.io", Resource: "externalsecrets"}, "stuck-403", errors.New("rbac"))
	})
	const q403 = "es-nudge-403-test"
	n403 := &externalSecretNudge{
		cs:         fake.NewSimpleClientset(),
		dyn:        dyn403,
		queue:      q403,
		now:        func() time.Time { return now },
		storeReady: map[string]bool{"ClusterSecretStore/ok-store": true},
	}
	before := testutil.QueueErrorCount(t, q403)
	if err := n403.run(t.Context()); err != nil {
		t.Fatalf("run 403: %v", err)
	}
	if delta := testutil.QueueErrorCount(t, q403) - before; delta != 0 {
		t.Fatalf("403 patch incremented IncError by %v, want 0", delta)
	}
}

func TestP2ConnectPodHealHonorsPodSelfHealAuditWithoutSpendingBudget(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         esConnectNamespaces[0],
			Name:              "onepassword-connect-0",
			UID:               "uid-connect-0",
			CreationTimestamp: metav1.NewTime(now.Add(-2 * time.Hour)),
			Annotations:       map[string]string{kube.AnnoSelfHeal: "audit"},
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: esConnectSyncContainer}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:  esConnectSyncContainer,
				Ready: false,
			}},
		},
	}
	cs := fake.NewSimpleClientset(pod)
	pol := heal.NewPolicy()
	pol.ConfigureBudget(1, time.Hour)
	ctx := heal.WithPolicy(t.Context(), pol)

	n := &externalSecretNudge{
		cs:         cs,
		dyn:        testutil.NewDynamicClient(),
		queue:      "es-connect-audit-test",
		now:        func() time.Time { return now },
		storeReady: map[string]bool{},
	}
	// Pre-age syncDegradedSince past esConnectHealMinAge.
	n.syncDegradedSince.Observe(pod.Namespace+"/"+pod.Name, now.Add(-esConnectHealMinAge-time.Minute))

	n.maybeHealConnect(ctx, false, nil, nil, now)

	// Pod must NOT be deleted and the single budget grant must remain available.
	if _, err := cs.CoreV1().Pods(pod.Namespace).Get(t.Context(), pod.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("connect pod deleted despite self-heal=audit: %v", err)
	}
	if ok, _ := heal.Allowed(t.Context(), logr.Discard(), heal.GateOpts{
		Policy: pol, CS: cs, Dyn: n.dyn, Key: "budget-check", Now: now,
	}); !ok {
		t.Fatal("connect pod self-heal=audit consumed the fleet budget grant (Obj must be passed to heal.Allowed)")
	}
}
