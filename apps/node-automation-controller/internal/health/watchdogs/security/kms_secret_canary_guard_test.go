// kms_secret_canary_guard_test.go — unit tests for kms-secret-canary-guard.
package security

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func kmsCanaryTestProber(t *testing.T, cs *fake.Clientset, now time.Time) *probefw.Deps {
	t.Helper()
	t.Cleanup(kmsCanaryUnhealthyGauge.Reset)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, now)
	return p
}

func TestKMSSecretCanaryGuard(t *testing.T) {
	now := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)

	t.Run("healthy round-trip creates and updates canary Secret and honors interval rate-limiting", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_KMS_CANARY_NAMESPACE", "node-ops")
		t.Setenv("NODE_AUTOMATION_KMS_CANARY_INTERVAL", "5m")

		cs := fake.NewSimpleClientset()
		var secretWrites int
		cs.PrependReactor("create", "secrets", func(action ktesting.Action) (bool, runtime.Object, error) {
			secretWrites++
			return false, nil, nil
		})
		cs.PrependReactor("update", "secrets", func(action ktesting.Action) (bool, runtime.Object, error) {
			secretWrites++
			return false, nil, nil
		})

		p := kmsCanaryTestProber(t, cs, now)
		chk := NewKMSCanaryGuardCheck(p)

		// First sweep writes + reads canary Secret.
		res1 := probetest.Drive(t, context.Background(), p, chk)
		if !res1.Pass || secretWrites != 1 {
			t.Fatalf("expected PASS and 1 write on first run, got res=%+v writes=%d", res1, secretWrites)
		}

		// Second sweep 2m later must skip write/read due to 5m interval.
		probetest.FreezeNow(p, now.Add(2*time.Minute))
		res2 := probetest.Drive(t, context.Background(), p, chk)
		if !res2.Pass || secretWrites != 1 {
			t.Fatalf("expected rate-limited skip (writes still 1), got res=%+v writes=%d", res2, secretWrites)
		}

		// Third sweep at +4m50s (within 15s jitter tolerance of 5m) performs a fresh Update + quorum Get
		// instead of aliasing into a 10m cadence.
		probetest.FreezeNow(p, now.Add(4*time.Minute+50*time.Second))
		res3 := probetest.Drive(t, context.Background(), p, chk)
		if !res3.Pass || secretWrites != 2 {
			t.Fatalf("expected fresh update at +4m50s (writes=2), got res=%+v writes=%d", res3, secretWrites)
		}
	})

	t.Run("403 Forbidden gracefully skips without alert or Infra error", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_KMS_CANARY_NAMESPACE", "")
		t.Setenv("POD_NAMESPACE", "custom-ops")

		var gotNS string
		cs := fake.NewSimpleClientset()
		cs.PrependReactor("get", "secrets", func(a ktesting.Action) (bool, runtime.Object, error) {
			gotNS = a.GetNamespace()
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, kmsCanarySecretName, errors.New("forbidden"))
		})

		p := kmsCanaryTestProber(t, cs, now)
		chk := NewKMSCanaryGuardCheck(p)

		res := probetest.Drive(t, context.Background(), p, chk)
		if gotNS != "custom-ops" {
			t.Fatalf("expected POD_NAMESPACE fallback custom-ops, got %q", gotNS)
		}
		if !res.Pass || res.Infra != nil {
			t.Fatalf("expected graceful PASS on 403 Forbidden, got %+v", res)
		}
	})

	t.Run("500 KMS decrypt error triggers bounded namespace LIST Secrets isolation and pinpoints broken namespace", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_KMS_CANARY_NAMESPACE", "node-ops")
		t.Setenv("NODE_AUTOMATION_KMS_CANARY_INTERVAL", "5m")

		objs := []runtime.Object{
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "node-ops"}, Status: corev1.NamespaceStatus{Phase: corev1.NamespaceActive}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "healthy-ns"}, Status: corev1.NamespaceStatus{Phase: corev1.NamespaceActive}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "broken-kms-ns"}, Status: corev1.NamespaceStatus{Phase: corev1.NamespaceActive}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "terminating-ns"}, Status: corev1.NamespaceStatus{Phase: corev1.NamespaceTerminating}},
		}
		cs := fake.NewSimpleClientset(objs...)

		// Simulate 500 InternalError on canary Get AND on LIST Secrets in broken-kms-ns.
		cs.PrependReactor("get", "secrets", func(action ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewInternalError(fmt.Errorf("unable to transform Secret from storage: kms decrypt failed"))
		})
		var isolatedNamespaces []string
		cs.PrependReactor("list", "secrets", func(action ktesting.Action) (bool, runtime.Object, error) {
			la := action.(ktesting.ListAction)
			isolatedNamespaces = append(isolatedNamespaces, la.GetNamespace())
			if la.GetNamespace() == "broken-kms-ns" {
				return true, nil, apierrors.NewInternalError(fmt.Errorf("kms key unavailable during decrypt"))
			}
			return true, &corev1.SecretList{}, nil
		})

		p := kmsCanaryTestProber(t, cs, now)
		chk := NewKMSCanaryGuardCheck(p)

		res := probetest.Drive(t, context.Background(), p, chk)

		if res.Pass {
			t.Fatalf("expected FAIL on KMS 500 error, got %+v", res)
		}
		if !strings.Contains(res.Why, "broken-kms-ns") || !strings.Contains(res.Why, kmsCanaryReasonDecrypt) {
			t.Fatalf("expected broken-kms-ns pinpointed in Why, got %q", res.Why)
		}
		if m := probetest.FindMetric(t, "node_automation_kms_secret_canary_unhealthy", map[string]string{
			"namespace": "broken-kms-ns", "reason": kmsCanaryReasonNS500,
		}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected namespace_secret_list_500=1 for broken-kms-ns, got %v", m)
		}
		if m := probetest.FindMetric(t, "node_automation_kms_secret_canary_unhealthy", map[string]string{
			"namespace": "healthy-ns", "reason": kmsCanaryReasonNS500,
		}); m != nil {
			t.Fatalf("healthy-ns must not be flagged: %v", m)
		}
		if len(isolatedNamespaces) != 3 { // node-ops, healthy-ns, broken-kms-ns (terminating skipped)
			t.Fatalf("expected 3 active namespaces isolated, got %d (%v)", len(isolatedNamespaces), isolatedNamespaces)
		}

		evs, _ := cs.EventsV1().Events("node-ops").List(context.Background(), metav1.ListOptions{})
		if len(evs.Items) != 1 || evs.Items[0].Reason != kmsCanaryEventReason ||
			!strings.Contains(evs.Items[0].Note, "broken-kms-ns") {
			t.Fatalf("expected KMSSecretCanaryFailed event naming broken-kms-ns, got %+v", evs.Items)
		}

		// Rate-limited second run within interval carries held findings without hitting API again.
		probetest.FreezeNow(p, now.Add(time.Minute))
		res2 := probetest.Drive(t, context.Background(), p, chk)
		if res2.Pass || !strings.Contains(res2.Why, "broken-kms-ns") || len(isolatedNamespaces) != 3 {
			t.Fatalf("expected carried failure during rate-limit without extra LISTs, got res=%+v lists=%d", res2, len(isolatedNamespaces))
		}
	})

	t.Run("409 Conflict race on Secret Update retries cleanly without Infra error", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_KMS_CANARY_NAMESPACE", "node-ops")
		t.Setenv("NODE_AUTOMATION_KMS_CANARY_INTERVAL", "5m")

		existing := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "node-ops", Name: kmsCanarySecretName, ResourceVersion: "1"},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{kmsCanaryDataKey: []byte("old")},
		}
		cs := fake.NewSimpleClientset(existing)
		attempts := 0
		cs.PrependReactor("update", "secrets", func(action ktesting.Action) (bool, runtime.Object, error) {
			attempts++
			if attempts == 1 {
				return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "secrets"}, kmsCanarySecretName, errors.New("modified"))
			}
			return false, nil, nil
		})

		p := kmsCanaryTestProber(t, cs, now)
		chk := NewKMSCanaryGuardCheck(p)

		res := probetest.Drive(t, context.Background(), p, chk)
		if !res.Pass || res.Infra != nil || attempts != 2 {
			t.Fatalf("expected 409 Conflict retry to pass in 2 attempts, got res=%+v attempts=%d", res, attempts)
		}
	})

	t.Run("dry-run skips creating or updating canary Secret without error", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_KMS_CANARY_NAMESPACE", "node-ops")
		t.Setenv("NODE_AUTOMATION_KMS_CANARY_INTERVAL", "5m")

		existing := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "node-ops", Name: kmsCanarySecretName, ResourceVersion: "1"},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{kmsCanaryDataKey: []byte("initial")},
		}
		for _, tc := range []struct {
			name string
			objs []runtime.Object
		}{
			{name: "create path", objs: nil},
			{name: "update path", objs: []runtime.Object{existing}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cs := fake.NewSimpleClientset(tc.objs...)
				var writes int
				cs.PrependReactor("create", "secrets", func(a ktesting.Action) (bool, runtime.Object, error) {
					writes++
					return false, nil, nil
				})
				cs.PrependReactor("update", "secrets", func(a ktesting.Action) (bool, runtime.Object, error) {
					writes++
					return false, nil, nil
				})

				p := kmsCanaryTestProber(t, cs, now)
				chk := NewKMSCanaryGuardCheck(p)

				sctx := heal.WithForceDryRun(probetest.SweepCtx(context.Background(), p))
				res := chk.Run(sctx)
				probetest.VerifySweep(sctx)
				if !res.Pass || res.Infra != nil || writes != 0 {
					t.Fatalf("expected dry-run Pass with 0 secret writes, got res=%+v writes=%d", res, writes)
				}
			})
		}
	})

	t.Run("L15 transient apiserver timeout does not stamp runCooldown and retries next sweep", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_KMS_CANARY_NAMESPACE", "node-ops")
		t.Setenv("NODE_AUTOMATION_KMS_CANARY_INTERVAL", "15m")

		cs := fake.NewSimpleClientset()
		failGet := true
		var getCalls int
		cs.PrependReactor("get", "secrets", func(a ktesting.Action) (bool, runtime.Object, error) {
			getCalls++
			if failGet {
				return true, nil, context.DeadlineExceeded
			}
			return false, nil, nil
		})

		p := kmsCanaryTestProber(t, cs, now)
		chk := NewKMSCanaryGuardCheck(p)

		// Sweep 1: transient DeadlineExceeded -> InfraErr, must NOT stamp runCooldown.
		res1 := probetest.Drive(t, context.Background(), p, chk)
		if res1.Infra == nil {
			t.Fatalf("expected InfraErr on transient apiserver timeout, got %+v", res1)
		}

		// Sweep 2 (+1m, well inside 15m interval): must retry immediately and succeed.
		failGet = false
		probetest.FreezeNow(p, now.Add(time.Minute))
		res2 := probetest.Drive(t, context.Background(), p, chk)
		if !res2.Pass || res2.Infra != nil {
			t.Fatalf("expected immediate retry to pass after transient timeout, got %+v", res2)
		}
		if getCalls < 2 {
			t.Fatalf("expected >=2 secret GETs across retry, got %d", getCalls)
		}
	})
}
