package circuitbreaker

import (
	"context"
	"encoding/json/v2"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	ptestutil "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func kyvernoDynFake(objs ...runtime.Object) *dynamicfake.FakeDynamicClient {
	kinds := maps.Clone(testutil.DynListKinds())
	kinds[testutil.CRDGVR] = "CustomResourceDefinitionList"
	kinds[gvrKyvernoClusterPolicy] = "ClusterPolicyList"
	kinds[gvrKyvernoPolicy] = "PolicyList"
	return testutil.NewFakeDyn(kinds, objs...)
}

func kyvernoVerifyClusterPolicy(name, action string, annos map[string]any, rekorURL string, extraStatus []any) *unstructured.Unstructured {
	metaMap := map[string]any{"name": name}
	if annos != nil {
		metaMap["annotations"] = annos
	}
	obj := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "kyverno.io/v1",
			"kind":       "ClusterPolicy",
			"metadata":   metaMap,
			"spec": map[string]any{
				"validationFailureAction": action,
				"rules": []any{
					map[string]any{
						"name": "verify-signed",
						"verifyImages": []any{
							map[string]any{
								"imageReferences": []any{"ghcr.io/passiontech/*"},
								"attestors": []any{
									map[string]any{
										"entries": []any{
											map[string]any{
												"keys": map[string]any{
													"publicKeys": "-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----",
													"rekor": map[string]any{
														"url": rekorURL,
													},
												},
											},
										},
									},
								},
							},
						},
					},
				},
			},
		},
	}
	if extraStatus != nil {
		obj.Object["status"] = map[string]any{"conditions": extraStatus}
	}
	return obj
}

func TestKyvernoVerifyImagesBreakerDowngradesEscalatesAndRestores(t *testing.T) {
	KyvernoVerifyImagesBroken.Reset()

	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	polObj := kyvernoVerifyClusterPolicy(
		"verify-workload-images", "Enforce", nil,
		"https://rekor.sigstore.dev",
		[]any{map[string]any{
			"type":    "Ready",
			"status":  "False",
			"reason":  "RekorError",
			"message": "failed to query rekor.sigstore.dev https://u:pass123@rekor.sigstore.dev/api: i/o timeout",
		}},
	)
	namespacedPol := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "kyverno.io/v1",
			"kind":       "Policy",
			"metadata": map[string]any{
				"namespace": "team-a",
				"name":      "verify-team-a",
			},
			"spec": map[string]any{
				"validationFailureAction": "Enforce",
				"rules": []any{
					map[string]any{
						"name": "keyless",
						"verifyImages": []any{
							map[string]any{
								"attestors": []any{map[string]any{"entries": []any{map[string]any{"keyless": map[string]any{}}}}},
							},
						},
					},
				},
			},
		},
	}

	ev := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "team-a", Name: "kyverno-ev-1"},
		Type:           corev1.EventTypeWarning,
		Reason:         "PolicyError",
		Message:        "verifyImages failed querying Rekor log: dial tcp 34.1.2.3:443: context deadline exceeded",
		InvolvedObject: corev1.ObjectReference{Kind: "Policy", Namespace: "team-a", Name: "verify-team-a"},
		LastTimestamp:  metav1.NewTime(now.Add(-2 * time.Minute)),
	}

	cs := fake.NewSimpleClientset(ev)
	dyn := kyvernoDynFake(polObj, namespacedPol)

	var (
		escMu sync.Mutex
		evts  []heal.EscalationEvent
	)
	escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var e heal.EscalationEvent
		_ = json.UnmarshalRead(r.Body, &e)
		escMu.Lock()
		evts = append(evts, e)
		escMu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer escSrv.Close()

	hPol := heal.NewPolicy()
	if err := hPol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: escSrv.URL}); err != nil {
		t.Fatal(err)
	}
	ctx := heal.WithPolicy(context.Background(), hPol)

	g, b := wgBreakerGuard(cs, &now)
	g.Dyn = dyn
	g.Queue = "admission-webhook-guard"

	// 1. Default-off keeps Enforce untouched.
	if err := b.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	gotCP, _ := dyn.Resource(gvrKyvernoClusterPolicy).Get(ctx, "verify-workload-images", metav1.GetOptions{})
	if gotCP.Object["spec"].(map[string]any)["validationFailureAction"] != "Enforce" {
		t.Fatal("default-off must not downgrade Kyverno ClusterPolicy")
	}

	// 2. Opt-in enabled -> downgrades both ClusterPolicy and namespaced Policy Enforce->Audit + escalates redacted reason.
	g.KyvernoVerifyImagesBreakerEnabled = true
	if err := b.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	gotCP, _ = dyn.Resource(gvrKyvernoClusterPolicy).Get(ctx, "verify-workload-images", metav1.GetOptions{})
	gotP, _ := dyn.Resource(gvrKyvernoPolicy).Namespace("team-a").Get(ctx, "verify-team-a", metav1.GetOptions{})
	if gotCP.Object["spec"].(map[string]any)["validationFailureAction"] != "Audit" ||
		gotCP.GetAnnotations()[KyvernoBrokenAnno] != "Enforce" {
		t.Fatalf("expected ClusterPolicy downgraded to Audit with restore anno, got %v", gotCP.Object)
	}
	if gotP.Object["spec"].(map[string]any)["validationFailureAction"] != "Audit" ||
		gotP.GetAnnotations()[KyvernoBrokenAnno] != "Enforce" {
		t.Fatalf("expected Policy downgraded to Audit with restore anno, got %v", gotP.Object)
	}
	if v := ptestutil.ToFloat64(KyvernoVerifyImagesBroken.WithLabelValues("ClusterPolicy", "", "verify-workload-images")); v != 1 {
		t.Fatalf("KyvernoVerifyImagesBroken gauge = %v, want 1", v)
	}

	// 3. Clear Rekor outage + disable breaker kill-switch (RestoreOnly) -> auto-restores after RecoverConfirmSweeps.
	_ = unstructured.SetNestedSlice(gotCP.Object, []any{}, "status", "conditions")
	_, _ = dyn.Resource(gvrKyvernoClusterPolicy).Update(ctx, gotCP, metav1.UpdateOptions{})
	_ = cs.CoreV1().Events("team-a").Delete(ctx, "kyverno-ev-1", metav1.DeleteOptions{})

	now = now.Add(5 * time.Minute)
	if err := b.RestoreOnly(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	// After 1st healthy sweep, still held in Audit pending RecoverConfirmSweeps=2.
	gotCP, _ = dyn.Resource(gvrKyvernoClusterPolicy).Get(ctx, "verify-workload-images", metav1.GetOptions{})
	if gotCP.Object["spec"].(map[string]any)["validationFailureAction"] != "Audit" {
		t.Fatal("expected policy held in Audit until RecoverConfirmSweeps=2")
	}

	now = now.Add(5 * time.Minute)
	if err := b.RestoreOnly(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	gotCP, _ = dyn.Resource(gvrKyvernoClusterPolicy).Get(ctx, "verify-workload-images", metav1.GetOptions{})
	gotP, _ = dyn.Resource(gvrKyvernoPolicy).Namespace("team-a").Get(ctx, "verify-team-a", metav1.GetOptions{})
	if gotCP.Object["spec"].(map[string]any)["validationFailureAction"] != "Enforce" ||
		gotCP.GetAnnotations()[KyvernoBrokenAnno] != "" {
		t.Fatalf("expected ClusterPolicy restored to Enforce and anno cleared, got %v", gotCP.Object)
	}
	if gotP.Object["spec"].(map[string]any)["validationFailureAction"] != "Enforce" ||
		gotP.GetAnnotations()[KyvernoBrokenAnno] != "" {
		t.Fatalf("expected Policy restored to Enforce and anno cleared, got %v", gotP.Object)
	}
	if n := ptestutil.CollectAndCount(KyvernoVerifyImagesBroken); n != 0 {
		t.Fatalf("expected 0 broken gauges after restore, got %d", n)
	}

	hPol.ShutdownEscalation(context.Background())
	escMu.Lock()
	defer escMu.Unlock()
	if len(evts) != 2 {
		t.Fatalf("expected 2 escalations, got %+v", evts)
	}
	for _, evSent := range evts {
		if evSent.GuardrailReason != "kyverno_verify_images_rekor_outage" || strings.Contains(evSent.EvidenceSummary, "pass123") {
			t.Fatalf("unexpected/unredacted escalation: %+v", evSent)
		}
	}
}

func TestKyvernoVerifyImagesBreakerProtectsSecurityAllowlistAndFailGraceful403And404(t *testing.T) {
	KyvernoVerifyImagesBroken.Reset()

	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

	t.Run("security allowlist policies never downgraded", func(t *testing.T) {
		neverFail := kyvernoVerifyClusterPolicy("never-fail", "Enforce",
			map[string]any{"passiontech.dev/webhook-never-fail-open": "true"},
			"https://rekor.sigstore.dev", nil)
		secCrit := kyvernoVerifyClusterPolicy("sec-crit", "Enforce",
			map[string]any{"passiontech.dev/security-critical": "true"},
			"https://rekor.sigstore.dev", nil)
		allowlistedName := kyvernoVerifyClusterPolicy("verify-system-images", "Enforce", nil,
			"https://rekor.sigstore.dev", nil)
		customAllow := kyvernoVerifyClusterPolicy("org-critical-verify", "Enforce", nil,
			"https://rekor.sigstore.dev", nil)
		offlineStatic := &unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "kyverno.io/v1",
				"kind":       "ClusterPolicy",
				"metadata":   map[string]any{"name": "offline-static"},
				"spec": map[string]any{
					"validationFailureAction": "Enforce",
					"rules": []any{map[string]any{
						"name": "static",
						"verifyImages": []any{map[string]any{
							"attestors": []any{map[string]any{"entries": []any{map[string]any{
								"keys": map[string]any{"publicKeys": "pk", "rekor": map[string]any{"ignoreTlog": true}},
							}}}},
						}},
					}},
				},
			},
		}

		cs := fake.NewSimpleClientset()
		dyn := kyvernoDynFake(neverFail, secCrit, allowlistedName, customAllow, offlineStatic)
		g, b := wgBreakerGuard(cs, &now)
		g.Dyn = dyn
		g.KyvernoVerifyImagesBreakerEnabled = true
		g.SecurityAllowlist = map[string]bool{"org-critical-verify": true}
		g.RekorOutageProbe = func(context.Context, []string) bool { return true }

		if err := b.Sweep(context.Background(), g.TakeSnapshot(context.Background())); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"never-fail", "sec-crit", "verify-system-images", "org-critical-verify", "offline-static"} {
			got, _ := dyn.Resource(gvrKyvernoClusterPolicy).Get(context.Background(), name, metav1.GetOptions{})
			if got.Object["spec"].(map[string]any)["validationFailureAction"] != "Enforce" {
				t.Fatalf("protected/offline policy %s was wrongly downgraded", name)
			}
		}
	})

	t.Run("403 forbidden and 404/NoMatch fail-graceful without ModuleErrors", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			err  error
		}{
			{"403 forbidden", apierrors.NewForbidden(schema.GroupResource{Group: "kyverno.io", Resource: "clusterpolicies"}, "", errors.New("rbac denied"))},
			{"404 nomatch", &meta.NoResourceMatchError{PartialResource: gvrKyvernoClusterPolicy}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				const qName = "admission-webhook-guard-kyv-graceful"
				beforeErr := hookRunErrCount(t, qName)
				cs := fake.NewSimpleClientset()
				dyn := kyvernoDynFake()
				dyn.PrependReactor("list", "clusterpolicies", func(ktesting.Action) (bool, runtime.Object, error) {
					return true, nil, tc.err
				})
				dyn.PrependReactor("list", "policies", func(ktesting.Action) (bool, runtime.Object, error) {
					return true, nil, tc.err
				})
				g, b := wgBreakerGuard(cs, &now)
				g.Dyn = dyn
				g.Queue = qName
				g.KyvernoVerifyImagesBreakerEnabled = true
				if err := b.Sweep(context.Background(), g.TakeSnapshot(context.Background())); err != nil {
					t.Fatalf("expected fail-graceful nil err on %s, got %v", tc.name, err)
				}
				if got := hookRunErrCount(t, qName); got != beforeErr {
					t.Fatalf("expected 0 error counter increments on %s, got before=%v after=%v", tc.name, beforeErr, got)
				}
			})
		}
	})

	t.Run("FluxPatchGate blocks Flux conflict loop and dry-run suppresses patch", func(t *testing.T) {
		polObj := kyvernoVerifyClusterPolicy("flux-verify", "Enforce", nil, "https://rekor.sigstore.dev", nil)
		polObj.SetManagedFields([]metav1.ManagedFieldsEntry{{
			Manager:   "helm-controller",
			Operation: metav1.ManagedFieldsOperationApply,
		}})
		cs := fake.NewSimpleClientset()
		dyn := kyvernoDynFake(polObj)

		hPol := heal.NewPolicy()
		hPol.ConfigureDryRun(false, map[string]bool{"admission-webhook-guard": true})
		dryCtx := heal.WithPolicy(heal.WithModule(context.Background(), "admission-webhook-guard"), hPol)

		g, b := wgBreakerGuard(cs, &now)
		g.Dyn = dyn
		g.Queue = "admission-webhook-guard"
		g.KyvernoVerifyImagesBreakerEnabled = true
		g.RekorOutageProbe = func(context.Context, []string) bool { return true }

		if err := b.Sweep(dryCtx, g.TakeSnapshot(dryCtx)); err != nil {
			t.Fatal(err)
		}
		got, _ := dyn.Resource(gvrKyvernoClusterPolicy).Get(dryCtx, "flux-verify", metav1.GetOptions{})
		if got.Object["spec"].(map[string]any)["validationFailureAction"] != "Enforce" {
			t.Fatal("dry-run must suppress Kyverno downgrade patch")
		}

		// Exhaust FluxPatchGate (max=2 allows 1 hit and blocks the 2nd) -> sweep patch blocked cleanly.
		hPol2 := heal.NewPolicy()
		hPol2.ConfigureFluxConflictLoop(2, time.Hour)
		fluxCtx := heal.WithPolicy(context.Background(), hPol2)
		if !hPol2.FluxPatchGate("ClusterPolicy", polObj, "kyverno_verify_images/ClusterPolicy/flux-verify", now) {
			t.Fatal("first flux check should succeed")
		}
		if err := b.Sweep(fluxCtx, g.TakeSnapshot(fluxCtx)); err != nil {
			t.Fatal(err)
		}
		got, _ = dyn.Resource(gvrKyvernoClusterPolicy).Get(fluxCtx, "flux-verify", metav1.GetOptions{})
		if got.Object["spec"].(map[string]any)["validationFailureAction"] != "Enforce" {
			t.Fatal("FluxPatchGate conflict loop must block Kyverno downgrade patch")
		}
	})
}

func TestKyvernoVerifyImagesIgnoresPolicyViolationsAndIsolatesNamespaces(t *testing.T) {
	KyvernoVerifyImagesBroken.Reset()

	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	cp := kyvernoVerifyClusterPolicy("verify-signed", "Enforce", nil, "https://rekor.sigstore.dev",
		[]any{map[string]any{
			"type":    "Ready",
			"status":  "False",
			"reason":  "PolicyViolation",
			"message": "verifyImages failed: no matching signatures found for image",
		}},
	)
	polTeamA := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "kyverno.io/v1",
			"kind":       "Policy",
			"metadata": map[string]any{
				"namespace": "team-a",
				"name":      "verify-img",
			},
			"spec": map[string]any{
				"validationFailureAction": "Enforce",
				"rules": []any{map[string]any{
					"name": "keyless",
					"verifyImages": []any{map[string]any{
						"attestors": []any{map[string]any{"entries": []any{map[string]any{"keyless": map[string]any{}}}}},
					}},
				}},
			},
		},
	}

	evViolation := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "default", Name: "ev-viol"},
		Type:           corev1.EventTypeWarning,
		Reason:         "PolicyViolation",
		Message:        "verifyImages policy verify-signed: signature verification failed: no matching signatures",
		InvolvedObject: corev1.ObjectReference{Kind: "ClusterPolicy", Name: "verify-signed"},
		LastTimestamp:  metav1.NewTime(now.Add(-time.Minute)),
	}
	evOtherNS := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "team-b", Name: "ev-team-b"},
		Type:           corev1.EventTypeWarning,
		Reason:         "PolicyError",
		Message:        "rekor query context deadline exceeded for policy verify-img",
		InvolvedObject: corev1.ObjectReference{Kind: "Policy", Namespace: "team-b", Name: "verify-img"},
		LastTimestamp:  metav1.NewTime(now.Add(-time.Minute)),
	}
	evSubstringOnly := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "team-a", Name: "ev-sub"},
		Type:           corev1.EventTypeWarning,
		Reason:         "PolicyError",
		Message:        "rekor query context deadline exceeded for verify-img-v2",
		InvolvedObject: corev1.ObjectReference{Kind: "Policy", Namespace: "team-a", Name: "verify-img-v2"},
		LastTimestamp:  metav1.NewTime(now.Add(-time.Minute)),
	}

	cs := fake.NewSimpleClientset(evViolation, evOtherNS, evSubstringOnly)
	dyn := kyvernoDynFake(cp, polTeamA)
	g, b := wgBreakerGuard(cs, &now)
	g.Dyn = dyn
	g.Queue = "admission-webhook-guard"
	g.KyvernoVerifyImagesBreakerEnabled = true

	if err := b.Sweep(context.Background(), g.TakeSnapshot(context.Background())); err != nil {
		t.Fatal(err)
	}
	gotCP, _ := dyn.Resource(gvrKyvernoClusterPolicy).Get(context.Background(), "verify-signed", metav1.GetOptions{})
	if gotCP.Object["spec"].(map[string]any)["validationFailureAction"] != "Enforce" {
		t.Fatal("unsigned image PolicyViolation must NEVER trigger Enforce->Audit downgrade")
	}
	gotTeamA, _ := dyn.Resource(gvrKyvernoPolicy).Namespace("team-a").Get(context.Background(), "verify-img", metav1.GetOptions{})
	if gotTeamA.Object["spec"].(map[string]any)["validationFailureAction"] != "Enforce" {
		t.Fatal("cross-namespace or substring-only event must NOT downgrade team-a Policy")
	}
}

func TestKyvernoVerifyImagesGaugeCarryOnListError403AndNewlyAllowlistedRestore(t *testing.T) {
	KyvernoVerifyImagesBroken.Reset()

	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	pol := kyvernoVerifyClusterPolicy("carry-policy", "Enforce", nil, "https://rekor.sigstore.dev", nil)
	cs := fake.NewSimpleClientset()
	dyn := kyvernoDynFake(pol)

	g, b := wgBreakerGuard(cs, &now)
	g.Dyn = dyn
	const qName = "admission-webhook-guard-kyv-carry"
	g.Queue = qName
	g.KyvernoVerifyImagesBreakerEnabled = true
	outageActive := true
	g.RekorOutageProbe = func(context.Context, []string) bool { return outageActive }

	// 1. Sweep downgrades policy and emits broken gauge = 1.
	if err := b.Sweep(context.Background(), g.TakeSnapshot(context.Background())); err != nil {
		t.Fatal(err)
	}
	if v := ptestutil.ToFloat64(KyvernoVerifyImagesBroken.WithLabelValues("ClusterPolicy", "", "carry-policy")); v != 1 {
		t.Fatalf("expected broken gauge 1 after downgrade, got %v", v)
	}

	// 2. Subsequent 403 AND transient 500 error listing clusterpolicies -> carry gauge = 1 AND zero double IncError!
	beforeErr := hookRunErrCount(t, qName)
	listErr := error(apierrors.NewForbidden(schema.GroupResource{Group: "kyverno.io", Resource: "clusterpolicies"}, "", errors.New("403")))
	dyn.PrependReactor("list", "clusterpolicies", func(ktesting.Action) (bool, runtime.Object, error) {
		if listErr != nil {
			return true, nil, listErr
		}
		return false, nil, nil
	})
	if err := b.Sweep(context.Background(), g.TakeSnapshot(context.Background())); err != nil {
		t.Fatalf("expected 403 fail-graceful nil err, got %v", err)
	}
	if v := ptestutil.ToFloat64(KyvernoVerifyImagesBroken.WithLabelValues("ClusterPolicy", "", "carry-policy")); v != 1 {
		t.Fatalf("expected gauge carried forward on 403, got %v", v)
	}
	if got := hookRunErrCount(t, qName); got != beforeErr {
		t.Fatalf("expected 0 hookRunErrCount delta on 403, got %v", got-beforeErr)
	}

	listErr = errors.New("500 internal error")
	err := b.Sweep(context.Background(), g.TakeSnapshot(context.Background()))
	if err == nil {
		t.Fatal("expected returned error on 500 list failure")
	}
	if v := ptestutil.ToFloat64(KyvernoVerifyImagesBroken.WithLabelValues("ClusterPolicy", "", "carry-policy")); v != 1 {
		t.Fatalf("expected gauge carried forward on transient 500 list failure, got %v", v)
	}
	if got := hookRunErrCount(t, qName); got != beforeErr {
		t.Fatalf("sweep returning error must not pre-IncError before Periodic (got %v)", got-beforeErr)
	}

	// 3. Remove list failure; operator newly marks policy AnnoWebhookNeverFailOpen=true while Rekor outage still active ->
	// must NOT re-assert Audit, and restores to Enforce after RecoverConfirmSweeps.
	listErr = nil
	cur, _ := dyn.Resource(gvrKyvernoClusterPolicy).Get(context.Background(), "carry-policy", metav1.GetOptions{})
	ann := cur.GetAnnotations()
	ann["passiontech.dev/webhook-never-fail-open"] = "true"
	cur.SetAnnotations(ann)
	_, _ = dyn.Resource(gvrKyvernoClusterPolicy).Update(context.Background(), cur, metav1.UpdateOptions{})

	for i := 0; i < RecoverConfirmSweeps; i++ {
		now = now.Add(5 * time.Minute)
		if err := b.Sweep(context.Background(), g.TakeSnapshot(context.Background())); err != nil {
			t.Fatal(err)
		}
	}
	restored, _ := dyn.Resource(gvrKyvernoClusterPolicy).Get(context.Background(), "carry-policy", metav1.GetOptions{})
	if restored.Object["spec"].(map[string]any)["validationFailureAction"] != "Enforce" ||
		restored.GetAnnotations()[KyvernoBrokenAnno] != "" {
		t.Fatalf("newly allowlisted policy should restore to Enforce even during outage, got %v", restored.Object)
	}
}

func TestKyvernoVerifyImagesRestoreBypassesTrippedFluxPatchGate(t *testing.T) {
	KyvernoVerifyImagesBroken.Reset()

	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	polObj := kyvernoVerifyClusterPolicy(
		"flux-restore-policy", "Audit",
		map[string]any{KyvernoBrokenAnno: "Enforce"},
		"https://rekor.sigstore.dev", nil,
	)
	polObj.SetManagedFields([]metav1.ManagedFieldsEntry{{Manager: "helm-controller"}})

	cs := fake.NewSimpleClientset()
	dyn := kyvernoDynFake(polObj)

	hPol := heal.NewPolicy()
	hPol.ConfigureFluxConflictLoop(2, 30*time.Minute)
	fluxKey := "kyverno_verify_images/ClusterPolicy/flux-restore-policy"
	// Trip FluxPatchGate open so gated patches on this policy would be denied.
	_ = hPol.FluxPatchGate("ClusterPolicy", polObj, fluxKey, now)
	if hPol.FluxPatchGate("ClusterPolicy", polObj, fluxKey, now.Add(time.Minute)) {
		t.Fatal("expected FluxPatchGate to be tripped/open for test setup")
	}

	ctx := heal.WithPolicy(context.Background(), hPol)
	g, b := wgBreakerGuard(cs, &now)
	g.Dyn = dyn
	g.Queue = "admission-webhook-guard-kyv-flux"
	g.KyvernoVerifyImagesBreakerEnabled = true
	g.RekorOutageProbe = func(context.Context, []string) bool { return false }

	for i := 0; i < RecoverConfirmSweeps; i++ {
		now = now.Add(5 * time.Minute)
		if err := b.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
			t.Fatalf("sweep %d: %v", i+1, err)
		}
	}
	restored, err := dyn.Resource(gvrKyvernoClusterPolicy).Get(ctx, "flux-restore-policy", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get restored policy: %v", err)
	}
	if restored.Object["spec"].(map[string]any)["validationFailureAction"] != "Enforce" ||
		restored.GetAnnotations()[KyvernoBrokenAnno] != "" {
		t.Fatalf("restore patch blocked by open FluxPatchGate: got %v", restored.Object)
	}
}

func TestH13KyvernoVerifyImagesRestoresWhenCRDSnapshotErrored(t *testing.T) {
	KyvernoVerifyImagesBroken.Reset()
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	polObj := kyvernoVerifyClusterPolicy(
		"crd-err-restore", "Audit",
		map[string]any{KyvernoBrokenAnno: "Enforce"},
		"https://rekor.sigstore.dev", nil,
	)
	cs := fake.NewSimpleClientset()
	dyn := kyvernoDynFake(polObj)
	// CRD listing fails with 403 -> snap.CRDErr != nil, while Kyverno policies are readable.
	dyn.PrependReactor("list", "customresourcedefinitions", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(
			schema.GroupResource{Group: "apiextensions.k8s.io", Resource: "customresourcedefinitions"},
			"", errors.New("forbidden"))
	})

	g, b := wgBreakerGuard(cs, &now)
	g.Dyn = dyn
	g.KyvernoVerifyImagesBreakerEnabled = false // breaker off; RestoreOnly must still restore
	g.RekorOutageProbe = func(context.Context, []string) bool { return false }

	for i := range RecoverConfirmSweeps {
		now = now.Add(5 * time.Minute)
		if err := b.Sweep(context.Background(), g.TakeSnapshot(context.Background())); err != nil {
			t.Fatalf("sweep %d: %v", i+1, err)
		}
	}
	restored, err := dyn.Resource(gvrKyvernoClusterPolicy).Get(context.Background(), "crd-err-restore", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if restored.Object["spec"].(map[string]any)["validationFailureAction"] != "Enforce" {
		t.Fatalf("expected policy restored despite snap.CRDErr != nil, got %v", restored.Object)
	}
}
