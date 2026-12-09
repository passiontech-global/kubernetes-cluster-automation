package certdriftauditor

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestH1CertDriftDryRunDoesNotPoisonFluxPatchGate(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	t.Run("live_socket_rollout_dryrun_leaves_flux_gate_clean", func(t *testing.T) {
		dep := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "apps",
				Name:      "web-dry",
				Labels:    map[string]string{"kustomize.toolkit.fluxcd.io/name": "apps"},
				Annotations: map[string]string{
					kube.AnnoSelfHeal: "audit",
				},
			},
		}
		rs := &appsv1.ReplicaSet{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "apps",
				Name:      "web-dry-rs",
				OwnerReferences: []metav1.OwnerReference{{
					Kind:       "Deployment",
					Name:       "web-dry",
					Controller: new(true),
				}},
			},
		}
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "apps",
				Name:      "web-dry-pod",
				OwnerReferences: []metav1.OwnerReference{{
					Kind:       "ReplicaSet",
					Name:       "web-dry-rs",
					Controller: new(true),
				}},
			},
		}
		cs := fake.NewSimpleClientset(dep, rs, pod)
		dyn := cdaDyn()
		a := &certDriftAuditor{
			cs:    cs,
			dyn:   dyn,
			now:   shared.NewClock(func() time.Time { return now }),
			queue: "cert-drift-auditor",
		}
		target := &liveProbeTarget{
			svc:    corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web-dry-svc"}},
			pod:    pod,
			secret: tlsSecretMeta{name: "web-dry-tls"},
		}
		beforeConflict := promtestutil.ToFloat64(metrics.HealGitOpsConflictTotal.WithLabelValues("deployment"))
		for i := range 4 {
			a.maybeRolloutWorkload(ctx, logr.Discard(), target, map[string]bool{}, now.Add(time.Duration(i)*time.Minute))
		}
		if got := promtestutil.ToFloat64(metrics.HealGitOpsConflictTotal.WithLabelValues("deployment")) - beforeConflict; got != 0 {
			t.Fatalf("dry-run rollout incremented HealGitOpsConflictTotal by %v, want 0", got)
		}
		if !heal.FluxPatchGate("deployment", dep, "live-socket-audit:apps/Deployment/web-dry", now.Add(5*time.Minute)) {
			t.Fatal("FluxPatchGate was poisoned during dry-run maybeRolloutWorkload")
		}
	})

	t.Run("linkerd_identity_rollout_dryrun_leaves_flux_gate_clean", func(t *testing.T) {
		_, _, leafPEM := chainCA(t, "linkerd-issuer", []byte{4, 5, 6})
		deploy := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: kube.LinkerdNS,
				Name:      kube.LinkerdIdentityName,
				Labels:    map[string]string{"kustomize.toolkit.fluxcd.io/name": "linkerd"},
				Annotations: map[string]string{
					kube.AnnoSelfHeal: "audit",
				},
			},
		}
		sec := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: kube.LinkerdNS, Name: linkerdIssuerSecret},
			Data:       map[string][]byte{"tls.crt": leafPEM},
		}
		cs := fake.NewSimpleClientset(deploy)
		dyn := cdaDyn()
		curNow := now
		a := &certDriftAuditor{
			cs:                   cs,
			dyn:                  dyn,
			now:                  shared.NewClock(func() time.Time { return curNow }),
			queue:                "cert-drift-auditor",
			linkerdIssuerTracked: true,
			linkerdIssuerSerial:  "previous-serial",
		}
		wKey := kube.LinkerdNS + "/Deployment/" + kube.LinkerdIdentityName
		beforeConflict := promtestutil.ToFloat64(metrics.HealGitOpsConflictTotal.WithLabelValues("deployment"))
		for i := range 4 {
			curNow = now.Add(time.Duration(i) * time.Minute)
			a.auditLinkerdIssuer(ctx, sec)
		}
		if got := promtestutil.ToFloat64(metrics.HealGitOpsConflictTotal.WithLabelValues("deployment")) - beforeConflict; got != 0 {
			t.Fatalf("dry-run rollout incremented HealGitOpsConflictTotal by %v, want 0", got)
		}
		if !heal.FluxPatchGate("deployment", deploy, "tls-secret-audit:"+wKey, now.Add(5*time.Minute)) {
			t.Fatal("FluxPatchGate was poisoned during dry-run auditLinkerdIssuer")
		}
	})
}

func TestH19AuditTrustBundlesPrefersTLSCrtOverCACrt(t *testing.T) {
	t.Cleanup(func() { metrics.LinkerdTrustAnchorSkew.Set(0) })

	_, _, rootPEM := chainCA(t, "root-anchor", []byte{1, 2, 3})
	_, _, roguePEM := chainCA(t, "rogue-ca", []byte{9, 9, 9})

	// Real cert-manager Secret has matching root in ca.crt, but rogue leaf/issuer
	// in tls.crt. Preferring tls.crt over ca.crt must detect chain skew = 1.
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: kube.LinkerdNS, Name: linkerdTrustRootsCM},
		Data:       map[string]string{"ca-bundle.crt": string(rootPEM)},
	}
	issuerSec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: kube.LinkerdNS, Name: linkerdIssuerSecret},
		Type:       corev1.SecretTypeTLS,
		Data: map[string][]byte{
			"ca.crt":  rootPEM,
			"tls.crt": roguePEM,
		},
	}
	cs := fake.NewSimpleClientset(cm, issuerSec)
	now := time.Now()
	a := &certDriftAuditor{cs: cs, now: shared.NewClock(func() time.Time { return now })}
	if err := a.auditTrustBundles(ctx); err != nil {
		t.Fatalf("auditTrustBundles: %v", err)
	}
	if v := promtestutil.ToFloat64(metrics.LinkerdTrustAnchorSkew); v != 1 {
		t.Fatalf("LinkerdTrustAnchorSkew = %v, want 1 when tls.crt does not chain to trust roots even if ca.crt does", v)
	}
}

func TestM4RunProbePoolPanicRecoversSafely(t *testing.T) {
	targets := []liveProbeTarget{
		{svc: corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "panic-svc"}}, ip: "10.0.0.1", port: 443},
		{svc: corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "ok-svc"}}, ip: "10.0.0.2", port: 443},
	}
	prober := func(_ context.Context, addr, _ string) (*x509.Certificate, error) {
		if strings.HasPrefix(addr, "10.0.0.1:") {
			panic("boom inside tls probe")
		}
		return &x509.Certificate{}, nil
	}
	runProbePool(ctx, prober, targets)
	if targets[0].probeErr == nil || !strings.Contains(targets[0].probeErr.Error(), "panic") {
		t.Fatalf("panicking probe target err = %v, want panic error", targets[0].probeErr)
	}
	if targets[1].probeErr != nil || targets[1].servedCert == nil {
		t.Fatalf("healthy sibling target failed after worker panic: cert=%v err=%v", targets[1].servedCert, targets[1].probeErr)
	}
}

func TestM20NebulaInRAMStampOnPersistedFailAnd403FailClosed(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	exp10d := now.Add(10 * 24 * time.Hour).Unix()

	t.Run("patch_stamp_failure_still_stamps_in_ram_cooldown", func(t *testing.T) {
		cm := nebulaStatusCM("1", fmt.Sprintf(`{"worker-1":%d}`, exp10d))
		cj := nebulaCronJob(nil, false)
		cs := fake.NewSimpleClientset(cm, cj)
		cs.PrependReactor("patch", "cronjobs", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("apiserver transient patch error")
		})
		curNow := now
		a := &certDriftAuditor{
			cs:    cs,
			dyn:   cdaDyn(),
			now:   shared.NewClock(func() time.Time { return curNow }),
			queue: "cert-drift-auditor",
		}
		if err := a.auditNebulaPKI(ctx); err != nil {
			t.Fatalf("sweep 1: %v", err)
		}
		jobs1, _ := cs.BatchV1().Jobs(nebulaPKINamespace).List(ctx, metav1.ListOptions{})
		if len(jobs1.Items) != 1 {
			t.Fatalf("jobs after sweep 1 = %d, want 1", len(jobs1.Items))
		}
		// Sweep 2 15m later: even though StampPersisted failed, in-RAM cooldown must suppress duplicate Job.
		curNow = now.Add(15 * time.Minute)
		if err := a.auditNebulaPKI(ctx); err != nil {
			t.Fatalf("sweep 2: %v", err)
		}
		jobs2, _ := cs.BatchV1().Jobs(nebulaPKINamespace).List(ctx, metav1.ListOptions{})
		if len(jobs2.Items) != 1 {
			t.Fatalf("jobs after sweep 2 = %d, want 1 (in-RAM cooldown must hold)", len(jobs2.Items))
		}
	})

	t.Run("forbidden_job_list_fails_closed", func(t *testing.T) {
		cm := nebulaStatusCM("1", fmt.Sprintf(`{"worker-1":%d}`, exp10d))
		cj := nebulaCronJob(nil, false)
		cs := fake.NewSimpleClientset(cm, cj)
		cs.PrependReactor("list", "jobs", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "batch", Resource: "jobs"}, "", errors.New("rbac"))
		})
		a := &certDriftAuditor{
			cs:    cs,
			dyn:   cdaDyn(),
			now:   shared.NewClock(func() time.Time { return now }),
			queue: "cert-drift-auditor",
		}
		if err := a.auditNebulaPKI(ctx); err != nil {
			t.Fatalf("auditNebulaPKI: %v", err)
		}
		created := 0
		for _, act := range cs.Actions() {
			if act.GetVerb() == "create" && act.GetResource().Resource == "jobs" {
				created++
			}
		}
		if created != 0 {
			t.Fatalf("created %d jobs when Job list was 403 Forbidden, want 0 (fail closed)", created)
		}
	})
}

func TestM20IssuerFirstSeenNotPrunedOnPartialListError(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	ci := testutil.Unstructured(k8smeta.GVRClusterIssuer.GroupVersion().WithKind("ClusterIssuer"), "", "letsencrypt", map[string]any{
		"status": map[string]any{
			"conditions": []any{map[string]any{"type": "Ready", "status": "False"}},
		},
	})
	dyn := cdaDyn(ci)
	curNow := now
	a := &certDriftAuditor{dyn: dyn, now: shared.NewClock(func() time.Time { return curNow })}

	if err := a.auditIssuers(ctx); err != nil {
		t.Fatalf("sweep 1: %v", err)
	}
	if _, seen := a.issuerFirstSeen.Seen("ClusterIssuer//letsencrypt", now); !seen {
		t.Fatal("ClusterIssuer should be recorded in issuerFirstSeen on sweep 1")
	}

	// Sweep 2: ClusterIssuer list fails with transient error while Issuer list succeeds ->
	// ClusterIssuer firstSeen entry must survive.
	dyn.PrependReactor("list", "clusterissuers", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("clusterissuers transient error")
	})
	curNow = now.Add(5 * time.Minute)
	if err := a.auditIssuers(ctx); err == nil {
		t.Fatal("expected error from partial issuer list failure")
	}
	if _, seen := a.issuerFirstSeen.Seen("ClusterIssuer//letsencrypt", curNow); !seen {
		t.Fatal("ClusterIssuer entry was wrongly pruned from issuerFirstSeen during ClusterIssuer list failure")
	}
}

func TestM20WildcardSANDoesNotOverwriteServiceSNI(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps",
			Name:      "api-0",
			Labels:    map[string]string{"app": "api"},
		},
		Spec: corev1.PodSpec{
			Volumes: []corev1.Volume{{
				Name:         "tls",
				VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "api-tls"}},
			}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			PodIP: "10.0.0.5",
			Conditions: []corev1.PodCondition{{
				Type:   corev1.PodReady,
				Status: corev1.ConditionTrue,
			}},
		},
	}
	svc := corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "api"},
		Spec: corev1.ServiceSpec{
			Selector: map[string]string{"app": "api"},
			Ports:    []corev1.ServicePort{{Name: "https", Port: 443, TargetPort: intstr.FromInt32(8443)}},
		},
	}
	secrets := map[secretMetricKey]tlsSecretMeta{
		{namespace: "apps", name: "api-tls"}: {
			name:    "api-tls",
			dnsName: "*.example.com",
		},
	}
	targets := buildProbeTargets(
		&svc,
		map[string][]int32{},
		secrets,
		map[string]*corev1.Pod{"apps/api-0": pod},
		map[string][]*corev1.Pod{"apps": {pod}},
		map[string][]endpointAddr{"apps/api": {{podName: "api-0", ip: "10.0.0.5"}}},
	)
	if len(targets) != 1 {
		t.Fatalf("targets = %d, want 1", len(targets))
	}
	if targets[0].serverName != "api.apps.svc" {
		t.Fatalf("serverName = %q, want concrete Service SNI api.apps.svc (must not overwrite with wildcard *.example.com)", targets[0].serverName)
	}
}

func TestR2bAndR14CertDriftSharedAPIServiceAndMetadataSecretCache(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	_, _, caPEM := chainCA(t, "test-ca", []byte{7, 7, 7})

	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       "apps",
			Name:            "cached-tls",
			UID:             types.UID("uid-sec-cached"),
			ResourceVersion: "101",
		},
		Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{"tls.crt": caPEM},
	}
	apiSvc := testutil.Unstructured(k8smeta.GVRAPIService.GroupVersion().WithKind("APIService"), "", "v1.demo.io", map[string]any{
		"spec": map[string]any{
			"service": map[string]any{"namespace": "apps", "name": "demo-api", "port": int64(443)},
		},
	})
	cs := fake.NewSimpleClientset(sec)
	dyn := cdaDyn(apiSvc)
	metaClient := testutil.NewMetaClient(&metav1.PartialObjectMetadata{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       "apps",
			Name:            "cached-tls",
			UID:             types.UID("uid-sec-cached"),
			ResourceVersion: "101",
		},
	})
	a := &certDriftAuditor{
		cs:   cs,
		dyn:  dyn,
		meta: metaClient,
		now:  shared.NewClock(func() time.Time { return now }),
	}

	// Sweep 1 populates tlsMetaCache + liveRunAPISvcRefs.
	a.beginLiveRun()
	if err := a.auditWebhookCABundles(ctx); err != nil {
		t.Fatalf("auditWebhookCABundles: %v", err)
	}
	if err := a.auditTLSSecrets(ctx); err != nil {
		t.Fatalf("auditTLSSecrets sweep 1: %v", err)
	}
	refs, err := a.collectReferencedTLSServices(ctx)
	if err != nil {
		t.Fatalf("collectReferencedTLSServices: %v", err)
	}
	if len(refs["apps/demo-api"]) != 1 || refs["apps/demo-api"][0] != 443 {
		t.Fatalf("apps/demo-api ref ports = %v, want [443]", refs["apps/demo-api"])
	}
	apiListCount := 0
	for _, act := range dyn.Actions() {
		if act.GetVerb() == "list" && act.GetResource().Resource == "apiservices" {
			apiListCount++
		}
	}
	if apiListCount != 1 {
		t.Fatalf("apiservices list calls = %d, want 1 (reused from auditWebhookCABundles)", apiListCount)
	}

	// Sweep 2: unchanged (UID, RV) secret must issue 0 Secrets().Get calls during auditTLSSecrets.
	cs.ClearActions()
	a.beginLiveRun()
	if err := a.auditTLSSecrets(ctx); err != nil {
		t.Fatalf("auditTLSSecrets sweep 2: %v", err)
	}
	secretGets := 0
	for _, act := range cs.Actions() {
		if act.GetVerb() == "get" && act.GetResource().Resource == "secrets" {
			secretGets++
		}
	}
	if secretGets != 0 {
		t.Fatalf("auditTLSSecrets sweep 2 issued %d Secrets().Get calls for cached unchanged Secret, want 0", secretGets)
	}
}

func TestL11DistinctLiveDriftEventNamesPerSecretAndCancelledContext(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	cs := fake.NewSimpleClientset()
	a := &certDriftAuditor{cs: cs, queue: "cert-drift-auditor"}

	for _, secName := range []string{"sec-alpha", "sec-beta"} {
		target := &liveProbeTarget{
			svc: corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "multi-svc", UID: "svc-uid"}},
			secret: tlsSecretMeta{
				name:      secName,
				serialHex: "1111",
				notAfter:  now.Add(10 * 24 * time.Hour),
			},
			servedCert: &x509.Certificate{NotAfter: now.Add(24 * time.Hour)},
		}
		a.emitLiveDriftEvent(ctx, target, "2222", now)
	}
	evs, err := cs.EventsV1().Events("apps").List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 2 {
		t.Fatalf("events = %d, want 2 distinct events for different secrets on same Service", len(evs.Items))
	}

	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	called := false
	runProbePool(cancelCtx, func(_ context.Context, _, _ string) (*x509.Certificate, error) {
		called = true
		return nil, nil
	}, []liveProbeTarget{{ip: "10.0.0.1", port: 443}})
	if called {
		t.Fatal("runProbePool must not invoke prober after ctx cancellation")
	}
}

func TestH15H16M32AndWave21CertDriftFixes(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	t.Run("H15_transient_secret_get_error_preserves_cache_and_metric", func(t *testing.T) {
		defer metrics.TLSSecretDaysToExpiry.Reset()
		metrics.TLSSecretDaysToExpiry.Reset()
		sec := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web-tls", UID: "uid-1", ResourceVersion: "1"},
			Type:       corev1.SecretTypeTLS,
			Data:       map[string][]byte{"tls.crt": makeCertPEM(t, now.Add(5*24*time.Hour))},
		}
		cs := fake.NewSimpleClientset(sec)
		a := newCertDriftAuditor(cs, cdaDyn(), now)
		if err := a.auditTLSSecrets(ctx); err != nil {
			t.Fatalf("sweep 1: %v", err)
		}
		// Bump RV so sweep 2 attempts Secrets.Get and fails transiently.
		sec2 := sec.DeepCopy()
		sec2.ResourceVersion = "2"
		cs2 := fake.NewSimpleClientset(sec2)
		cs2.PrependReactor("get", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("apiserver timeout")
		})
		a.cs = cs2
		a.beginLiveRun()
		if err := a.auditTLSSecrets(ctx); err != nil {
			t.Fatalf("sweep 2: %v", err)
		}
		if got := promtestutil.ToFloat64(metrics.TLSSecretDaysToExpiry.WithLabelValues("apps", "web-tls")); got < 4.9 || got > 5.1 {
			t.Fatalf("TLSSecretDaysToExpiry dropped on transient Get error: got %v", got)
		}
		if _, ok := a.tlsMetaCache[secretMetricKey{namespace: "apps", name: "web-tls"}]; !ok {
			t.Fatal("tlsMetaCache evicted previous metadata on transient Get error")
		}
	})

	t.Run("H16_live_probe_error_preserves_drift_streak", func(t *testing.T) {
		defer metrics.TLSLiveSocketDrift.Reset()
		metrics.TLSLiveSocketDrift.Reset()
		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "api"},
			Spec: corev1.ServiceSpec{
				Selector: map[string]string{"app": "api"},
				Ports:    []corev1.ServicePort{{Name: "https", Port: 443, TargetPort: intstr.FromInt32(8443)}},
			},
		}
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "api-0", Labels: map[string]string{"app": "api"}},
			Spec: corev1.PodSpec{
				Volumes: []corev1.Volume{{Name: "tls", VolumeSource: corev1.VolumeSource{
					Secret: &corev1.SecretVolumeSource{SecretName: "api-tls"},
				}}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.0.0.10", Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}},
		}
		sec := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "api-tls"},
			Type:       corev1.SecretTypeTLS,
			Data:       map[string][]byte{"tls.crt": makeCertPEM(t, now.Add(20*24*time.Hour))},
		}
		a := newCertDriftAuditor(fake.NewSimpleClientset(svc, pod, sec), cdaDyn(), now)
		a.now = shared.NewClock(func() time.Time { return now })
		blk, _ := pem.Decode(makeCertPEM(t, now.Add(2*24*time.Hour)))
		driftedCert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		a.prober = func(context.Context, string, string) (*x509.Certificate, error) { return driftedCert, nil }
		a.beginLiveRun()
		_ = a.auditTLSSecrets(ctx)
		if err := a.auditLiveSockets(ctx); err != nil {
			t.Fatalf("sweep 1: %v", err)
		}
		key := "apps/api/api-tls"
		if a.liveDriftStreak.Count(key) != 1 {
			t.Fatalf("streak after sweep 1 = %d, want 1", a.liveDriftStreak.Count(key))
		}
		// Transient probe timeout must preserve streak=1 rather than resetting it.
		a.prober = func(context.Context, string, string) (*x509.Certificate, error) {
			return nil, errors.New("dial timeout")
		}
		a.beginLiveRun()
		_ = a.auditTLSSecrets(ctx)
		if err := a.auditLiveSockets(ctx); err != nil {
			t.Fatalf("sweep 2: %v", err)
		}
		if a.liveDriftStreak.Count(key) != 1 {
			t.Fatalf("streak reset on transient probeErr: got %d, want 1", a.liveDriftStreak.Count(key))
		}
	})

	t.Run("M32_shared_service_probes_443_default_and_secondary_ports", func(t *testing.T) {
		svc := corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "shared"},
			Spec: corev1.ServiceSpec{
				Selector: map[string]string{"app": "shared"},
				Ports: []corev1.ServicePort{
					{Name: "https-metrics", Port: 8443, TargetPort: intstr.FromInt32(8443)},
					{Name: "webhook", Port: 443, TargetPort: intstr.FromInt32(9443)},
				},
			},
		}
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "shared-0", Labels: map[string]string{"app": "shared"}},
			Spec: corev1.PodSpec{
				Volumes: []corev1.Volume{{Name: "tls", VolumeSource: corev1.VolumeSource{
					Secret: &corev1.SecretVolumeSource{SecretName: "shared-tls"},
				}}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.0.0.20", Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}},
		}
		secrets := map[secretMetricKey]tlsSecretMeta{{namespace: "apps", name: "shared-tls"}: {name: "shared-tls", dnsName: "shared.apps.svc"}}
		targets := buildProbeTargets(&svc, map[string][]int32{"apps/shared": {443, 8443}}, secrets,
			map[string]*corev1.Pod{"apps/shared-0": pod}, map[string][]*corev1.Pod{"apps": {pod}},
			map[string][]endpointAddr{"apps/shared": {{podName: "shared-0", ip: "10.0.0.20"}}})
		if len(targets) != 2 || targets[0].port != 9443 || targets[1].port != 8443 {
			t.Fatalf("targets ports = %v, want [9443, 8443]", targets)
		}
	})

	t.Run("Wave21_replicated_source_secret_memoized_per_sweep", func(t *testing.T) {
		src := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "platform", Name: "wildcard-tls", ResourceVersion: "9"},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{"tls.crt": makeCertPEM(t, now.Add(30*24*time.Hour))},
		}
		dst1 := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns1", Name: "wildcard-tls", Annotations: map[string]string{
				"replicator.v1.mittwald.de/replicated-from":         "platform/wildcard-tls",
				"replicator.v1.mittwald.de/replicated-from-version": "1",
			}},
			Type: corev1.SecretTypeTLS,
			Data: map[string][]byte{"tls.crt": makeCertPEM(t, now.Add(15*24*time.Hour))},
		}
		dst2 := dst1.DeepCopy()
		dst2.Namespace = "ns2"
		cs := fake.NewSimpleClientset(src, dst1, dst2)
		var srcGets int
		cs.PrependReactor("get", "secrets", func(act ktesting.Action) (bool, runtime.Object, error) {
			ga := act.(ktesting.GetAction)
			if ga.GetNamespace() == "platform" && ga.GetName() == "wildcard-tls" {
				srcGets++
			}
			return false, nil, nil
		})
		a := newCertDriftAuditor(cs, cdaDyn(), now)
		if err := a.auditTLSSecrets(ctx); err != nil {
			t.Fatal(err)
		}
		if srcGets != 1 {
			t.Fatalf("source secret Gets = %d, want 1 (memoized across ns1 and ns2)", srcGets)
		}
	})
}

func TestH4MetadataGetLoopsExitOnContextCancelAndPreserveState(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	t.Run("auditTLSSecrets exits immediately on ctx cancel without pruning cache/metric", func(t *testing.T) {
		defer metrics.TLSSecretDaysToExpiry.Reset()
		metrics.TLSSecretDaysToExpiry.Reset()

		sec1 := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "s1", UID: "u1", ResourceVersion: "1"},
			Type:       corev1.SecretTypeTLS,
			Data:       map[string][]byte{"tls.crt": makeCertPEM(t, now.Add(5*24*time.Hour))},
		}
		sec2 := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "s2", UID: "u2", ResourceVersion: "1"},
			Type:       corev1.SecretTypeTLS,
			Data:       map[string][]byte{"tls.crt": makeCertPEM(t, now.Add(5*24*time.Hour))},
		}
		sec3 := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "s3", UID: "u3", ResourceVersion: "1"},
			Type:       corev1.SecretTypeTLS,
			Data:       map[string][]byte{"tls.crt": makeCertPEM(t, now.Add(5*24*time.Hour))},
		}

		cs := fake.NewSimpleClientset(sec1, sec2, sec3)
		metaClient := testutil.NewMetaClient(
			testutil.MetaObj("v1", "Secret", sec1.ObjectMeta),
			testutil.MetaObj("v1", "Secret", sec2.ObjectMeta),
			testutil.MetaObj("v1", "Secret", sec3.ObjectMeta),
		)
		a := newCertDriftAuditor(cs, cdaDyn(), now)
		a.meta = metaClient
		a.queue = "cert-drift-auditor-h4-cancel"

		if err := a.auditTLSSecrets(ctx); err != nil {
			t.Fatalf("warmup sweep: %v", err)
		}

		// Bump RVs on all 3 so sweep 2 enters the Secrets().Get loop, and cancel ctx on the 1st Get.
		for _, s := range []*corev1.Secret{sec1, sec2, sec3} {
			s.ResourceVersion = "2"
			_ = cs.Tracker().Update(corev1.SchemeGroupVersion.WithResource("secrets"), s, "apps")
		}
		a.meta = testutil.NewMetaClient(
			testutil.MetaObj("v1", "Secret", sec1.ObjectMeta),
			testutil.MetaObj("v1", "Secret", sec2.ObjectMeta),
			testutil.MetaObj("v1", "Secret", sec3.ObjectMeta),
		)

		cctx, cancel := context.WithCancel(ctx)
		getCount := 0
		cs.PrependReactor("get", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
			getCount++
			cancel()
			return true, nil, context.Canceled
		})

		beforeErr := testutil.QueueErrorCount(t, a.queue)
		a.beginLiveRun()
		err := a.auditTLSSecrets(cctx)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("auditTLSSecrets err = %v, want context.Canceled", err)
		}
		if getCount != 1 {
			t.Fatalf("metadata Get loop continued after ctx cancel: getCount = %d, want 1", getCount)
		}
		if delta := testutil.QueueErrorCount(t, a.queue) - beforeErr; delta != 0 {
			t.Fatalf("cancelled Get loop incremented IncError by %v, want 0", delta)
		}
		if len(a.tlsMetaCache) != 3 {
			t.Fatalf("tlsMetaCache pruned on cancelled sweep: len=%d, want 3", len(a.tlsMetaCache))
		}
		if v := promtestutil.ToFloat64(metrics.TLSSecretDaysToExpiry.WithLabelValues("apps", "s3")); v < 4.9 || v > 5.1 {
			t.Fatalf("active expiry gauge for unvisited secret dropped on cancel: got %v", v)
		}
	})

	t.Run("collectTLSSecretMeta exits immediately on ctx cancel without pruning cache", func(t *testing.T) {
		sec1 := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "m1", UID: "mu1", ResourceVersion: "1"},
			Type:       corev1.SecretTypeTLS,
			Data:       map[string][]byte{"tls.crt": makeCertPEM(t, now.Add(5*24*time.Hour))},
		}
		sec2 := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "m2", UID: "mu2", ResourceVersion: "1"},
			Type:       corev1.SecretTypeTLS,
			Data:       map[string][]byte{"tls.crt": makeCertPEM(t, now.Add(5*24*time.Hour))},
		}
		cs := fake.NewSimpleClientset(sec1, sec2)
		a := newCertDriftAuditor(cs, cdaDyn(), now)
		a.meta = testutil.NewMetaClient(
			testutil.MetaObj("v1", "Secret", sec1.ObjectMeta),
			testutil.MetaObj("v1", "Secret", sec2.ObjectMeta),
		)
		a.queue = "cert-drift-auditor-h4-collect"
		if _, err := a.collectTLSSecretMeta(ctx); err != nil {
			t.Fatalf("warmup collect: %v", err)
		}

		for _, s := range []*corev1.Secret{sec1, sec2} {
			s.ResourceVersion = "2"
			_ = cs.Tracker().Update(corev1.SchemeGroupVersion.WithResource("secrets"), s, "apps")
		}
		a.meta = testutil.NewMetaClient(
			testutil.MetaObj("v1", "Secret", sec1.ObjectMeta),
			testutil.MetaObj("v1", "Secret", sec2.ObjectMeta),
		)
		cctx, cancel := context.WithCancel(ctx)
		getCount := 0
		cs.PrependReactor("get", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
			getCount++
			cancel()
			return true, nil, context.Canceled
		})
		beforeErr := testutil.QueueErrorCount(t, a.queue)
		_, err := a.collectTLSSecretMeta(cctx)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("collectTLSSecretMeta err = %v, want context.Canceled", err)
		}
		if getCount != 1 {
			t.Fatalf("collectTLSSecretMeta continued after ctx cancel: getCount = %d, want 1", getCount)
		}
		if delta := testutil.QueueErrorCount(t, a.queue) - beforeErr; delta != 0 {
			t.Fatalf("cancelled collectTLSSecretMeta incremented IncError by %v, want 0", delta)
		}
		if len(a.tlsMetaCache) != 2 {
			t.Fatalf("tlsMetaCache pruned on cancelled collectTLSSecretMeta: len=%d, want 2", len(a.tlsMetaCache))
		}
	})

	t.Run("transient Get error in metadata mode preserves replicate-to target alerts and expiry gauge", func(t *testing.T) {
		defer metrics.TLSSecretDaysToExpiry.Reset()
		defer metrics.ReplicatedSecretDrift.Reset()
		metrics.TLSSecretDaysToExpiry.Reset()
		metrics.ReplicatedSecretDrift.Reset()

		src := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "platform", Name: "wild-tls", UID: "u-wild", ResourceVersion: "1",
				Annotations: map[string]string{replicateToAnno: "missing-ns"},
			},
			Type: corev1.SecretTypeTLS,
			Data: map[string][]byte{"tls.crt": makeCertPEM(t, now.Add(4*24*time.Hour))},
		}
		nsPlatform := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "platform"}, Status: corev1.NamespaceStatus{Phase: corev1.NamespaceActive}}
		nsMissing := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "missing-ns"}, Status: corev1.NamespaceStatus{Phase: corev1.NamespaceActive}}

		cs := fake.NewSimpleClientset(src, nsPlatform, nsMissing)
		a := newCertDriftAuditor(cs, cdaDyn(), now)
		a.meta = testutil.NewMetaClient(testutil.MetaObj("v1", "Secret", src.ObjectMeta))
		a.queue = "cert-drift-auditor-h4-transient"

		// Warm 2 scans so missing replicate-to alert and expiry alert both fire.
		for range 2 {
			if err := a.auditTLSSecrets(ctx); err != nil {
				t.Fatalf("warmup: %v", err)
			}
		}
		if v := driftGauge("missing-ns", "wild-tls", "platform/wild-tls"); v != 1 {
			t.Fatalf("precondition missing-target drift = %v, want 1", v)
		}

		// Bump RV so sweep 3 triggers Get, and fail Get with transient 503.
		src.ResourceVersion = "2"
		_ = cs.Tracker().Update(corev1.SchemeGroupVersion.WithResource("secrets"), src, "platform")
		a.meta = testutil.NewMetaClient(testutil.MetaObj("v1", "Secret", src.ObjectMeta))
		cs.PrependReactor("get", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("apiserver 503")
		})
		if err := a.auditTLSSecrets(ctx); err != nil {
			t.Fatalf("transient Get sweep: %v", err)
		}
		if v := promtestutil.ToFloat64(metrics.TLSSecretDaysToExpiry.WithLabelValues("platform", "wild-tls")); v < 3.9 || v > 4.1 {
			t.Fatalf("expiry gauge dropped on transient Get error: %v", v)
		}
		if v := driftGauge("missing-ns", "wild-tls", "platform/wild-tls"); v != 1 {
			t.Fatalf("missing replicate-to alert dropped on transient Get error: %v", v)
		}
	})

	t.Run("H4 transient Get error in metadata mode preserves replicate-to without cache hit and replicated destination drift", func(t *testing.T) {
		defer metrics.TLSSecretDaysToExpiry.Reset()
		defer metrics.ReplicatedSecretDrift.Reset()
		metrics.TLSSecretDaysToExpiry.Reset()
		metrics.ReplicatedSecretDrift.Reset()

		// 1) Invalid-cert source with replicate-to (never populates valid tlsMetaCache)
		// plus 2) authorized source + drifted replicated destination.
		invalidSrc := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "platform", Name: "bad-pem", UID: "u-bad", ResourceVersion: "1",
				Annotations: map[string]string{replicateToAnno: "missing-ns"},
			},
			Type: corev1.SecretTypeTLS,
			Data: map[string][]byte{"tls.crt": []byte("not-a-pem")},
		}
		goodSrc := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "platform", Name: "good-src", UID: "u-good", ResourceVersion: "1",
				Annotations: map[string]string{replicateToAnno: "apps"},
			},
			Type: corev1.SecretTypeTLS,
			Data: map[string][]byte{"tls.crt": makeCertPEM(t, now.Add(30*24*time.Hour))},
		}
		destCopy := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "apps", Name: "good-copy", UID: "u-copy", ResourceVersion: "1",
				Annotations: map[string]string{replicatedFromAnno: "platform/good-src"},
			},
			Type: corev1.SecretTypeTLS,
			Data: map[string][]byte{"tls.crt": makeCertPEM(t, now.Add(5*24*time.Hour))},
		}
		nsPlatform := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "platform"}, Status: corev1.NamespaceStatus{Phase: corev1.NamespaceActive}}
		nsMissing := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "missing-ns"}, Status: corev1.NamespaceStatus{Phase: corev1.NamespaceActive}}
		nsApps := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps"}, Status: corev1.NamespaceStatus{Phase: corev1.NamespaceActive}}

		cs := fake.NewSimpleClientset(invalidSrc, goodSrc, destCopy, nsPlatform, nsMissing, nsApps)
		a := newCertDriftAuditor(cs, cdaDyn(), now)
		a.meta = testutil.NewMetaClient(
			testutil.MetaObj("v1", "Secret", invalidSrc.ObjectMeta),
			testutil.MetaObj("v1", "Secret", goodSrc.ObjectMeta),
			testutil.MetaObj("v1", "Secret", destCopy.ObjectMeta),
		)
		a.queue = "cert-drift-auditor-h4-dest"

		for range 2 {
			if err := a.auditTLSSecrets(ctx); err != nil {
				t.Fatalf("warmup: %v", err)
			}
		}
		if v := driftGauge("missing-ns", "bad-pem", "platform/bad-pem"); v != 1 {
			t.Fatalf("precondition bad-pem missing-target drift = %v, want 1", v)
		}
		if v := driftGauge("apps", "good-copy", "platform/good-src"); v != 1 {
			t.Fatalf("precondition good-copy drift = %v, want 1", v)
		}

		// Bump RVs and fail Secrets.Get for both invalidSrc (no valid tlsMetaCache entry)
		// and destCopy (replicated destination).
		invalidSrc.ResourceVersion = "2"
		destCopy.ResourceVersion = "2"
		_ = cs.Tracker().Update(corev1.SchemeGroupVersion.WithResource("secrets"), invalidSrc, "platform")
		_ = cs.Tracker().Update(corev1.SchemeGroupVersion.WithResource("secrets"), destCopy, "apps")
		a.meta = testutil.NewMetaClient(
			testutil.MetaObj("v1", "Secret", invalidSrc.ObjectMeta),
			testutil.MetaObj("v1", "Secret", goodSrc.ObjectMeta),
			testutil.MetaObj("v1", "Secret", destCopy.ObjectMeta),
		)
		cs.PrependReactor("get", "secrets", func(act ktesting.Action) (bool, runtime.Object, error) {
			ga := act.(ktesting.GetAction)
			if (ga.GetNamespace() == "platform" && ga.GetName() == "bad-pem") ||
				(ga.GetNamespace() == "apps" && ga.GetName() == "good-copy") {
				return true, nil, errors.New("apiserver 503")
			}
			return false, nil, nil
		})
		if err := a.auditTLSSecrets(ctx); err != nil {
			t.Fatalf("transient Get sweep: %v", err)
		}
		if v := driftGauge("missing-ns", "bad-pem", "platform/bad-pem"); v != 1 {
			t.Fatalf("H4: replicate-to alert dropped on transient Get without valid tlsMetaCache: %v", v)
		}
		if v := driftGauge("apps", "good-copy", "platform/good-src"); v != 1 {
			t.Fatalf("H4: replicated destination drift dropped on transient Get error: %v", v)
		}
		k := replicationMetricKey{namespace: "apps", name: "good-copy", source: "platform/good-src"}
		if streak := a.replicationMismatch.Count(replStreakKey(k)); streak != 2 {
			t.Fatalf("H4: replicated destination streak = %d, want 2 preserved", streak)
		}
	})
}

func TestCertDriftWarmupAndDigestCache(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	defer metrics.TLSSecretDaysToExpiry.Reset()
	defer metrics.ReplicatedSecretDrift.Reset()
	metrics.TLSSecretDaysToExpiry.Reset()
	metrics.ReplicatedSecretDrift.Reset()

	certA := makeCertPEM(t, now.Add(60*24*time.Hour))
	certB := makeCertPEM(t, now.Add(5*24*time.Hour))

	src := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "platform", Name: "src-tls", UID: "u-src", ResourceVersion: "1",
			Annotations: map[string]string{replicateToAnno: "apps"},
		},
		Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{"tls.crt": certA},
	}
	dest := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "dest-tls", UID: "u-dest", ResourceVersion: "1",
			Annotations: map[string]string{replicatedFromAnno: "platform/src-tls"},
		},
		Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{"tls.crt": certA},
	}
	nsPlatform := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "platform"}, Status: corev1.NamespaceStatus{Phase: corev1.NamespaceActive}}
	nsApps := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "apps"}, Status: corev1.NamespaceStatus{Phase: corev1.NamespaceActive}}

	cs := fake.NewSimpleClientset(src, dest, nsPlatform, nsApps)
	var destGets, srcGets, secretLists int
	cs.PrependReactor("list", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
		secretLists++
		return false, nil, nil
	})
	cs.PrependReactor("get", "secrets", func(act ktesting.Action) (bool, runtime.Object, error) {
		ga := act.(ktesting.GetAction)
		switch ga.GetNamespace() + "/" + ga.GetName() {
		case "apps/dest-tls":
			destGets++
		case "platform/src-tls":
			srcGets++
		}
		return false, nil, nil
	})

	a := newCertDriftAuditor(cs, cdaDyn(), now)
	a.meta = testutil.NewMetaClient(
		testutil.MetaObj("v1", "Secret", src.ObjectMeta),
		testutil.MetaObj("v1", "Secret", dest.ObjectMeta),
	)

	// Sweep 1: cold warmup via single streamed ListEach -> 1 List, 0 dest Gets, 1 src Get.
	if err := a.auditTLSSecrets(ctx); err != nil {
		t.Fatalf("sweep 1: %v", err)
	}
	if secretLists != 1 {
		t.Fatalf("cold warmup secretLists = %d, want 1", secretLists)
	}
	if destGets != 0 {
		t.Fatalf("cold warmup destGets = %d, want 0", destGets)
	}
	if srcGets != 1 {
		t.Fatalf("cold warmup srcGets = %d, want 1", srcGets)
	}

	// Sweep 2: warm metadata path, unchanged (UID, RV) -> 0 dest Gets even for replicated secret!
	secretLists, destGets, srcGets = 0, 0, 0
	if err := a.auditTLSSecrets(ctx); err != nil {
		t.Fatalf("sweep 2: %v", err)
	}
	if secretLists != 0 {
		t.Fatalf("warm sweep secretLists on core CS = %d, want 0", secretLists)
	}
	if destGets != 0 {
		t.Fatalf("warm replicated secret destGets = %d, want 0 (SHA-256 cached by UID+RV)", destGets)
	}
	if srcGets != 1 {
		t.Fatalf("warm srcGets = %d, want 1", srcGets)
	}

	// Sweep 3 & 4: mutate dest tls.crt and bump RV -> cache invalidates, fetches new digest, detects drift!
	dest.Data["tls.crt"] = certB
	dest.ResourceVersion = "2"
	_ = cs.Tracker().Update(corev1.SchemeGroupVersion.WithResource("secrets"), dest, "apps")
	a.meta = testutil.NewMetaClient(
		testutil.MetaObj("v1", "Secret", src.ObjectMeta),
		testutil.MetaObj("v1", "Secret", dest.ObjectMeta),
	)
	destGets = 0
	if err := a.auditTLSSecrets(ctx); err != nil {
		t.Fatalf("sweep 3: %v", err)
	}
	if destGets != 1 {
		t.Fatalf("RV-bumped replicated secret destGets = %d, want 1", destGets)
	}
	destGets = 0
	if err := a.auditTLSSecrets(ctx); err != nil {
		t.Fatalf("sweep 4: %v", err)
	}
	if destGets != 0 {
		t.Fatalf("post-update warm destGets = %d, want 0", destGets)
	}
	if v := promtestutil.ToFloat64(metrics.ReplicatedSecretDrift.WithLabelValues("apps", "dest-tls", "platform/src-tls")); v != 1 {
		t.Fatalf("replicated drift gauge after RV-bumped mismatch = %v, want 1", v)
	}
}
