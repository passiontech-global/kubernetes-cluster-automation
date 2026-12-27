package sprawl

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func TestConfigFanoutStampedeAuditSizeAndRVChurn(t *testing.T) {
	configFanoutAmplificationRiskGauge.Reset()
	t.Cleanup(configFanoutAmplificationRiskGauge.Reset)

	base := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)

	// Mutable 3MiB ConfigMap mounted on 20 nodes -> 60MiB > 50MiB (size_fanout).
	bigMutableCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       "apps",
			Name:            "big-mutable",
			UID:             types.UID("cm-uid-1"),
			ResourceVersion: "1",
		},
		Data: map[string]string{"blob": strings.Repeat("x", 3*1024*1024)},
	}
	// Immutable 3MiB ConfigMap mounted on 20 nodes -> MUST NOT fire.
	bigImmutableCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       "apps",
			Name:            "big-immutable",
			UID:             types.UID("cm-uid-2"),
			ResourceVersion: "1",
		},
		Immutable: ptr.To(true),
		Data:      map[string]string{"blob": strings.Repeat("x", 3*1024*1024)},
	}
	// Small mutable Secret mounted on 20 nodes that churns RV >= 5 times in 1h.
	churnSec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       "apps",
			Name:            "churn-secret",
			UID:             types.UID("sec-uid-1"),
			ResourceVersion: "10",
		},
		Data: map[string][]byte{"k": []byte("v")},
	}

	objs := []runtime.Object{bigMutableCM, bigImmutableCM, churnSec}
	for i := range 20 {
		objs = append(objs, &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "apps",
				Name:      fmt.Sprintf("worker-%02d", i),
			},
			Spec: corev1.PodSpec{
				NodeName: fmt.Sprintf("node-%02d", i),
				Volumes: []corev1.Volume{
					{Name: "cm1", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: "big-mutable"}}}},
					{Name: "cm2", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: "big-immutable"}}}},
					{Name: "sec", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "churn-secret"}}},
				},
				Containers: []corev1.Container{{Name: "app", Image: "busybox"}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		})
	}

	cs := fake.NewSimpleClientset(objs...)
	d := probetest.NewDeps(cs, sprawlDyn())
	chk := NewConfigFanoutStampedeAudit(d)

	if tier := probefw.ResolveShedTier(CheckNameConfigFanoutStampedeAudit, chk); tier != probefw.Tier2Posture {
		t.Fatalf("ShedTier = %v, want Tier2Posture", tier)
	}

	probetest.FreezeNow(d, base)
	res1 := probetest.Drive(t, context.Background(), d, chk)
	if res1.Pass {
		t.Fatal("expected FAIL for mutable >50MiB ConfigMap fanout")
	}
	if got := testutil.ToFloat64(configFanoutAmplificationRiskGauge.WithLabelValues("ConfigMap", "apps", "big-mutable", configFanoutReasonSize)); got != 1 {
		t.Fatalf("expected size_fanout gauge=1 for big-mutable, got %v", got)
	}
	if m := probetest.FindMetric(t, "node_automation_config_fanout_amplification_risk", map[string]string{
		"kind": "ConfigMap", "namespace": "apps", "name": "big-immutable",
	}); m != nil {
		t.Fatalf("immutable ConfigMap must not be flagged, got %v", m)
	}

	// Churn churn-secret RV 5 times inside 1h across 20 nodes -> triggers rv_churn.
	for i := 1; i <= 5; i++ {
		s, _ := cs.CoreV1().Secrets("apps").Get(context.Background(), "churn-secret", metav1.GetOptions{})
		s.ResourceVersion = fmt.Sprintf("%d", 10+i)
		_, _ = cs.CoreV1().Secrets("apps").Update(context.Background(), s, metav1.UpdateOptions{})
		probetest.FreezeNow(d, base.Add(time.Duration(i*5)*time.Minute))
		_ = probetest.Drive(t, context.Background(), d, chk)
	}
	if got := testutil.ToFloat64(configFanoutAmplificationRiskGauge.WithLabelValues("Secret", "apps", "churn-secret", configFanoutReasonChurn)); got != 1 {
		t.Fatalf("expected rv_churn gauge=1 after 5 RV changes/h on 20 nodes, got %v", got)
	}

	evs, err := cs.EventsV1().Events("apps").List(context.Background(), metav1.ListOptions{})
	if err != nil || len(evs.Items) < 2 {
		t.Fatalf("expected ConfigFanoutAmplificationRisk Warning events, got %d (err=%v)", len(evs.Items), err)
	}

	// Single-node Secret must be filtered out before live GetSecret (0 GETs).
	singleNodeSec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "single-node-secret", UID: "sec-single"},
		Data:       map[string][]byte{"k": []byte("secret-value")},
	}
	singlePod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "solo-pod"},
		Spec: corev1.PodSpec{
			NodeName: "node-solo",
			Volumes: []corev1.Volume{{
				Name:         "s",
				VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "single-node-secret"}},
			}},
			Containers: []corev1.Container{{Name: "app", Image: "busybox"}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	csFloor := fake.NewSimpleClientset(singleNodeSec, singlePod)
	secretGets := 0
	csFloor.PrependReactor("get", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
		secretGets++
		return false, nil, nil
	})
	dFloor := probetest.NewDeps(csFloor, sprawlDyn())
	_ = probetest.Drive(t, context.Background(), dFloor, NewConfigFanoutStampedeAudit(dFloor))
	if secretGets != 0 {
		t.Fatalf("single-node Secret triggered %d live GetSecret calls, want 0", secretGets)
	}
}

func TestWorkloadHistorySATokenEnvParsedOnceAtConstruction(t *testing.T) {
	t.Setenv("WORKLOAD_HISTORY_SA_TOKEN_GC_ENABLED", "false")
	d := probetest.NewDeps(fake.NewSimpleClientset(), sprawlDyn())
	chk := NewAPIObjectSprawlReportGCCheck(d)
	// Flipping env after construction must NOT re-enable SA token GC (no hot-reload).
	t.Setenv("WORKLOAD_HISTORY_SA_TOKEN_GC_ENABLED", "true")

	saSec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "apps",
			Name:              "old-sa-token",
			UID:               "sec-uid",
			CreationTimestamp: metav1.NewTime(time.Now().Add(-48 * time.Hour)),
			Annotations:       map[string]string{corev1.ServiceAccountNameKey: "gone-sa"},
		},
		Type: corev1.SecretTypeServiceAccountToken,
	}
	_, _ = d.CS.CoreV1().Secrets("apps").Create(context.Background(), saSec, metav1.CreateOptions{})
	res := probetest.Drive(t, context.Background(), d, chk)
	if !res.Pass {
		t.Fatalf("expected SA token GC to remain disabled from construction env, got %+v", res)
	}
}

func TestOpenAPIV3UnavailableErrRequiresTyped403Or404(t *testing.T) {
	if isOpenAPIV3UnavailableErr(errors.New("dial tcp 10.0.0.1:4040: connection refused")) {
		t.Fatal("port 4040 error must not be classified as HTTP 404")
	}
	if isOpenAPIV3UnavailableErr(errors.New("request took 403ms before timeout")) {
		t.Fatal("403ms latency error must not be classified as HTTP 403")
	}
	if !isOpenAPIV3UnavailableErr(apierrors.NewForbidden(schema.GroupResource{Resource: "openapi"}, "", nil)) {
		t.Fatal("typed 403 Forbidden must be classified as unavailable")
	}
	if !isOpenAPIV3UnavailableErr(apierrors.NewNotFound(schema.GroupResource{Resource: "openapi"}, "")) {
		t.Fatal("typed 404 NotFound must be classified as unavailable")
	}
}

func TestSprawl403OnSecretsDoesNotAbortNodeAudit(t *testing.T) {
	nodeObjectSizeGauge.Reset()
	t.Cleanup(nodeObjectSizeGauge.Reset)

	node := makeLargeNode("w-small", 2, 1, 0)
	cs := fake.NewSimpleClientset(&node)
	cs.PrependReactor("list", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "", nil)
	})
	d := probetest.NewDeps(cs, sprawlDyn())
	chk := NewAPIObjectSprawlReportGCCheck(d)
	res := probetest.Drive(t, context.Background(), d, chk)
	if res.Infra != nil {
		t.Fatalf("403 on secrets list must not abort sprawl check with InfraErr, got %+v", res)
	}
	if m := probetest.FindMetric(t, "node_automation_node_object_size_bytes", map[string]string{"node": "w-small"}); m == nil {
		t.Fatal("expected node size audit to still execute and publish gauge despite 403 on secrets")
	}
}
