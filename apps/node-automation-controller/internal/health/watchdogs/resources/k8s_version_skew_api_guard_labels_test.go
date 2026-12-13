// k8s_version_skew_api_guard_labels_test.go — unit tests for W17-P2-5
// HeavyCadence pre-upgrade deprecated node label/taint audit in
// k8s-version-skew-api-guard.
package resources

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/version"
	fakediscovery "k8s.io/client-go/discovery/fake"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func resetDeprecatedSelectorGauges(t *testing.T) {
	t.Helper()
	k8sVersionSkewGauge.Reset()
	helmRemovedAPIGauge.Reset()
	deprecatedNodeSelectorGauge.Reset()
	t.Cleanup(func() {
		k8sVersionSkewGauge.Reset()
		helmRemovedAPIGauge.Reset()
		deprecatedNodeSelectorGauge.Reset()
	})
}

func TestDeprecatedNodeSelectorAudit(t *testing.T) {
	resetDeprecatedSelectorGauges(t)
	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	n1 := makeSkewNode("node-1", "v1.33.1", "containerd://1.7.20", "6.8.0")
	n2 := makeSkewNode("node-2", "v1.33.1", "containerd://1.7.20", "6.8.0")
	n3 := makeSkewNode("node-3", "v1.33.1", "containerd://1.7.20", "6.8.0")

	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web", UID: "dep-uid"},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					NodeSelector: map[string]string{
						"node-role.kubernetes.io/master": "",
						"kubernetes.io/os":               "linux", // modern, allowed
					},
					Tolerations: []corev1.Toleration{{
						Key:    "node-role.kubernetes.io/master",
						Effect: corev1.TaintEffectNoSchedule,
					}},
				},
			},
		},
	}
	// Pod owned by web's ReplicaSet must NOT double-report.
	ctrlTrue := true
	depPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps",
			Name:      "web-77d9c-abc",
			UID:       "pod-web-uid",
			OwnerReferences: []metav1.OwnerReference{{
				Kind:       "ReplicaSet",
				Name:       "web-77d9c",
				Controller: &ctrlTrue,
			}},
		},
		Spec:   dep.Spec.Template.Spec,
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	sts := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: "db", Name: "pg", UID: "sts-uid"},
		Spec: appsv1.StatefulSetSpec{
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					Affinity: &corev1.Affinity{
						NodeAffinity: &corev1.NodeAffinity{
							RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{
								NodeSelectorTerms: []corev1.NodeSelectorTerm{{
									MatchExpressions: []corev1.NodeSelectorRequirement{{
										Key:      "failure-domain.beta.kubernetes.io/zone",
										Operator: corev1.NodeSelectorOpIn,
										Values:   []string{"us-east-1a"},
									}},
								}},
							},
						},
						PodAntiAffinity: &corev1.PodAntiAffinity{
							RequiredDuringSchedulingIgnoredDuringExecution: []corev1.PodAffinityTerm{{
								TopologyKey: "failure-domain.beta.kubernetes.io/region",
							}},
						},
					},
				},
			},
		},
	}

	ds := &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: "infra", Name: "agent", UID: "ds-uid"},
		Spec: appsv1.DaemonSetSpec{
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					NodeSelector: map[string]string{
						"beta.kubernetes.io/os":   "linux",
						"beta.kubernetes.io/arch": "amd64",
					},
					TopologySpreadConstraints: []corev1.TopologySpreadConstraint{{
						MaxSkew:           1,
						TopologyKey:       "beta.kubernetes.io/instance-type",
						WhenUnsatisfiable: corev1.DoNotSchedule,
					}},
				},
			},
		},
	}

	cj := &batchv1.CronJob{
		ObjectMeta: metav1.ObjectMeta{Namespace: "batch", Name: "nightly", UID: "cj-uid"},
		Spec: batchv1.CronJobSpec{
			JobTemplate: batchv1.JobTemplateSpec{
				Spec: batchv1.JobSpec{
					Template: corev1.PodTemplateSpec{
						Spec: corev1.PodSpec{
							Affinity: &corev1.Affinity{
								NodeAffinity: &corev1.NodeAffinity{
									PreferredDuringSchedulingIgnoredDuringExecution: []corev1.PreferredSchedulingTerm{{
										Weight: 10,
										Preference: corev1.NodeSelectorTerm{
											MatchExpressions: []corev1.NodeSelectorRequirement{{
												Key:      "failure-domain.beta.kubernetes.io/zone",
												Operator: corev1.NodeSelectorOpIn,
												Values:   []string{"eu-central-1a"},
											}},
										},
									}},
								},
							},
						},
					},
				},
			},
		},
	}

	standalonePod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ops", Name: "debug-shell", UID: types.UID("pod-standalone")},
		Spec: corev1.PodSpec{
			NodeSelector: map[string]string{"beta.kubernetes.io/instance-type": "c5.large"},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	cleanDep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "modern", UID: "clean-uid"},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					NodeSelector: map[string]string{
						"kubernetes.io/os":                 "linux",
						"topology.kubernetes.io/zone":      "us-east-1a",
						"node.kubernetes.io/instance-type": "m6i.large",
					},
				},
			},
		},
	}

	cs := fake.NewSimpleClientset(n1, n2, n3, dep, depPod, sts, ds, cj, standalonePod, cleanDep)
	cs.Discovery().(*fakediscovery.FakeDiscovery).FakedServerVersion = &version.Info{
		Major: "1", Minor: "33", GitVersion: "v1.33.2",
	}

	var depLists atomic.Int32
	cs.PrependReactor("list", "deployments", func(ktesting.Action) (bool, runtime.Object, error) {
		depLists.Add(1)
		return false, nil, nil
	})

	d := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(d, base)
	chk := NewK8sVersionSkewAPIGuardCheck(d)

	// Sweep 1: warm workload snapshots via shared sweepCtx, run audit once.
	sctx1 := probetest.SweepCtx(context.Background(), d)
	if _, err := d.AllDeployments(sctx1); err != nil {
		t.Fatalf("warm AllDeployments: %v", err)
	}
	res1 := chk.Run(sctx1)
	probetest.VerifySweep(sctx1)
	if res1.Pass {
		t.Fatal("expected check FAIL when deprecated node selectors exist")
	}
	// Cached snapshot reuse: warming AllDeployments + check running = 1 deployment LIST total.
	if depLists.Load() != 1 {
		t.Fatalf("expected 0 extra deployment list calls beyond shared sweep snapshot, got %d", depLists.Load())
	}

	checks := []struct {
		ns, kind, name, key string
		want                float64
	}{
		{"apps", "Deployment", "web", "node-role.kubernetes.io/master", 1},
		{"apps", "Pod", "web-77d9c-abc", "node-role.kubernetes.io/master", 0}, // deduped under Deployment
		{"db", "StatefulSet", "pg", "failure-domain.beta.kubernetes.io/zone", 1},
		{"db", "StatefulSet", "pg", "failure-domain.beta.kubernetes.io/region", 1},
		{"infra", "DaemonSet", "agent", "beta.kubernetes.io/os", 1},
		{"infra", "DaemonSet", "agent", "beta.kubernetes.io/arch", 1},
		{"infra", "DaemonSet", "agent", "beta.kubernetes.io/instance-type", 1},
		{"batch", "CronJob", "nightly", "failure-domain.beta.kubernetes.io/zone", 1},
		{"ops", "Pod", "debug-shell", "beta.kubernetes.io/instance-type", 1},
		{"apps", "Deployment", "modern", "kubernetes.io/os", 0},
	}
	for _, tc := range checks {
		got := testutil.ToFloat64(deprecatedNodeSelectorGauge.WithLabelValues(tc.ns, tc.kind, tc.name, tc.key))
		if got != tc.want {
			t.Fatalf("gauge(%s,%s,%s,%s) = %v, want %v", tc.ns, tc.kind, tc.name, tc.key, got, tc.want)
		}
	}

	// Verify Warning Events emitted once per finding.
	appsEvents, err := cs.EventsV1().Events("apps").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list apps events: %v", err)
	}
	if len(appsEvents.Items) != 1 || appsEvents.Items[0].Reason != deprecatedNodeSelectorEventReason {
		t.Fatalf("apps events = %+v, want 1 %s", appsEvents.Items, deprecatedNodeSelectorEventReason)
	}

	// Sweep 2 (+12h, inside 24h event cooldown and past HeavyCadence): gauge stays 1, event stays deduped!
	probetest.FreezeNow(d, base.Add(12*time.Hour))
	res2 := probetest.Drive(t, context.Background(), d, chk)
	if res2.Pass {
		t.Fatal("expected check FAIL on sweep 2")
	}
	appsEvents2, _ := cs.EventsV1().Events("apps").List(context.Background(), metav1.ListOptions{})
	if len(appsEvents2.Items) != 1 {
		t.Fatalf("expected 24h event cooldown to suppress duplicate event, got %d", len(appsEvents2.Items))
	}

	// Sweep 3 (+24h+1m): 24h event cooldown expired -> emits 2nd Warning Event.
	probetest.FreezeNow(d, base.Add(24*time.Hour+time.Minute))
	_ = probetest.Drive(t, context.Background(), d, chk)
	appsEvents3, _ := cs.EventsV1().Events("apps").List(context.Background(), metav1.ListOptions{})
	if len(appsEvents3.Items) != 2 {
		t.Fatalf("expected 2nd event after 24h cooldown, got %d", len(appsEvents3.Items))
	}

	// Sweep 4 (+HeavyScanInterval later after removing deprecated selector on standalone pod): gauge clears to 0.
	if err := cs.CoreV1().Pods("ops").Delete(context.Background(), "debug-shell", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("delete debug-shell: %v", err)
	}
	probetest.FreezeNow(d, base.Add(24*time.Hour+probefw.HeavyScanInterval+2*time.Minute))
	_ = probetest.Drive(t, context.Background(), d, chk)
	if got := testutil.ToFloat64(deprecatedNodeSelectorGauge.WithLabelValues("ops", "Pod", "debug-shell", "beta.kubernetes.io/instance-type")); got != 0 {
		t.Fatalf("expected deleted pod gauge cleared to 0, got %v", got)
	}
}
