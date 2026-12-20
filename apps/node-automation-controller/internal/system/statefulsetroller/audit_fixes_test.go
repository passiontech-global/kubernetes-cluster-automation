package statefulsetroller

import (
	json "encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestH34AndL15StatefulSetSelfHealAndDragonflyExportedPod(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	t.Run("parent_sts_self_heal_audit_suppresses_child_pod_eviction", func(t *testing.T) {
		sts := srSTS("apps", "db", true)
		sts.Annotations[kube.AnnoSelfHeal] = "audit"
		sts.Spec.Replicas = ptr.To(int32(2))
		sts.Status.Replicas = 2
		sts.Status.ReadyReplicas = 2

		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "apps",
				Name:      "db-1",
				UID:       "uid-db-1",
				Labels:    map[string]string{"app": "db"},
				OwnerReferences: []metav1.OwnerReference{{
					Kind:       "StatefulSet",
					Name:       "db",
					Controller: ptr.To(true),
				}},
			},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				Conditions: []corev1.PodCondition{{
					Type:   corev1.PodReady,
					Status: corev1.ConditionTrue,
				}},
			},
		}
		cs := fake.NewSimpleClientset(sts, pod)
		testutil.EmulateEviction(cs)
		r := &statefulSetOnDeleteRoller{
			cs:    cs,
			dyn:   testutil.NewDynamicClient(),
			queue: "statefulset-ondelete-roller",
			now:   func() time.Time { return now },
		}
		rolled, err := r.rollOne(t.Context(), sts, now, logr.Discard())
		if err != nil {
			t.Fatalf("rollOne: %v", err)
		}
		if rolled {
			t.Fatal("rollOne must return false when STS has self-heal=audit")
		}
		if !testutil.PodExists(t, cs, "apps", "db-1") {
			t.Fatal("child STS pod evicted despite parent STS self-heal=audit")
		}
	})

	t.Run("dragonfly_sync_gate_honors_exported_pod_label", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_ = json.MarshalWrite(w, map[string]any{
				"status": "success",
				"data": map[string]any{
					"resultType": "vector",
					"result": []any{map[string]any{
						"metric": map[string]string{"exported_pod": "df-1"},
						"value":  []any{float64(now.Unix()), "0"},
					}},
				},
			})
		}))
		defer srv.Close()

		sts := &appsv1.StatefulSet{
			ObjectMeta: metav1.ObjectMeta{Namespace: "cache", Name: "df"},
			Spec: appsv1.StatefulSetSpec{
				Template: corev1.PodTemplateSpec{
					Spec: corev1.PodSpec{
						Containers: []corev1.Container{{Name: "dragonfly"}},
					},
				},
			},
		}
		r := &statefulSetOnDeleteRoller{
			prom: dragonflyPromSeam{
				ok:       true,
				endpoint: srv.URL + "/api/v1/query",
				client:   promq.Client{HTTP: srv.Client(), Timeout: 2 * time.Second},
			},
		}
		pods := []*corev1.Pod{{ObjectMeta: metav1.ObjectMeta{Namespace: "cache", Name: "df-1"}}}
		if r.dragonflyReplicasSynced(t.Context(), logr.Discard(), sts, pods) {
			t.Fatal("dragonflyReplicasSynced returned true despite exported_pod=df-1 having master_link_status=0")
		}
	})
}
