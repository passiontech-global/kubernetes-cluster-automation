package postgres

import (
	"errors"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	natestutil "github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func makeCNPGStandbyFixture(now time.Time, opts struct {
	instances     int64
	ready         int64
	curPrimary    string
	tgtPrimary    string
	archivingTrue bool
	backupAge     time.Duration
	withBackup    bool
	podName       string
	podRole       string
	podPendingAge time.Duration
	nodeExists    bool
	nodeOutOfSvc  bool
	clusterAnnos  map[string]string
	podAnnos      map[string]string
	maintenance   bool
}) (*unstructured.Unstructured, *unstructured.Unstructured, *corev1.Pod, *corev1.PersistentVolumeClaim, *corev1.PersistentVolume, *corev1.Node) {
	cr := cnpgClusterHealth("db", "pg-main", "Healthy", 2*time.Hour, opts.instances, opts.ready)
	_ = unstructured.SetNestedField(cr.Object, opts.curPrimary, "status", "currentPrimary")
	_ = unstructured.SetNestedField(cr.Object, opts.tgtPrimary, "status", "targetPrimary")
	if opts.archivingTrue {
		_ = unstructured.SetNestedSlice(cr.Object, []any{
			map[string]any{"type": "ContinuousArchiving", "status": "True"},
		}, "status", "conditions")
	}
	if opts.clusterAnnos != nil {
		cr.SetAnnotations(opts.clusterAnnos)
	}

	var b *unstructured.Unstructured
	if opts.withBackup {
		b = natestutil.Unstructured(k8smeta.GVRCNPGBackup.GroupVersion().WithKind("Backup"), "db", "pg-bkp-1", map[string]any{
			"spec": map[string]any{"cluster": map[string]any{"name": "pg-main"}},
			"status": map[string]any{
				"phase":     "completed",
				"stoppedAt": now.Add(-opts.backupAge).UTC().Format(time.RFC3339),
			},
		})
	}

	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "db", Name: opts.podName, UID: types.UID("pod-" + opts.podName),
			CreationTimestamp: metav1.NewTime(now.Add(-opts.podPendingAge)),
			Labels: map[string]string{
				"cnpg.io/cluster":      "pg-main",
				"cnpg.io/instanceName": opts.podName,
			},
			Annotations: opts.podAnnos,
		},
		Spec: corev1.PodSpec{
			Volumes: []corev1.Volume{{
				Name: "pgdata",
				VolumeSource: corev1.VolumeSource{
					PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{
						ClaimName: opts.podName + "-data",
					},
				},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodPending},
	}
	if opts.podRole != "" {
		pod.Labels["cnpg.io/instanceRole"] = opts.podRole
	}

	pvc := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "db", Name: opts.podName + "-data", UID: types.UID("pvc-" + opts.podName),
		},
		Spec: corev1.PersistentVolumeClaimSpec{VolumeName: "pv-" + opts.podName},
		Status: corev1.PersistentVolumeClaimStatus{
			Phase: corev1.ClaimBound,
		},
	}

	pv := &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{Name: "pv-" + opts.podName},
		Spec: corev1.PersistentVolumeSpec{
			NodeAffinity: &corev1.VolumeNodeAffinity{
				Required: &corev1.NodeSelector{
					NodeSelectorTerms: []corev1.NodeSelectorTerm{{
						MatchExpressions: []corev1.NodeSelectorRequirement{{
							Key:      corev1.LabelHostname,
							Operator: corev1.NodeSelectorOpIn,
							Values:   []string{"dead-worker-1"},
						}},
					}},
				},
			},
		},
	}

	var node *corev1.Node
	if opts.nodeExists {
		node = &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "dead-worker-1"},
			Status: corev1.NodeStatus{
				Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			},
		}
		if opts.nodeOutOfSvc {
			node.Spec.Taints = []corev1.Taint{{
				Key:    corev1.TaintNodeOutOfService,
				Effect: corev1.TaintEffectNoExecute,
			}}
		}
	}
	if opts.maintenance && node != nil {
		node.Spec.Unschedulable = true
	}

	return cr, b, pod, pvc, pv, node
}

func TestCNPGStandbyReseed(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	t.Run("reseeds stranded standby PVC+Pod when all strict gates pass", func(t *testing.T) {
		cr, b, pod, pvc, pv, _ := makeCNPGStandbyFixture(now, struct {
			instances     int64
			ready         int64
			curPrimary    string
			tgtPrimary    string
			archivingTrue bool
			backupAge     time.Duration
			withBackup    bool
			podName       string
			podRole       string
			podPendingAge time.Duration
			nodeExists    bool
			nodeOutOfSvc  bool
			clusterAnnos  map[string]string
			podAnnos      map[string]string
			maintenance   bool
		}{
			instances: 2, ready: 1, curPrimary: "pg-main-1", tgtPrimary: "pg-main-1",
			withBackup: true, backupAge: 30 * time.Minute,
			podName: "pg-main-2", podRole: "replica", podPendingAge: 35 * time.Minute,
			nodeExists: false, // missing_node
		})
		// Live primary pod on healthy worker-2.
		liveWorker := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "worker-2"},
			Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
		}
		primaryPod := fencedPod("db", "pg-main", "pg-main-1", "worker-2")

		cs := fake.NewSimpleClientset(pod, primaryPod, pvc, pv, liveWorker)
		dyn := probetest.OpDyn(cr, b)
		p := probetest.NewDeps(cs, dyn)
		chk := NewPostgresWALArchiveGuardCheck(p)
		probetest.FreezeNow(p, now)
		before := testutil.ToFloat64(cnpgStandbyReseedsTotal.WithLabelValues("db", "pg-main"))
		probetest.Drive(t, t.Context(), p, chk)

		if _, err := cs.CoreV1().PersistentVolumeClaims("db").Get(t.Context(), "pg-main-2-data", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("standby PVC should be deleted, got err=%v", err)
		}
		if _, err := cs.CoreV1().Pods("db").Get(t.Context(), "pg-main-2", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("standby Pod should be deleted, got err=%v", err)
		}
		if _, err := cs.CoreV1().Pods("db").Get(t.Context(), "pg-main-1", metav1.GetOptions{}); err != nil {
			t.Fatalf("primary Pod must NEVER be deleted: %v", err)
		}
		if after := testutil.ToFloat64(cnpgStandbyReseedsTotal.WithLabelValues("db", "pg-main")); after != before+1 {
			t.Fatalf("cnpgStandbyReseedsTotal = %v, want %v", after, before+1)
		}
		liveCR, err := dyn.Resource(k8smeta.GVRCNPGCluster).Namespace("db").Get(t.Context(), "pg-main", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if liveCR.GetAnnotations()[kube.AnnoLastCNPGReseed] == "" {
			t.Fatal("expected passiontech.dev/last-cnpg-reseed annotation stamped on Cluster")
		}
	})

	t.Run("fails closed on primary pod, failover in flight, stale backup, live node, cooldown, and dry-run", func(t *testing.T) {
		cases := []struct {
			name string
			mod  func(cr, b *unstructured.Unstructured, pod *corev1.Pod, node *corev1.Node)
		}{
			{
				name: "never touches primary pod",
				mod: func(_ *unstructured.Unstructured, _ *unstructured.Unstructured, pod *corev1.Pod, _ *corev1.Node) {
					pod.Name = "pg-main-1"
					pod.Labels["cnpg.io/instanceName"] = "pg-main-1"
				},
			},
			{
				name: "failover in flight currentPrimary != targetPrimary",
				mod: func(cr *unstructured.Unstructured, _ *unstructured.Unstructured, _ *corev1.Pod, _ *corev1.Node) {
					_ = unstructured.SetNestedField(cr.Object, "pg-main-2", "status", "targetPrimary")
				},
			},
			{
				name: "readyInstances == 0",
				mod: func(cr *unstructured.Unstructured, _ *unstructured.Unstructured, _ *corev1.Pod, _ *corev1.Node) {
					_ = unstructured.SetNestedField(cr.Object, int64(0), "status", "readyInstances")
				},
			},
			{
				name: "instances < 2",
				mod: func(cr *unstructured.Unstructured, _ *unstructured.Unstructured, _ *corev1.Pod, _ *corev1.Node) {
					_ = unstructured.SetNestedField(cr.Object, int64(1), "status", "instances")
				},
			},
			{
				name: "stale backup > 2h without ContinuousArchiving=True",
				mod: func(_ *unstructured.Unstructured, b *unstructured.Unstructured, _ *corev1.Pod, _ *corev1.Node) {
					_ = unstructured.SetNestedField(b.Object, now.Add(-3*time.Hour).UTC().Format(time.RFC3339), "status", "stoppedAt")
				},
			},
			{
				name: "pending < 30m",
				mod: func(_ *unstructured.Unstructured, _ *unstructured.Unstructured, pod *corev1.Pod, _ *corev1.Node) {
					pod.CreationTimestamp = metav1.NewTime(now.Add(-20 * time.Minute))
				},
			},
			{
				name: "node alive (not missing or out-of-service)",
				mod: func(_ *unstructured.Unstructured, _ *unstructured.Unstructured, _ *corev1.Pod, node *corev1.Node) {
					node.Spec.Taints = nil
				},
			},
			{
				name: "inside 2h last-cnpg-reseed cooldown",
				mod: func(cr *unstructured.Unstructured, _ *unstructured.Unstructured, _ *corev1.Pod, _ *corev1.Node) {
					cr.SetAnnotations(map[string]string{
						kube.AnnoLastCNPGReseed: now.Add(-30 * time.Minute).UTC().Format(time.RFC3339),
					})
				},
			},
			{
				name: "self-heal=disabled annotation",
				mod: func(cr *unstructured.Unstructured, _ *unstructured.Unstructured, _ *corev1.Pod, _ *corev1.Node) {
					cr.SetAnnotations(map[string]string{kube.AnnoSelfHeal: "disabled"})
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cr, b, pod, pvc, pv, node := makeCNPGStandbyFixture(now, struct {
					instances     int64
					ready         int64
					curPrimary    string
					tgtPrimary    string
					archivingTrue bool
					backupAge     time.Duration
					withBackup    bool
					podName       string
					podRole       string
					podPendingAge time.Duration
					nodeExists    bool
					nodeOutOfSvc  bool
					clusterAnnos  map[string]string
					podAnnos      map[string]string
					maintenance   bool
				}{
					instances: 2, ready: 1, curPrimary: "pg-main-1", tgtPrimary: "pg-main-1",
					withBackup: true, backupAge: 30 * time.Minute,
					podName: "pg-main-2", podRole: "replica", podPendingAge: 35 * time.Minute,
					nodeExists: true, nodeOutOfSvc: true,
				})
				tc.mod(cr, b, pod, node)
				cs := fake.NewSimpleClientset(pod, pvc, pv, node)
				dyn := probetest.OpDyn(cr, b)
				p := probetest.NewDeps(cs, dyn)
				chk := NewPostgresWALArchiveGuardCheck(p)
				probetest.FreezeNow(p, now)
				probetest.Drive(t, t.Context(), p, chk)

				if _, err := cs.CoreV1().PersistentVolumeClaims("db").Get(t.Context(), pvc.Name, metav1.GetOptions{}); err != nil {
					t.Fatalf("PVC must NOT be deleted for case %q: %v", tc.name, err)
				}
				if _, err := cs.CoreV1().Pods("db").Get(t.Context(), pod.Name, metav1.GetOptions{}); err != nil {
					t.Fatalf("Pod must NOT be deleted for case %q: %v", tc.name, err)
				}
			})
		}
	})

	t.Run("ContinuousArchiving=True satisfies backup gate on out_of_service node and honors dry-run", func(t *testing.T) {
		cr, _, pod, pvc, pv, node := makeCNPGStandbyFixture(now, struct {
			instances     int64
			ready         int64
			curPrimary    string
			tgtPrimary    string
			archivingTrue bool
			backupAge     time.Duration
			withBackup    bool
			podName       string
			podRole       string
			podPendingAge time.Duration
			nodeExists    bool
			nodeOutOfSvc  bool
			clusterAnnos  map[string]string
			podAnnos      map[string]string
			maintenance   bool
		}{
			instances: 2, ready: 1, curPrimary: "pg-main-1", tgtPrimary: "pg-main-1",
			archivingTrue: true,
			podName:       "pg-main-2", podRole: "replica", podPendingAge: 35 * time.Minute,
			nodeExists: true, nodeOutOfSvc: true,
		})
		cs := fake.NewSimpleClientset(pod, pvc, pv, node)
		dyn := probetest.OpDyn(cr)
		p := probetest.NewDeps(cs, dyn)
		chk := NewPostgresWALArchiveGuardCheck(p)
		probetest.FreezeNow(p, now)
		t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })
		heal.ConfigureDryRun(false, map[string]bool{CheckNamePostgresWALArchiveGuard: true})

		sctx := heal.WithModule(probetest.SweepCtx(t.Context(), p), CheckNamePostgresWALArchiveGuard)
		chk.Run(sctx)

		if _, err := cs.CoreV1().PersistentVolumeClaims("db").Get(t.Context(), pvc.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("PVC must not be deleted in dry-run: %v", err)
		}
		if _, err := cs.CoreV1().Pods("db").Get(t.Context(), pod.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("Pod must not be deleted in dry-run: %v", err)
		}
	})

	t.Run("PVC preserved when DeletePod fails (H38b)", func(t *testing.T) {
		cr, b, pod, pvc, pv, node := makeCNPGStandbyFixture(now, struct {
			instances     int64
			ready         int64
			curPrimary    string
			tgtPrimary    string
			archivingTrue bool
			backupAge     time.Duration
			withBackup    bool
			podName       string
			podRole       string
			podPendingAge time.Duration
			nodeExists    bool
			nodeOutOfSvc  bool
			clusterAnnos  map[string]string
			podAnnos      map[string]string
			maintenance   bool
		}{
			instances: 2, ready: 1, curPrimary: "pg-main-1", tgtPrimary: "pg-main-1",
			withBackup: true, backupAge: 30 * time.Minute,
			podName: "pg-main-2", podRole: "replica", podPendingAge: 35 * time.Minute,
			nodeExists: true, nodeOutOfSvc: true,
		})
		cs := fake.NewSimpleClientset(pod, pvc, pv, node)
		cs.PrependReactor("delete", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("pod delete failed")
		})
		dyn := probetest.OpDyn(cr, b)
		p := probetest.NewDeps(cs, dyn)
		chk := NewPostgresWALArchiveGuardCheck(p)
		probetest.FreezeNow(p, now)
		probetest.Drive(t, t.Context(), p, chk)

		if _, err := cs.CoreV1().PersistentVolumeClaims("db").Get(t.Context(), pvc.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("PVC must NOT be deleted when pod deletion fails: %v", err)
		}
	})

	t.Run("stamps cooldown immediately when PVC delete fails after pod delete", func(t *testing.T) {
		cr, b, pod, pvc, pv, node := makeCNPGStandbyFixture(now, struct {
			instances     int64
			ready         int64
			curPrimary    string
			tgtPrimary    string
			archivingTrue bool
			backupAge     time.Duration
			withBackup    bool
			podName       string
			podRole       string
			podPendingAge time.Duration
			nodeExists    bool
			nodeOutOfSvc  bool
			clusterAnnos  map[string]string
			podAnnos      map[string]string
			maintenance   bool
		}{
			instances: 2, ready: 1, curPrimary: "pg-main-1", tgtPrimary: "pg-main-1",
			withBackup: true, backupAge: 30 * time.Minute,
			podName: "pg-main-2", podRole: "replica", podPendingAge: 35 * time.Minute,
			nodeExists: true, nodeOutOfSvc: true,
		})
		cs := fake.NewSimpleClientset(pod, pvc, pv, node)
		failPVC := true
		cs.PrependReactor("delete", "persistentvolumeclaims", func(ktesting.Action) (bool, runtime.Object, error) {
			if failPVC {
				return true, nil, errors.New("pvc delete failed")
			}
			return false, nil, nil
		})
		dyn := probetest.OpDyn(cr, b)
		p := probetest.NewDeps(cs, dyn)
		chk := NewPostgresWALArchiveGuardCheck(p)
		probetest.FreezeNow(p, now)
		probetest.Drive(t, t.Context(), p, chk)

		// Even though PVC delete failed before Cluster annotation patch ran,
		// cooldown key must already be stamped on p.Heals.
		key := "selfheal/postgres-wal-archive-guard/cnpg-reseed/db/pg-main"
		if last, ok := p.Heals.Last(key); !ok || last.IsZero() {
			t.Fatalf("expected immediate cooldown stamp on p.Heals after pod delete, got ok=%v last=%v", ok, last)
		}

		// Recreate standby pod 10m later and clear PVC reactor error: cooldown must block repeat reseed.
		failPVC = false
		newPod := pod.DeepCopy()
		newPod.UID = "pod-2-recreated"
		newPod.CreationTimestamp = metav1.NewTime(now.Add(-25 * time.Minute))
		if _, err := cs.CoreV1().Pods("db").Create(t.Context(), newPod, metav1.CreateOptions{}); err != nil {
			t.Fatalf("recreate standby pod: %v", err)
		}
		probetest.FreezeNow(p, now.Add(10*time.Minute))
		probetest.Drive(t, t.Context(), p, chk)
		if _, err := cs.CoreV1().Pods("db").Get(t.Context(), newPod.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("cooldown must block repeat reseed 10m later after partial delete: %v", err)
		}
	})

	t.Run("stamps cooldown immediately when Cluster patch fails after deletes", func(t *testing.T) {
		cr, b, pod, pvc, pv, node := makeCNPGStandbyFixture(now, struct {
			instances     int64
			ready         int64
			curPrimary    string
			tgtPrimary    string
			archivingTrue bool
			backupAge     time.Duration
			withBackup    bool
			podName       string
			podRole       string
			podPendingAge time.Duration
			nodeExists    bool
			nodeOutOfSvc  bool
			clusterAnnos  map[string]string
			podAnnos      map[string]string
			maintenance   bool
		}{
			instances: 2, ready: 1, curPrimary: "pg-main-1", tgtPrimary: "pg-main-1",
			withBackup: true, backupAge: 30 * time.Minute,
			podName: "pg-main-2", podRole: "replica", podPendingAge: 35 * time.Minute,
			nodeExists: true, nodeOutOfSvc: true,
		})
		cs := fake.NewSimpleClientset(pod, pvc, pv, node)
		dyn := probetest.OpDyn(cr, b)
		dyn.PrependReactor("patch", "clusters", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("cluster patch rejected")
		})
		p := probetest.NewDeps(cs, dyn)
		chk := NewPostgresWALArchiveGuardCheck(p)
		probetest.FreezeNow(p, now)
		probetest.Drive(t, t.Context(), p, chk)

		// Even with Cluster annotation patch failing, pod+PVC deletes happened and cooldown must be stamped.
		newPod := pod.DeepCopy()
		newPod.UID = "pod-2-recreated"
		newPod.CreationTimestamp = metav1.NewTime(now.Add(-25 * time.Minute))
		newPVC := pvc.DeepCopy()
		newPVC.UID = "pvc-2-recreated"
		if _, err := cs.CoreV1().Pods("db").Create(t.Context(), newPod, metav1.CreateOptions{}); err != nil {
			t.Fatalf("recreate pod: %v", err)
		}
		if _, err := cs.CoreV1().PersistentVolumeClaims("db").Create(t.Context(), newPVC, metav1.CreateOptions{}); err != nil {
			t.Fatalf("recreate pvc: %v", err)
		}
		probetest.FreezeNow(p, now.Add(10*time.Minute))
		probetest.Drive(t, t.Context(), p, chk)
		if _, err := cs.CoreV1().Pods("db").Get(t.Context(), newPod.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("cooldown must block repeat reseed even when cluster patch failed: %v", err)
		}
	})

	t.Run("L14 cnpgPVNodeNames respects intra-term AND, cross-term OR, and unpinned-term fail-closed", func(t *testing.T) {
		intraAndOrPV := &corev1.PersistentVolume{
			ObjectMeta: metav1.ObjectMeta{Name: "pv-and-or"},
			Spec: corev1.PersistentVolumeSpec{
				NodeAffinity: &corev1.VolumeNodeAffinity{
					Required: &corev1.NodeSelector{
						NodeSelectorTerms: []corev1.NodeSelectorTerm{
							{MatchExpressions: []corev1.NodeSelectorRequirement{
								{Key: corev1.LabelHostname, Operator: corev1.NodeSelectorOpIn, Values: []string{"w-1", "w-2"}},
								{Key: corev1.LabelHostname, Operator: corev1.NodeSelectorOpIn, Values: []string{"w-2", "w-3"}},
							}},
							{MatchExpressions: []corev1.NodeSelectorRequirement{
								{Key: corev1.LabelHostname, Operator: corev1.NodeSelectorOpIn, Values: []string{"w-4"}},
							}},
						},
					},
				},
			},
		}
		got := kube.PVPinnedNodes(intraAndOrPV)
		if len(got) != 2 || got[0] != "w-2" || got[1] != "w-4" {
			t.Fatalf("cnpgPVNodeNames = %v, want [w-2 w-4]", got)
		}

		unpinnedPV := &corev1.PersistentVolume{
			ObjectMeta: metav1.ObjectMeta{Name: "pv-unpinned"},
			Spec: corev1.PersistentVolumeSpec{
				NodeAffinity: &corev1.VolumeNodeAffinity{
					Required: &corev1.NodeSelector{
						NodeSelectorTerms: []corev1.NodeSelectorTerm{
							{MatchExpressions: []corev1.NodeSelectorRequirement{{Key: corev1.LabelHostname, Operator: corev1.NodeSelectorOpIn, Values: []string{"w-1"}}}},
							{MatchExpressions: []corev1.NodeSelectorRequirement{{Key: corev1.LabelTopologyZone, Operator: corev1.NodeSelectorOpIn, Values: []string{"az-a"}}}},
						},
					},
				},
			},
		}
		if got := kube.PVPinnedNodes(unpinnedPV); got != nil {
			t.Fatalf("cnpgPVNodeNames with unpinned zone term = %v, want nil (fail closed)", got)
		}
	})

	t.Run("partial PVC delete failure stamps in-RAM cooldown only without persisted annotation, metric, or success event", func(t *testing.T) {
		cnpgStandbyReseedsTotal.Reset()
		cr, b, pod, pvc, pv, node := makeCNPGStandbyFixture(now, struct {
			instances     int64
			ready         int64
			curPrimary    string
			tgtPrimary    string
			archivingTrue bool
			backupAge     time.Duration
			withBackup    bool
			podName       string
			podRole       string
			podPendingAge time.Duration
			nodeExists    bool
			nodeOutOfSvc  bool
			clusterAnnos  map[string]string
			podAnnos      map[string]string
			maintenance   bool
		}{
			instances: 2, ready: 1, curPrimary: "pg-main-1", tgtPrimary: "pg-main-1",
			withBackup: true, backupAge: 30 * time.Minute,
			podName: "pg-main-2", podRole: "replica", podPendingAge: 35 * time.Minute,
			nodeExists: true, nodeOutOfSvc: true,
		})
		cs := fake.NewSimpleClientset(pod, pvc, pv, node)
		cs.PrependReactor("delete", "persistentvolumeclaims", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(corev1.Resource("persistentvolumeclaims"), pvc.Name, errors.New("rbac"))
		})
		dyn := probetest.OpDyn(cr, b)
		var clusterPatched bool
		dyn.PrependReactor("patch", "clusters", func(ktesting.Action) (bool, runtime.Object, error) {
			clusterPatched = true
			return false, nil, nil
		})
		p := probetest.NewDeps(cs, dyn)
		chk := NewPostgresWALArchiveGuardCheck(p)
		probetest.FreezeNow(p, now)
		probetest.Drive(t, t.Context(), p, chk)

		if clusterPatched {
			t.Fatal("must NOT stamp AnnoLastCNPGReseed on Cluster when PVC deletion aborted/failed")
		}
		if got := testutil.ToFloat64(cnpgStandbyReseedsTotal.WithLabelValues("db", "pg-main")); got != 0 {
			t.Fatalf("cnpgStandbyReseedsTotal = %v, want 0 on partial PVC failure", got)
		}
		evs, _ := cs.EventsV1().Events("db").List(t.Context(), metav1.ListOptions{})
		for _, ev := range evs.Items {
			if ev.Reason == "CNPGStandbyReseed" {
				t.Fatalf("must NOT emit success CNPGStandbyReseed Event on partial PVC failure: %+v", ev)
			}
		}
		// In-RAM cooldown MUST still block rapid re-deletion on the next sweep.
		newPod := pod.DeepCopy()
		newPod.UID = "pod-2-recreated-partial"
		if _, err := cs.CoreV1().Pods("db").Create(t.Context(), newPod, metav1.CreateOptions{}); err != nil {
			t.Fatalf("recreate pod: %v", err)
		}
		probetest.FreezeNow(p, now.Add(10*time.Minute))
		probetest.Drive(t, t.Context(), p, chk)
		if _, err := cs.CoreV1().Pods("db").Get(t.Context(), newPod.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("in-RAM cooldown must block immediate re-deletion after partial PVC failure: %v", err)
		}
	})
}
