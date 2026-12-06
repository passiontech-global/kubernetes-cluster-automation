package failedjobsjanitor

import (
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
)

func stReadyNode(name string, conds ...corev1.NodeCondition) *corev1.Node {
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Status:     corev1.NodeStatus{Conditions: conds},
	}
}

func stClaimPod(ns, name, nodeName string, phase corev1.PodPhase, vols ...corev1.Volume) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec: corev1.PodSpec{
			NodeName: nodeName,
			Volumes:  vols,
		},
		Status: corev1.PodStatus{Phase: phase},
	}
}

func stPVC(ns, name, pvName string) *corev1.PersistentVolumeClaim {
	return &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec:       corev1.PersistentVolumeClaimSpec{VolumeName: pvName},
	}
}

func TestPVCMountThreatenable(t *testing.T) {
	now := metav1.Now()
	pvTarget := "pv-target"
	pvOther := "pv-other"

	tests := []struct {
		name           string
		objs           []runtime.Object
		pvcNS          string
		pvcName        string
		prep           func(cs *fake.Clientset, vaLists, nodeLists, podLists *atomic.Int32)
		want           bool
		wantErrorDelta float64
		wantVALists    int32
		wantNodeLists  int32
		wantPodLists   int32
	}{
		{
			name:    "claim already gone (NotFound) returns false with zero scans",
			pvcNS:   "apps",
			pvcName: "gone-pvc",
			want:    false,
		},
		{
			name:    "full PVC Get API error fails closed and IncErrors once",
			pvcNS:   "apps",
			pvcName: "err-pvc",
			prep: func(cs *fake.Clientset, _, _, _ *atomic.Int32) {
				cs.PrependReactor("get", "persistentvolumeclaims",
					func(ktesting.Action) (bool, runtime.Object, error) {
						return true, nil, errors.New("apiserver timeout")
					})
			},
			want:           true,
			wantErrorDelta: 1,
		},
		{
			name:    "unbound PVC (VolumeName empty) with no dead-node pods skips VA list and returns false",
			pvcNS:   "apps",
			pvcName: "unbound-clean",
			objs: []runtime.Object{
				stPVC("apps", "unbound-clean", ""),
				stReadyNode("n-ready", corev1.NodeCondition{Type: corev1.NodeReady, Status: corev1.ConditionTrue}),
			},
			want:          false,
			wantVALists:   0,
			wantNodeLists: 1,
			wantPodLists:  1,
		},
		{
			name:    "unbound PVC (VolumeName empty) with failed pod on dead node returns true",
			pvcNS:   "apps",
			pvcName: "unbound-dead",
			objs: []runtime.Object{
				stPVC("apps", "unbound-dead", ""),
				stReadyNode("n-dead", corev1.NodeCondition{Type: corev1.NodeReady, Status: corev1.ConditionFalse}),
				stClaimPod("apps", "job-pod", "n-dead", corev1.PodFailed, corev1.Volume{
					Name: "data",
					VolumeSource: corev1.VolumeSource{
						PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "unbound-dead"},
					},
				}),
			},
			want:          true,
			wantVALists:   0,
			wantNodeLists: 1,
			wantPodLists:  1,
		},
		{
			name:    "bound PV with attached VolumeAttachment short-circuits node and pod scans",
			pvcNS:   "apps",
			pvcName: "attached-pvc",
			objs: []runtime.Object{
				stPVC("apps", "attached-pvc", pvTarget),
				&storagev1.VolumeAttachment{
					ObjectMeta: metav1.ObjectMeta{Name: "va-attached"},
					Spec:       storagev1.VolumeAttachmentSpec{Source: storagev1.VolumeAttachmentSource{PersistentVolumeName: &pvTarget}},
					Status:     storagev1.VolumeAttachmentStatus{Attached: true},
				},
			},
			want:          true,
			wantVALists:   1,
			wantNodeLists: 0,
			wantPodLists:  0,
		},
		{
			name:    "bound PV with live VA Attached=false and DeletionTimestamp==nil fails closed",
			pvcNS:   "apps",
			pvcName: "live-unconfirmed-va",
			objs: []runtime.Object{
				stPVC("apps", "live-unconfirmed-va", pvTarget),
				&storagev1.VolumeAttachment{
					ObjectMeta: metav1.ObjectMeta{Name: "va-live"},
					Spec:       storagev1.VolumeAttachmentSpec{Source: storagev1.VolumeAttachmentSource{PersistentVolumeName: &pvTarget}},
					Status:     storagev1.VolumeAttachmentStatus{Attached: false},
				},
			},
			want:          true,
			wantVALists:   1,
			wantNodeLists: 0,
			wantPodLists:  0,
		},
		{
			name:    "terminating detached VA, nil-PV VA, other-PV attached VA, and live-node failed pod returns false",
			pvcNS:   "apps",
			pvcName: "clean-pvc",
			objs: []runtime.Object{
				stPVC("apps", "clean-pvc", pvTarget),
				&storagev1.VolumeAttachment{
					ObjectMeta: metav1.ObjectMeta{Name: "va-nil-pv"},
					Spec:       storagev1.VolumeAttachmentSpec{Source: storagev1.VolumeAttachmentSource{PersistentVolumeName: nil}},
					Status:     storagev1.VolumeAttachmentStatus{Attached: true},
				},
				&storagev1.VolumeAttachment{
					ObjectMeta: metav1.ObjectMeta{Name: "va-other-pv"},
					Spec:       storagev1.VolumeAttachmentSpec{Source: storagev1.VolumeAttachmentSource{PersistentVolumeName: &pvOther}},
					Status:     storagev1.VolumeAttachmentStatus{Attached: true},
				},
				&storagev1.VolumeAttachment{
					ObjectMeta: metav1.ObjectMeta{Name: "va-term-detached", DeletionTimestamp: &now},
					Spec:       storagev1.VolumeAttachmentSpec{Source: storagev1.VolumeAttachmentSource{PersistentVolumeName: &pvTarget}},
					Status:     storagev1.VolumeAttachmentStatus{Attached: false},
				},
				stReadyNode("n-ready", corev1.NodeCondition{Type: corev1.NodeReady, Status: corev1.ConditionTrue}),
				stClaimPod("apps", "finished-pod", "n-ready", corev1.PodFailed, corev1.Volume{
					Name: "data",
					VolumeSource: corev1.VolumeSource{
						PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "clean-pvc"},
					},
				}),
			},
			want:          false,
			wantVALists:   1,
			wantNodeLists: 1,
			wantPodLists:  1,
		},
		{
			name:    "pod list error in failedPodOnDeadNode fails closed and IncErrors once",
			pvcNS:   "apps",
			pvcName: "pod-list-err",
			objs: []runtime.Object{
				stPVC("apps", "pod-list-err", ""),
				stReadyNode("n-ready", corev1.NodeCondition{Type: corev1.NodeReady, Status: corev1.ConditionTrue}),
			},
			prep: func(cs *fake.Clientset, _, _, _ *atomic.Int32) {
				cs.PrependReactor("list", "pods",
					func(ktesting.Action) (bool, runtime.Object, error) {
						return true, nil, errors.New("pod list boom")
					})
			},
			want:           true,
			wantErrorDelta: 1,
			wantNodeLists:  1,
			wantPodLists:   1,
		},
	}

	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cs := fake.NewSimpleClientset(tc.objs...)
			var vaLists, nodeLists, podLists atomic.Int32
			if tc.prep != nil {
				tc.prep(cs, &vaLists, &nodeLists, &podLists)
			}
			// Prepend the counter after tc.prep so it observes calls even when
			// tc.prep short-circuits with a simulated error.
			cs.PrependReactor("list", "*", func(a ktesting.Action) (bool, runtime.Object, error) {
				switch a.GetResource().Resource {
				case "volumeattachments":
					vaLists.Add(1)
				case "nodes":
					nodeLists.Add(1)
				case "pods":
					podLists.Add(1)
				}
				return false, nil, nil
			})

			queue := fmt.Sprintf("fjj-threatenable-case-%d", i)
			j := &failedJobsJanitor{cs: cs, queue: queue}
			before := hookRunErrorCount(t, queue)
			got := j.pvcMountThreatenable(ctx, &metav1.PartialObjectMetadata{
				ObjectMeta: metav1.ObjectMeta{Namespace: tc.pvcNS, Name: tc.pvcName},
			})
			after := hookRunErrorCount(t, queue)

			if got != tc.want {
				t.Fatalf("pvcMountThreatenable() = %v, want %v", got, tc.want)
			}
			if gotDelta := after - before; gotDelta != tc.wantErrorDelta {
				t.Fatalf("IncError delta = %v, want %v", gotDelta, tc.wantErrorDelta)
			}
			if got := vaLists.Load(); got != tc.wantVALists {
				t.Fatalf("VA list calls = %d, want %d", got, tc.wantVALists)
			}
			if got := nodeLists.Load(); got != tc.wantNodeLists {
				t.Fatalf("Node list calls = %d, want %d", got, tc.wantNodeLists)
			}
			if got := podLists.Load(); got != tc.wantPodLists {
				t.Fatalf("Pod list calls = %d, want %d", got, tc.wantPodLists)
			}
		})
	}

	t.Run("cached VA list error IncErrors once across two claims sharing pvcCensus", func(t *testing.T) {
		cs := fake.NewSimpleClientset(
			stPVC("apps", "pvc-1", pvTarget),
			stPVC("apps", "pvc-2", pvTarget),
		)
		var vaLists atomic.Int32
		cs.PrependReactor("list", "volumeattachments",
			func(ktesting.Action) (bool, runtime.Object, error) {
				vaLists.Add(1)
				return true, nil, errors.New("va list failed")
			})
		queue := "fjj-va-cached-err"
		j := &failedJobsJanitor{cs: cs, queue: queue}
		census := &pvcCensus{}
		before := hookRunErrorCount(t, queue)

		if !j.pvcMountThreatenableWithCensus(ctx, &metav1.PartialObjectMetadata{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "pvc-1"},
		}, census) {
			t.Fatal("first call must fail closed")
		}
		if delta := hookRunErrorCount(t, queue) - before; delta != 1 {
			t.Fatalf("first call IncError delta = %v, want 1", delta)
		}
		if !j.pvcMountThreatenableWithCensus(ctx, &metav1.PartialObjectMetadata{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "pvc-2"},
		}, census) {
			t.Fatal("second cached call must fail closed")
		}
		if delta := hookRunErrorCount(t, queue) - before; delta != 1 {
			t.Fatalf("second cached call IncError delta = %v, want still 1", delta)
		}
		if got := vaLists.Load(); got != 1 {
			t.Fatalf("VA list calls = %d, want 1", got)
		}
	})

	t.Run("cached Node list error IncErrors once across two claims sharing pvcCensus", func(t *testing.T) {
		cs := fake.NewSimpleClientset(
			stPVC("apps", "pvc-1", ""),
			stPVC("apps", "pvc-2", ""),
		)
		var nodeLists atomic.Int32
		cs.PrependReactor("list", "nodes",
			func(ktesting.Action) (bool, runtime.Object, error) {
				nodeLists.Add(1)
				return true, nil, errors.New("node list failed")
			})
		queue := "fjj-node-cached-err"
		j := &failedJobsJanitor{cs: cs, queue: queue}
		census := &pvcCensus{}
		before := hookRunErrorCount(t, queue)

		if !j.pvcMountThreatenableWithCensus(ctx, &metav1.PartialObjectMetadata{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "pvc-1"},
		}, census) {
			t.Fatal("first call must fail closed")
		}
		if delta := hookRunErrorCount(t, queue) - before; delta != 1 {
			t.Fatalf("first call IncError delta = %v, want 1", delta)
		}
		if !j.pvcMountThreatenableWithCensus(ctx, &metav1.PartialObjectMetadata{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "pvc-2"},
		}, census) {
			t.Fatal("second cached call must fail closed")
		}
		if delta := hookRunErrorCount(t, queue) - before; delta != 1 {
			t.Fatalf("second cached call IncError delta = %v, want still 1", delta)
		}
		if got := nodeLists.Load(); got != 1 {
			t.Fatalf("Node list calls = %d, want 1", got)
		}
	})
}

func TestFailedPodOnDeadNode(t *testing.T) {
	pvcVol := func(claim string) corev1.Volume {
		return corev1.Volume{
			Name: "data",
			VolumeSource: corev1.VolumeSource{
				PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: claim},
			},
		}
	}
	ephVol := func(volName string) corev1.Volume {
		return corev1.Volume{
			Name: volName,
			VolumeSource: corev1.VolumeSource{
				Ephemeral: &corev1.EphemeralVolumeSource{},
			},
		}
	}

	tests := []struct {
		name    string
		objs    []runtime.Object
		prep    func(cs *fake.Clientset)
		ns      string
		pvcName string
		wantPod string
		wantErr bool
	}{
		{
			name:    "non-Failed phases on dead node return empty",
			ns:      "apps",
			pvcName: "target-pvc",
			objs: []runtime.Object{
				stReadyNode("n-dead", corev1.NodeCondition{Type: corev1.NodeReady, Status: corev1.ConditionFalse}),
				stClaimPod("apps", "p-run", "n-dead", corev1.PodRunning, pvcVol("target-pvc")),
				stClaimPod("apps", "p-pend", "n-dead", corev1.PodPending, pvcVol("target-pvc")),
				stClaimPod("apps", "p-succ", "n-dead", corev1.PodSucceeded, pvcVol("target-pvc")),
				stClaimPod("apps", "p-unk", "n-dead", corev1.PodUnknown, pvcVol("target-pvc")),
			},
			wantPod: "",
		},
		{
			name:    "Failed pod with empty Spec.NodeName returns empty",
			ns:      "apps",
			pvcName: "target-pvc",
			objs: []runtime.Object{
				stClaimPod("apps", "p-unscheduled", "", corev1.PodFailed, pvcVol("target-pvc")),
			},
			wantPod: "",
		},
		{
			name:    "Failed pod on Ready=True node returns empty",
			ns:      "apps",
			pvcName: "target-pvc",
			objs: []runtime.Object{
				stReadyNode("n-ready", corev1.NodeCondition{Type: corev1.NodeReady, Status: corev1.ConditionTrue}),
				stClaimPod("apps", "p-live", "n-ready", corev1.PodFailed, pvcVol("target-pvc")),
			},
			wantPod: "",
		},
		{
			name:    "Failed pod on NotReady (ConditionFalse) node returns pod name",
			ns:      "apps",
			pvcName: "target-pvc",
			objs: []runtime.Object{
				stReadyNode("n-false", corev1.NodeCondition{Type: corev1.NodeReady, Status: corev1.ConditionFalse}),
				stClaimPod("apps", "p-dead", "n-false", corev1.PodFailed, pvcVol("target-pvc")),
			},
			wantPod: "p-dead",
		},
		{
			name:    "Failed pod on Unknown (ConditionUnknown) node returns pod name",
			ns:      "apps",
			pvcName: "target-pvc",
			objs: []runtime.Object{
				stReadyNode("n-unk", corev1.NodeCondition{Type: corev1.NodeReady, Status: corev1.ConditionUnknown}),
				stClaimPod("apps", "p-unk-node", "n-unk", corev1.PodFailed, pvcVol("target-pvc")),
			},
			wantPod: "p-unk-node",
		},
		{
			name:    "Failed pod on node missing NodeReady condition returns pod name",
			ns:      "apps",
			pvcName: "target-pvc",
			objs: []runtime.Object{
				stReadyNode("n-nocond"),
				stClaimPod("apps", "p-nocond", "n-nocond", corev1.PodFailed, pvcVol("target-pvc")),
			},
			wantPod: "p-nocond",
		},
		{
			name:    "Failed pod on deleted/missing node returns pod name",
			ns:      "apps",
			pvcName: "target-pvc",
			objs: []runtime.Object{
				stReadyNode("n-other", corev1.NodeCondition{Type: corev1.NodeReady, Status: corev1.ConditionTrue}),
				stClaimPod("apps", "p-missing-node", "n-deleted", corev1.PodFailed, pvcVol("target-pvc")),
			},
			wantPod: "p-missing-node",
		},
		{
			name:    "Failed pod on dead node claiming generic Ephemeral volume (<pod>-<vol>) matches pvcName",
			ns:      "apps",
			pvcName: "p-eph-scratch",
			objs: []runtime.Object{
				stReadyNode("n-dead", corev1.NodeCondition{Type: corev1.NodeReady, Status: corev1.ConditionFalse}),
				stClaimPod("apps", "p-eph", "n-dead", corev1.PodFailed, ephVol("scratch")),
			},
			wantPod: "p-eph",
		},
		{
			name:    "Failed pod on dead node claiming different PVC or no volumes returns empty",
			ns:      "apps",
			pvcName: "target-pvc",
			objs: []runtime.Object{
				stReadyNode("n-dead", corev1.NodeCondition{Type: corev1.NodeReady, Status: corev1.ConditionFalse}),
				stClaimPod("apps", "p-other", "n-dead", corev1.PodFailed, pvcVol("other-pvc")),
				stClaimPod("apps", "p-novol", "n-dead", corev1.PodFailed),
			},
			wantPod: "",
		},
		{
			name:    "Failed pod in different namespace claiming same pvcName is isolated",
			ns:      "apps",
			pvcName: "target-pvc",
			objs: []runtime.Object{
				stReadyNode("n-dead", corev1.NodeCondition{Type: corev1.NodeReady, Status: corev1.ConditionFalse}),
				stClaimPod("other-ns", "p-foreign", "n-dead", corev1.PodFailed, pvcVol("target-pvc")),
			},
			wantPod: "",
		},
		{
			name:    "Node list error returns error",
			ns:      "apps",
			pvcName: "target-pvc",
			prep: func(cs *fake.Clientset) {
				cs.PrependReactor("list", "nodes",
					func(ktesting.Action) (bool, runtime.Object, error) {
						return true, nil, errors.New("nodes list failed")
					})
			},
			wantErr: true,
		},
		{
			name:    "Pod list error returns error",
			ns:      "apps",
			pvcName: "target-pvc",
			prep: func(cs *fake.Clientset) {
				cs.PrependReactor("list", "pods",
					func(ktesting.Action) (bool, runtime.Object, error) {
						return true, nil, errors.New("pods list failed")
					})
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cs := fake.NewSimpleClientset(tc.objs...)
			if tc.prep != nil {
				tc.prep(cs)
			}
			j := &failedJobsJanitor{cs: cs}
			got, err := j.failedPodOnDeadNode(ctx, tc.ns, tc.pvcName)
			if (err != nil) != tc.wantErr {
				t.Fatalf("failedPodOnDeadNode() err = %v, wantErr %v", err, tc.wantErr)
			}
			if got != tc.wantPod {
				t.Fatalf("failedPodOnDeadNode() = %q, want %q", got, tc.wantPod)
			}
		})
	}
}

func TestPVCCensusSharesNamespacePodScanAcrossPVCsAndPVs(t *testing.T) {
	cs := fake.NewSimpleClientset(
		stReadyNode("n-ready", corev1.NodeCondition{Type: corev1.NodeReady, Status: corev1.ConditionTrue}),
		stReadyNode("n-dead", corev1.NodeCondition{Type: corev1.NodeReady, Status: corev1.ConditionFalse}),
		stClaimPod("apps", "p-dead", "n-dead", corev1.PodFailed, corev1.Volume{
			Name: "d",
			VolumeSource: corev1.VolumeSource{
				PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "pvc-a"},
			},
		}),
	)
	var podLists atomic.Int32
	cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		podLists.Add(1)
		return false, nil, nil
	})
	j := &failedJobsJanitor{cs: cs}
	census := &pvcCensus{}

	if pod, err, cached := j.failedPodOnDeadNodeWithCensus(ctx, census, "apps", "pvc-a"); err != nil || pod != "p-dead" || cached {
		t.Fatalf("first dead-node scan = (%q, %v, cached=%v), want (p-dead, nil, false)", pod, err, cached)
	}
	if pod, err, cached := j.failedPodOnDeadNodeWithCensus(ctx, census, "apps", "pvc-b"); err != nil || pod != "" || !cached {
		t.Fatalf("second dead-node scan = (%q, %v, cached=%v), want (\"\", nil, true)", pod, err, cached)
	}
	if inUse, err, cached := j.clusterPodUsesClaimRefWithCensus(ctx, &corev1.ObjectReference{Namespace: "apps", Name: "pvc-a"}, census); err != nil || !inUse || !cached {
		t.Fatalf("PV claimRef scan = (%v, %v, cached=%v), want (true, nil, true)", inUse, err, cached)
	}
	if got := podLists.Load(); got != 1 {
		t.Fatalf("Pod list calls = %d, want 1 across 3 probes sharing pvcCensus", got)
	}
}

func stFinishedTerminalPod(ns, name, nodeName string, phase corev1.PodPhase, finishedAt time.Time, claimName string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       ns,
			Name:            name,
			UID:             types.UID("uid-" + name),
			ResourceVersion: "rv-" + name,
		},
		Spec: corev1.PodSpec{
			NodeName: nodeName,
			Volumes: []corev1.Volume{{
				Name: "data",
				VolumeSource: corev1.VolumeSource{
					PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: claimName},
				},
			}},
		},
		Status: corev1.PodStatus{
			Phase: phase,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name: "job",
				State: corev1.ContainerState{
					Terminated: &corev1.ContainerStateTerminated{
						FinishedAt: metav1.NewTime(finishedAt),
					},
				},
			}},
		},
	}
}

func stTerminatingPVC(ns, name, pvName string, deletedAt time.Time) *corev1.PersistentVolumeClaim {
	del := metav1.NewTime(deletedAt)
	return &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         ns,
			Name:              name,
			UID:               types.UID("uid-" + name),
			ResourceVersion:   "77",
			DeletionTimestamp: &del,
			Finalizers:        []string{pvcProtectionFinalizer},
		},
		Spec: corev1.PersistentVolumeClaimSpec{VolumeName: pvName},
	}
}

func TestReapBlockingTerminalPVCPodsGuardsAndUIDRVPrecondition(t *testing.T) {
	now := time.Date(2026, 12, 5, 14, 0, 0, 0, time.UTC)

	readyNode := stReadyNode("n-ready", corev1.NodeCondition{Type: corev1.NodeReady, Status: corev1.ConditionTrue})
	notReadyNode := stReadyNode("n-notready", corev1.NodeCondition{Type: corev1.NodeReady, Status: corev1.ConditionFalse})

	// 1. Succeeded pod >=15m on >=10m Terminating PVC -> REAPED (pvc-protection stays intact for KCM).
	pvcSucc := stTerminatingPVC("apps", "pvc-succ", "pv-succ", now.Add(-12*time.Minute))
	podSucc := stFinishedTerminalPod("apps", "job-succ", "n-ready", corev1.PodSucceeded, now.Add(-20*time.Minute), "pvc-succ")

	// 2. Failed pod on Ready node >=15m on >=10m Terminating PVC -> REAPED.
	pvcFailedReady := stTerminatingPVC("apps", "pvc-failed-ready", "pv-failed-ready", now.Add(-15*time.Minute))
	podFailedReady := stFinishedTerminalPod("apps", "job-failed-ready", "n-ready", corev1.PodFailed, now.Add(-16*time.Minute), "pvc-failed-ready")

	// 3. HARD GUARD: Failed pod on NotReady node >=15m -> NEVER REAPED.
	pvcFailedNotReady := stTerminatingPVC("apps", "pvc-failed-notready", "pv-failed-notready", now.Add(-25*time.Minute))
	podFailedNotReady := stFinishedTerminalPod("apps", "job-failed-notready", "n-notready", corev1.PodFailed, now.Add(-45*time.Minute), "pvc-failed-notready")

	// 4. HARD GUARD: Failed pod on missing node -> NEVER REAPED.
	pvcFailedMissing := stTerminatingPVC("apps", "pvc-failed-missing", "pv-failed-missing", now.Add(-25*time.Minute))
	podFailedMissing := stFinishedTerminalPod("apps", "job-failed-missing", "n-deleted", corev1.PodFailed, now.Add(-45*time.Minute), "pvc-failed-missing")

	// 5. Failed pod unscheduled (NodeName == "") -> NEVER REAPED.
	pvcFailedUnsched := stTerminatingPVC("apps", "pvc-failed-unsched", "", now.Add(-25*time.Minute))
	podFailedUnsched := stFinishedTerminalPod("apps", "job-failed-unsched", "", corev1.PodFailed, now.Add(-45*time.Minute), "pvc-failed-unsched")

	// 6. Succeeded pod aged <15m -> KEPT.
	pvcTooFreshPod := stTerminatingPVC("apps", "pvc-fresh-pod", "pv-fresh-pod", now.Add(-20*time.Minute))
	podTooFresh := stFinishedTerminalPod("apps", "job-fresh", "n-ready", corev1.PodSucceeded, now.Add(-10*time.Minute), "pvc-fresh-pod")

	// 7. PVC terminating <10m even with old Succeeded pod -> KEPT.
	pvcTooFreshTerm := stTerminatingPVC("apps", "pvc-young-term", "pv-young-term", now.Add(-5*time.Minute))
	podOnYoungTerm := stFinishedTerminalPod("apps", "job-on-young", "n-ready", corev1.PodSucceeded, now.Add(-30*time.Minute), "pvc-young-term")

	// 8. Live Running pod referencing same PVC -> terminal pod KEPT.
	pvcWithLivePod := stTerminatingPVC("apps", "pvc-live-pod", "pv-live-pod", now.Add(-20*time.Minute))
	podTermWithLive := stFinishedTerminalPod("apps", "job-term-live", "n-ready", corev1.PodSucceeded, now.Add(-30*time.Minute), "pvc-live-pod")
	podRunning := stClaimPod("apps", "app-running", "n-ready", corev1.PodRunning, corev1.Volume{
		Name: "d", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "pvc-live-pod"}},
	})

	// 9. Attached VolumeAttachment on bound PV -> terminal pod KEPT.
	pvAttName := "pv-attached"
	pvcAttachedVA := stTerminatingPVC("apps", "pvc-attached", pvAttName, now.Add(-20*time.Minute))
	podOnAttached := stFinishedTerminalPod("apps", "job-attached", "n-ready", corev1.PodSucceeded, now.Add(-30*time.Minute), "pvc-attached")
	va := &storagev1.VolumeAttachment{
		ObjectMeta: metav1.ObjectMeta{Name: "va-att"},
		Spec:       storagev1.VolumeAttachmentSpec{Source: storagev1.VolumeAttachmentSource{PersistentVolumeName: &pvAttName}},
		Status:     storagev1.VolumeAttachmentStatus{Attached: true},
	}

	// 10. >2h fallback raw finalizer strip must NOT fire while a <15m Succeeded pod exists.
	pvcOldWithFreshPod := stTerminatingPVC("apps", "pvc-2h-with-pod", "pv-2h-pod", now.Add(-3*time.Hour))
	pod2hFresh := stFinishedTerminalPod("apps", "job-2h-fresh", "n-ready", corev1.PodSucceeded, now.Add(-5*time.Minute), "pvc-2h-with-pod")

	cs := fake.NewSimpleClientset(
		readyNode, notReadyNode,
		pvcSucc, podSucc,
		pvcFailedReady, podFailedReady,
		pvcFailedNotReady, podFailedNotReady,
		pvcFailedMissing, podFailedMissing,
		pvcFailedUnsched, podFailedUnsched,
		pvcTooFreshPod, podTooFresh,
		pvcTooFreshTerm, podOnYoungTerm,
		pvcWithLivePod, podTermWithLive, podRunning,
		pvcAttachedVA, podOnAttached, va,
		pvcOldWithFreshPod, pod2hFresh,
	)

	type delMeta struct {
		uid string
		rv  string
	}
	deletedPods := map[string]delMeta{}
	cs.PrependReactor("delete", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
		da := a.(ktesting.DeleteAction)
		opts := da.GetDeleteOptions()
		var dm delMeta
		if opts.Preconditions != nil {
			if opts.Preconditions.UID != nil {
				dm.uid = string(*opts.Preconditions.UID)
			}
			if opts.Preconditions.ResourceVersion != nil {
				dm.rv = *opts.Preconditions.ResourceVersion
			}
		}
		deletedPods[da.GetName()] = dm
		return false, nil, nil
	})

	j := &failedJobsJanitor{
		cs:           cs,
		dyn:          fjjDynFake(),
		now:          func() time.Time { return now },
		queue:        "failed-jobs-janitor",
		stuckEmitted: state.GaugeLedger[stuckTerminatingKey]{},
	}

	if err := j.auditStuckTerminating(t.Context(), nil); err != nil {
		t.Fatalf("auditStuckTerminating: %v", err)
	}

	// Exactly the 2 eligible pods must be deleted, carrying BOTH UID and RV preconditions.
	if len(deletedPods) != 2 {
		t.Fatalf("expected 2 reaped pods, got %+v", deletedPods)
	}
	for _, tc := range []struct {
		name string
		uid  string
		rv   string
	}{
		{"job-succ", "uid-job-succ", "rv-job-succ"},
		{"job-failed-ready", "uid-job-failed-ready", "rv-job-failed-ready"},
	} {
		dm, ok := deletedPods[tc.name]
		if !ok {
			t.Fatalf("expected pod %s to be deleted", tc.name)
		}
		if dm.uid != tc.uid || dm.rv != tc.rv {
			t.Fatalf("pod %s delete preconditions = %+v, want uid=%q rv=%q", tc.name, dm, tc.uid, tc.rv)
		}
	}

	// Hard guard & negative conditions must remain alive.
	for _, keptPod := range []string{
		"job-failed-notready", "job-failed-missing", "job-failed-unsched",
		"job-fresh", "job-on-young", "job-term-live", "app-running",
		"job-attached", "job-2h-fresh",
	} {
		if _, err := cs.CoreV1().Pods("apps").Get(t.Context(), keptPod, metav1.GetOptions{}); err != nil {
			t.Fatalf("pod %s MUST survive, got err=%v", keptPod, err)
		}
	}

	// pvc-protection finalizer was NOT raw-stripped on any of these PVCs (including 2h PVC with pod).
	for _, pvcName := range []string{"pvc-succ", "pvc-failed-ready", "pvc-2h-with-pod"} {
		got, err := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), pvcName, metav1.GetOptions{})
		if err != nil {
			t.Fatalf("get %s: %v", pvcName, err)
		}
		if len(got.Finalizers) != 1 || got.Finalizers[0] != pvcProtectionFinalizer {
			t.Fatalf("expected %s to keep pvc-protection for KCM (or non-empty pods), got %v", pvcName, got.Finalizers)
		}
	}

	// Emitted events.k8s.io/v1 Warning Events must carry explicit EventTime and ReportingInstance.
	evs, err := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	reapEvents := 0
	for _, ev := range evs.Items {
		if ev.Reason != pvcTerminalPodReapEventReason {
			continue
		}
		reapEvents++
		if !ev.EventTime.Time.Equal(now) {
			t.Fatalf("event %s EventTime = %v, want %v", ev.Name, ev.EventTime.Time, now)
		}
		if ev.ReportingInstance != "failed-jobs-janitor" {
			t.Fatalf("event %s ReportingInstance = %q, want failed-jobs-janitor", ev.Name, ev.ReportingInstance)
		}
	}
	if reapEvents != 2 {
		t.Fatalf("expected 2 %s events, got %d", pvcTerminalPodReapEventReason, reapEvents)
	}
}

func TestReapBlockingTerminalPVCPodsCapDryRunAndMaintenance(t *testing.T) {
	now := time.Date(2026, 12, 5, 15, 0, 0, 0, time.UTC)
	readyNode := stReadyNode("n-ready", corev1.NodeCondition{Type: corev1.NodeReady, Status: corev1.ConditionTrue})

	pvc := stTerminatingPVC("apps", "pvc-many", "pv-many", now.Add(-20*time.Minute))
	objs := []runtime.Object{readyNode, pvc}
	for i := range 12 {
		objs = append(objs, stFinishedTerminalPod("apps", fmt.Sprintf("job-%02d", i), "n-ready", corev1.PodSucceeded, now.Add(-30*time.Minute), "pvc-many"))
	}

	// 1. DRY_RUN=true -> 0 deletions.
	csDry := fake.NewSimpleClientset(objs...)
	polDry := heal.NewPolicy()
	polDry.ConfigureDryRun(true, nil)
	ctxDry := heal.WithPolicy(t.Context(), polDry)
	jDry := &failedJobsJanitor{
		cs:           csDry,
		dyn:          fjjDynFake(),
		now:          func() time.Time { return now },
		queue:        "failed-jobs-janitor",
		stuckEmitted: state.GaugeLedger[stuckTerminatingKey]{},
	}
	if err := jDry.auditStuckTerminating(ctxDry, nil); err != nil {
		t.Fatalf("dry-run audit: %v", err)
	}
	podsDry, _ := csDry.CoreV1().Pods("apps").List(t.Context(), metav1.ListOptions{})
	if len(podsDry.Items) != 12 {
		t.Fatalf("DRY_RUN must leave all 12 pods untouched, got %d", len(podsDry.Items))
	}

	// 2. Maintenance mutex active (fresh cordon on readyNode triggers cluster maintenance active) -> 0 deletions.
	cordoned := stReadyNode("n-cordoned", corev1.NodeCondition{Type: corev1.NodeReady, Status: corev1.ConditionTrue})
	cordoned.Spec.Unschedulable = true
	objsMaint := append([]runtime.Object{cordoned}, objs...)
	csMaint := fake.NewSimpleClientset(objsMaint...)
	jMaint := &failedJobsJanitor{
		cs:           csMaint,
		dyn:          fjjDynFake(),
		now:          func() time.Time { return now },
		queue:        "failed-jobs-janitor",
		stuckEmitted: state.GaugeLedger[stuckTerminatingKey]{},
	}
	if err := jMaint.auditStuckTerminating(t.Context(), nil); err != nil {
		t.Fatalf("maintenance audit: %v", err)
	}
	podsMaint, _ := csMaint.CoreV1().Pods("apps").List(t.Context(), metav1.ListOptions{})
	if len(podsMaint.Items) != 12 {
		t.Fatalf("maintenance mutex must block deletions, got %d pods", len(podsMaint.Items))
	}

	// 3. Normal sweep with 12 eligible pods -> caps at 10 on sweep 1, finishes remaining 2 on sweep 2.
	csCap := fake.NewSimpleClientset(objs...)
	jCap := &failedJobsJanitor{
		cs:           csCap,
		dyn:          fjjDynFake(),
		now:          func() time.Time { return now },
		queue:        "failed-jobs-janitor",
		stuckEmitted: state.GaugeLedger[stuckTerminatingKey]{},
	}
	if err := jCap.auditStuckTerminating(t.Context(), nil); err != nil {
		t.Fatalf("capped audit sweep 1: %v", err)
	}
	podsAfter1, _ := csCap.CoreV1().Pods("apps").List(t.Context(), metav1.ListOptions{})
	if len(podsAfter1.Items) != 2 {
		t.Fatalf("expected 10 pods reaped (2 left) after sweep 1 cap, got %d left", len(podsAfter1.Items))
	}
	if err := jCap.auditStuckTerminating(t.Context(), nil); err != nil {
		t.Fatalf("capped audit sweep 2: %v", err)
	}
	podsAfter2, _ := csCap.CoreV1().Pods("apps").List(t.Context(), metav1.ListOptions{})
	if len(podsAfter2.Items) != 0 {
		t.Fatalf("expected remaining 2 pods reaped on sweep 2, got %d", len(podsAfter2.Items))
	}
}
