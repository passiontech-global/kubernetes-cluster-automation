package sprawl

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

type cachedNodeListReader struct {
	nodes []corev1.Node
	calls atomic.Int32
}

func (r *cachedNodeListReader) List(_ context.Context, list client.ObjectList, _ ...client.ListOption) error {
	r.calls.Add(1)
	nl, ok := list.(*corev1.NodeList)
	if !ok {
		return fmt.Errorf("unexpected list type %T", list)
	}
	nl.Items = append(nl.Items[:0], r.nodes...)
	return nil
}

func makeLargeNode(name string, condCount, imageCount int, annoBlobBytes int) corev1.Node {
	conds := make([]corev1.NodeCondition, 0, condCount)
	for i := range condCount {
		conds = append(conds, corev1.NodeCondition{
			Type:    corev1.NodeConditionType(fmt.Sprintf("ThirdPartyCond%03d", i)),
			Status:  corev1.ConditionFalse,
			Reason:  "Healthy",
			Message: "third-party condition preserved",
		})
	}
	imgs := make([]corev1.ContainerImage, 0, imageCount)
	for i := range imageCount {
		imgs = append(imgs, corev1.ContainerImage{
			Names:     []string{fmt.Sprintf("registry.example.com/repo/image-%04d:v1.2.3-%s", i, strings.Repeat("x", 64))},
			SizeBytes: 1024 * 1024,
		})
	}
	var annos map[string]string
	if annoBlobBytes > 0 {
		annos = map[string]string{
			"thirdparty.io/big-blob": strings.Repeat("a", annoBlobBytes),
		}
	} else {
		annos = map[string]string{
			"thirdparty.io/keep-me": "preserved",
		}
	}
	return corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			UID:         types.UID("uid-" + name),
			Annotations: annos,
		},
		Status: corev1.NodeStatus{
			Conditions:   conds,
			Images:       imgs,
			VolumesInUse: []corev1.UniqueVolumeName{"kubernetes.io/csi/vol-1"},
		},
	}
}

func nodeSizeWarningEvents(t *testing.T, cs *fake.Clientset) []eventsv1.Event {
	t.Helper()
	list, err := cs.EventsV1().Events(metav1.NamespaceDefault).List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	var out []eventsv1.Event
	for _, ev := range list.Items {
		if ev.Reason == nodeObjectWarnEventReason || ev.Reason == nodeObjectCritEventReason {
			out = append(out, ev)
		}
	}
	return out
}

func TestKineNodeObjectSizeAuditWarnCritDedupObserveOnly(t *testing.T) {
	nodeObjectSizeGauge.Reset()
	kineLargeObjectBytesGauge.Reset()
	sprawlResetKineCRDGauges()
	t.Cleanup(func() {
		nodeObjectSizeGauge.Reset()
		kineLargeObjectBytesGauge.Reset()
		sprawlResetKineCRDGauges()
	})

	smallNode := makeLargeNode("w-small", 5, 2, 0)
	warnNode := makeLargeNode("w-warn", 97, 10, 540*1024) // >= 512 KiB, annotations dominant
	critNode := makeLargeNode("w-crit", 97, 8500, 0)      // >= 1 MiB, images dominant

	cs := fake.NewSimpleClientset(&smallNode, &warnNode, &critNode)
	var csNodeLists atomic.Int32
	cs.PrependReactor("list", "nodes", func(k8stesting.Action) (bool, runtime.Object, error) {
		csNodeLists.Add(1)
		return false, nil, nil
	})
	var nodeMutates atomic.Int32
	for _, verb := range []string{"patch", "update", "delete"} {
		cs.PrependReactor(verb, "nodes", func(k8stesting.Action) (bool, runtime.Object, error) {
			nodeMutates.Add(1)
			return false, nil, nil
		})
	}

	reader := &cachedNodeListReader{nodes: []corev1.Node{smallNode, warnNode, critNode}}
	d := probetest.NewDeps(cs, sprawlDyn())
	d.NodeReader = reader
	now := time.Unix(1_700_000_000, 0)
	d.Now = func() time.Time { return now }

	chk := newSprawlTestHarness(d)
	chk.kineCadence = probefw.HeavyCadence{Interval: 30 * time.Minute}
	chk.openAPIV3ProbeFn = func(context.Context) (int64, time.Duration, error) {
		return 1024, 10 * time.Millisecond, nil
	}

	res := probetest.Drive(t, t.Context(), d, chk)
	if res.Pass {
		t.Fatalf("expected FAIL for warn/crit nodes, got %+v", res)
	}
	if csNodeLists.Load() != 0 {
		t.Fatalf("expected 0 direct CS node list calls when cached NodeReader is wired, got %d", csNodeLists.Load())
	}
	if reader.calls.Load() == 0 {
		t.Fatalf("expected cached NodeReader to be called, got %d", reader.calls.Load())
	}
	if nodeMutates.Load() != 0 {
		t.Fatalf("observe-only audit must never mutate nodes, got %d mutations", nodeMutates.Load())
	}

	for _, name := range []string{"w-small", "w-warn", "w-crit"} {
		v, ok := testutil.GaugeSeriesValue(t, "node_automation_node_object_size_bytes", map[string]string{"node": name})
		if !ok || v <= 0 {
			t.Fatalf("node %s gauge = (%v, %v), want >0", name, v, ok)
		}
	}

	evs := nodeSizeWarningEvents(t, cs)
	if len(evs) != 2 {
		t.Fatalf("expected 2 warning events (warn + crit), got %d: %+v", len(evs), evs)
	}
	byNode := map[string]eventsv1.Event{}
	for _, ev := range evs {
		byNode[ev.Regarding.Name] = ev
	}
	warnEv, ok := byNode["w-warn"]
	if !ok || warnEv.Reason != nodeObjectWarnEventReason {
		t.Fatalf("w-warn event = %+v, want reason %s", warnEv, nodeObjectWarnEventReason)
	}
	if !strings.Contains(warnEv.Note, "annotations=") || !strings.Contains(warnEv.Note, "conditions=97 images=10") {
		t.Fatalf("w-warn event note missing contributor/counts: %q", warnEv.Note)
	}
	critEv, ok := byNode["w-crit"]
	if !ok || critEv.Reason != nodeObjectCritEventReason {
		t.Fatalf("w-crit event = %+v, want reason %s", critEv, nodeObjectCritEventReason)
	}
	if !strings.Contains(critEv.Note, "images=") || !strings.Contains(critEv.Note, "conditions=97 images=8500") {
		t.Fatalf("w-crit event note missing contributor/counts: %q", critEv.Note)
	}

	// Second sweep inside 30m cooldown must NOT emit duplicate events.
	now = now.Add(5 * time.Minute)
	_ = probetest.Drive(t, t.Context(), d, chk)
	if evs2 := nodeSizeWarningEvents(t, cs); len(evs2) != 2 {
		t.Fatalf("expected deduped events inside cooldown (2), got %d", len(evs2))
	}

	// Escalating w-warn -> crit (>=1MiB) must emit crit event immediately.
	reader.nodes[1] = makeLargeNode("w-warn", 97, 10, 1100*1024)
	now = now.Add(1 * time.Minute)
	_ = probetest.Drive(t, t.Context(), d, chk)
	if evs3 := nodeSizeWarningEvents(t, cs); len(evs3) != 3 {
		t.Fatalf("expected crit escalation event for w-warn (total 3), got %d", len(evs3))
	}

	// Verify third-party node annotations and conditions on CS were untouched.
	gotWarnNode, err := cs.CoreV1().Nodes().Get(t.Context(), "w-warn", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get w-warn: %v", err)
	}
	if len(gotWarnNode.Status.Conditions) != 97 || gotWarnNode.Annotations["thirdparty.io/big-blob"] == "" {
		t.Fatalf("third-party annotations/conditions were unexpectedly modified")
	}

	// Remove w-crit from cached nodes -> gauge series must be pruned cleanly.
	reader.nodes = reader.nodes[:2]
	_ = probetest.Drive(t, t.Context(), d, chk)
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_node_object_size_bytes", map[string]string{"node": "w-crit"}); ok {
		t.Fatalf("expected w-crit gauge series pruned after node removal")
	}
}
