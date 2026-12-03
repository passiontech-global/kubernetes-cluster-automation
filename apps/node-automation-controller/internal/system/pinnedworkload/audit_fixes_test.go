package pinnedworkload

import (
	"context"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

type stubDSReader struct {
	ds *appsv1.DaemonSet
}

func (s stubDSReader) Get(_ context.Context, _ client.ObjectKey, obj client.Object, _ ...client.GetOption) error {
	*obj.(*appsv1.DaemonSet) = *s.ds.DeepCopy()
	return nil
}

func TestR14DaemonSetUnsettledSkipsConfirmDirectGet(t *testing.T) {
	ds := &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "konnectivity-agent", Generation: 2},
		Status:     appsv1.DaemonSetStatus{ObservedGeneration: 1},
	}
	cs := fake.NewSimpleClientset(ds)
	_, err := DaemonSetSpec{
		CS:         cs,
		Reader:     stubDSReader{ds: ds},
		Namespace:  "kube-system",
		Name:       "konnectivity-agent",
		Container:  "konnectivity-agent",
		NoDriftLog: "ok",
		PatchLog:   "patched",
		Drifted:    func(*appsv1.DaemonSet) bool { return true },
		Settled:    func(d *appsv1.DaemonSet) bool { return d.Generation == d.Status.ObservedGeneration },
		Patch:      []byte(`{}`),
	}.Reconcile(t.Context())
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	for _, act := range cs.Actions() {
		if act.GetVerb() == "get" && act.GetResource().Resource == "daemonsets" {
			t.Fatal("unsettled cached DaemonSet must skip direct CS.Get confirm")
		}
	}
}
