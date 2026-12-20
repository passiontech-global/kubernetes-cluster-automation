// census_services_test.go — Wave 19 (#10) ClusterCensus Services reflector
// and EndpointSlice NodeName projection tests (including 403 Forbidden status).
package kubeutil

import (
	"context"
	"fmt"
	"testing"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"
)

func TestClusterCensusServicesAndEndpointNodeName(t *testing.T) {
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "gw"},
		Spec: corev1.ServiceSpec{
			Type:                  corev1.ServiceTypeLoadBalancer,
			ExternalTrafficPolicy: corev1.ServiceExternalTrafficPolicyLocal,
			HealthCheckNodePort:   32100,
		},
	}
	eps := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "prod",
			Name:      "gw-1",
			Labels:    map[string]string{discoveryv1.LabelServiceName: "gw"},
		},
		Endpoints: []discoveryv1.Endpoint{{
			Addresses:  []string{"10.244.0.9"},
			NodeName:   ptr.To("worker-1"),
			Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
		}},
	}
	cs := fake.NewClientset(svc, eps)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cc := NewClusterCensus(cs, nil)
	cc.Start(ctx)

	svcs, ok, forb := cc.ServicesWithStatus(ctx)
	if !ok || forb || len(svcs) != 1 {
		t.Fatalf("ServicesWithStatus = (%v, ok=%v, forb=%v), want 1 service", svcs, ok, forb)
	}
	if svcs[0].HealthCheckNodePort != 32100 || svcs[0].ExternalTrafficPolicy != corev1.ServiceExternalTrafficPolicyLocal {
		t.Fatalf("unexpected projected service: %+v", svcs[0])
	}

	slices, ok, forb := cc.EndpointSlicesWithStatus(ctx)
	if !ok || forb || len(slices) != 1 || len(slices[0].Endpoints) != 1 {
		t.Fatalf("EndpointSlicesWithStatus = (%v, ok=%v, forb=%v)", slices, ok, forb)
	}
	if slices[0].Endpoints[0].NodeName != "worker-1" {
		t.Fatalf("Endpoint NodeName = %q, want worker-1", slices[0].Endpoints[0].NodeName)
	}
}

func TestClusterCensusServicesForbiddenStatus(t *testing.T) {
	cs := fake.NewClientset()
	cs.PrependReactor("list", "services", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "services"}, "", fmt.Errorf("denied"))
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cc := NewClusterCensus(cs, nil)
	cc.Start(ctx)

	_, ok, forb := cc.ServicesWithStatus(ctx)
	if ok || !forb {
		t.Fatalf("expected (ok=false, forbidden=true), got (ok=%v, forbidden=%v)", ok, forb)
	}
}
