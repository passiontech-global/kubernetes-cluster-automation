package resources

import (
	"strings"
	"testing"

	"github.com/go-logr/logr"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func TestFetchDriftRefsM4RecoversPanic(t *testing.T) {
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("get", "configmaps", func(ktesting.Action) (bool, runtime.Object, error) {
		panic("boom-cm-get")
	})
	cs.PrependReactor("get", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
		panic("boom-sec-get")
	})
	d := probetest.NewDeps(cs, probetest.OpDyn())
	ctx := probefw.WithSweepSnapshot(t.Context(), d)

	if _, err := fetchDriftRefs(ctx, d, logr.Discard(), driftFetchOpts{CheckTag: "test-cm"},
		map[driftObjRef]bool{{ns: "apps", name: "c1"}: true}, nil); err == nil || !strings.Contains(err.Error(), "panic fetching configmap apps/c1") {
		t.Fatalf("expected recovered configmap panic error, got %v", err)
	}

	if _, err := fetchDriftRefs(ctx, d, logr.Discard(), driftFetchOpts{CheckTag: "test-sec"},
		nil, map[driftObjRef]bool{{ns: "apps", name: "s1"}: true}); err == nil || !strings.Contains(err.Error(), "panic fetching secret apps/s1") {
		t.Fatalf("expected recovered secret panic error, got %v", err)
	}
}
