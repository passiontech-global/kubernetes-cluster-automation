// dryrun_test.go — regression coverage for dry-run / self-heal suppression in bootwebhooks.
package bootwebhooks

import (
	"sync/atomic"
	"testing"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
)

func TestBootWebhooksDryRunSuppressesPatch(t *testing.T) {
	heal.ConfigureDryRun(false, map[string]bool{"webhook-guard": true})
	t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })

	cfg := vwc()
	cs := k8sfake.NewSimpleClientset(cfg)
	var patches atomic.Int32
	cs.PrependReactor("patch", "validatingwebhookconfigurations", func(clienttesting.Action) (bool, runtime.Object, error) {
		patches.Add(1)
		return false, nil, nil
	})
	snap := &guardstate.Snapshot{
		G:   &guardstate.Guard{CS: cs, Queue: "webhook-guard"},
		VWC: &admissionv1.ValidatingWebhookConfigurationList{Items: []admissionv1.ValidatingWebhookConfiguration{*cfg}},
	}
	if err := Sweep(heal.WithModule(t.Context(), "webhook-guard"), snap); err != nil {
		t.Fatalf("Sweep under dry-run: %v", err)
	}
	if patches.Load() != 0 {
		t.Fatalf("expected 0 VWC patches under dry-run, got %d", patches.Load())
	}
}
