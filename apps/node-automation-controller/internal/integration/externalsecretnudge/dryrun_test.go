// dryrun_test.go — regression coverage for dry-run / self-heal enforcement on
// externalsecretnudge force-sync patches and empty-skeleton Secret deletes.
package externalsecretnudge

import (
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	kfake "k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestForceSyncNudgeDryRun(t *testing.T) {
	now := time.Now()
	css := cssObj("onepassword", "True")
	es := esObj("apps", "db-creds", "False", time.Hour)
	esStoreRef(es, "ClusterSecretStore", "onepassword")
	es.SetAnnotations(map[string]string{kube.AnnoSelfHeal: "audit"})

	skeleton := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps",
			Name:      "db-creds",
			UID:       "skel-uid",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "external-secrets.io/v1",
				Kind:       "ExternalSecret",
				Name:       "db-creds",
				Controller: ptrBool(true),
			}},
		},
	}

	dyn := testutil.NewDynamicClient(css, es)
	cs := kfake.NewSimpleClientset(skeleton)
	var writes atomic.Int32
	for _, v := range []string{"delete", "patch"} {
		dyn.PrependReactor(v, "*", func(ktesting.Action) (bool, runtime.Object, error) {
			writes.Add(1)
			return false, nil, nil
		})
		cs.PrependReactor(v, "*", func(ktesting.Action) (bool, runtime.Object, error) {
			writes.Add(1)
			return false, nil, nil
		})
	}

	n := &externalSecretNudge{
		cs:    cs,
		dyn:   dyn,
		queue: "externalsecret-nudge",
		now:   shared.NewClock(func() time.Time { return now }),
	}
	if err := n.nudge(t.Context(), true, true); err != nil {
		t.Fatalf("nudge: %v", err)
	}
	if writes.Load() != 0 {
		t.Fatalf("expected 0 writes under self-heal=audit, got %d", writes.Load())
	}
	if _, err := cs.CoreV1().Secrets("apps").Get(t.Context(), "db-creds", metav1.GetOptions{}); err != nil {
		t.Fatalf("empty skeleton secret deleted under self-heal=audit: %v", err)
	}

	heal.ConfigureDryRun(false, map[string]bool{"externalsecret-nudge": true})
	t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })
	es.SetAnnotations(nil)
	dyn2 := testutil.NewDynamicClient(css, es)
	cs2 := kfake.NewSimpleClientset(skeleton)
	writes.Store(0)
	for _, v := range []string{"delete", "patch"} {
		dyn2.PrependReactor(v, "*", func(ktesting.Action) (bool, runtime.Object, error) {
			writes.Add(1)
			return false, nil, nil
		})
		cs2.PrependReactor(v, "*", func(ktesting.Action) (bool, runtime.Object, error) {
			writes.Add(1)
			return false, nil, nil
		})
	}
	n2 := &externalSecretNudge{
		cs:    cs2,
		dyn:   dyn2,
		queue: "externalsecret-nudge",
		now:   shared.NewClock(func() time.Time { return now }),
	}
	if err := n2.nudge(heal.WithModule(t.Context(), "externalsecret-nudge"), true, true); err != nil {
		t.Fatalf("nudge dry-run: %v", err)
	}
	if writes.Load() != 0 {
		t.Fatalf("expected 0 writes under dry-run module, got %d", writes.Load())
	}
}

func ptrBool(v bool) *bool { return &v }
