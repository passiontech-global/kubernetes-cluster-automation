package externalsecretnudge

import (
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	kfake "k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestH20SkeletonSecretPopulatedAfterIndexDoesNotDeleteAndPinsRV(t *testing.T) {
	t.Run("populated_secret_not_deleted_even_with_stale_skeleton_cache", func(t *testing.T) {
		es := esObj("apps", "es-pop", "False", time.Hour)
		es.SetUID("es-uid-pop")
		es.SetResourceVersion("5")
		esStoreRef(es, "ClusterSecretStore", "css1")

		// Live Secret now has Data populated (same UID, newer state).
		liveSec := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:       "apps",
				Name:            "es-pop",
				UID:             types.UID("sec-uid-pop"),
				ResourceVersion: "11",
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: "external-secrets.io/v1",
					Kind:       "ExternalSecret",
					Name:       "es-pop",
					UID:        "es-uid-pop",
				}},
			},
			Data: map[string][]byte{"token": []byte("live-secret")},
		}
		dyn := newDynFake(es)
		cs := kfake.NewSimpleClientset(liveSec)
		n := &externalSecretNudge{
			queue:      "externalsecret-nudge",
			cs:         cs,
			dyn:        dyn,
			storeReady: map[string]bool{"ClusterSecretStore//css1": true},
			// Simulate stale RV="0" index + cached skeleton verdict.
			secretIndexOK: map[string]bool{"apps": true},
			secretIndex: map[string]secretMeta{
				"apps/es-pop": {uid: "sec-uid-pop", rv: "10"},
			},
			secretVerdicts: map[string]esSecretVerdict{
				"apps/es-pop": {
					esRV:        "5",
					targetName:  "es-pop",
					secretUID:   "sec-uid-pop",
					secretRV:    "10",
					skeleton:    true,
					skeletonUID: "sec-uid-pop",
				},
			},
		}
		beforeErr := testutil.QueueErrorCount(t, n.queue)
		n.deleteEmptySkeletonSecret(ctx, es, time.Now())
		if got := testutil.QueueErrorCount(t, n.queue) - beforeErr; got != 0 {
			t.Fatalf("unexpected queue error delta = %v, want 0", got)
		}
		if _, err := cs.CoreV1().Secrets("apps").Get(ctx, "es-pop", metav1.GetOptions{}); err != nil {
			t.Fatalf("live populated Secret was deleted: %v", err)
		}
	})

	t.Run("rv_precondition_pinned_and_409_conflict_skips_without_incerror", func(t *testing.T) {
		es := esObj("apps", "es-race", "False", time.Hour)
		es.SetUID("es-uid-race")
		es.SetResourceVersion("7")
		esStoreRef(es, "ClusterSecretStore", "css1")

		skeleton := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:       "apps",
				Name:            "es-race",
				UID:             types.UID("sec-uid-race"),
				ResourceVersion: "42",
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: "external-secrets.io/v1",
					Kind:       "ExternalSecret",
					Name:       "es-race",
					UID:        "es-uid-race",
				}},
			},
		}
		dyn := newDynFake(es)
		cs := kfake.NewSimpleClientset(skeleton)
		var gotRV string
		cs.PrependReactor("delete", "secrets", func(a ktesting.Action) (bool, runtime.Object, error) {
			opts := a.(ktesting.DeleteAction).GetDeleteOptions()
			if opts.Preconditions != nil && opts.Preconditions.ResourceVersion != nil {
				gotRV = *opts.Preconditions.ResourceVersion
			}
			return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "secrets"}, "es-race", nil)
		})
		n := &externalSecretNudge{
			queue:      "externalsecret-nudge",
			cs:         cs,
			dyn:        dyn,
			storeReady: map[string]bool{"ClusterSecretStore//css1": true},
		}
		beforeErr := testutil.QueueErrorCount(t, n.queue)
		n.deleteEmptySkeletonSecret(ctx, es, time.Now())
		if gotRV != "42" {
			t.Fatalf("delete Preconditions.ResourceVersion = %q, want 42", gotRV)
		}
		if got := testutil.QueueErrorCount(t, n.queue) - beforeErr; got != 0 {
			t.Fatalf("409 Conflict must not IncError, delta = %v", got)
		}
	})
}

func TestL12EsNudgeStampFutureSkewBounded(t *testing.T) {
	now := time.Now()
	esFarFuture := esObj("apps", "es-far-future", "False", time.Hour)
	esStoreRef(esFarFuture, "ClusterSecretStore", "css1")
	esFarFuture.SetAnnotations(map[string]string{
		esLastNudgeAnno: now.Add(10 * time.Minute).UTC().Format(time.RFC3339),
	})

	esMinorSkew := esObj("apps", "es-minor-skew", "False", time.Hour)
	esStoreRef(esMinorSkew, "ClusterSecretStore", "css1")
	esMinorSkew.SetAnnotations(map[string]string{
		esLastNudgeAnno: now.Add(30 * time.Second).UTC().Format(time.RFC3339),
	})

	dyn := newDynFake(esFarFuture, esMinorSkew)
	n := newNudge(dyn)
	n.storeReady = map[string]bool{"ClusterSecretStore//css1": true}
	if err := n.nudge(ctx, true, true); err != nil {
		t.Fatalf("nudge: %v", err)
	}
	if got := esAnnotation(t, dyn, externalSecretGVRs[0], "apps", "es-far-future", esForceSyncAnno); got == "" {
		t.Fatal("far-future nudge stamp (>1m ahead) must not freeze cooldown forever")
	}
	if got := esAnnotation(t, dyn, externalSecretGVRs[0], "apps", "es-minor-skew", esForceSyncAnno); got != "" {
		t.Fatalf("minor clock skew (<=1m ahead) should still respect cooldown, got force-sync=%q", got)
	}
}
