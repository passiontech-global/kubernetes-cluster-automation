// persisted_test.go — the first-seen→min-age window contract of
// Persisted: a fresh key stamps and stays inside the window, a
// tracked key counts only once now-first >= minAge, and keys track
// independently.
package probefw

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
)

func TestPersistedAnnoPatchFunc(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	cs := fake.NewSimpleClientset()
	obj := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "cm1"}}

	t.Run("executes patch callback when allowed", func(t *testing.T) {
		d := &Deps{CS: cs, Policy: &heal.Policy{}}
		var called bool
		fn := d.PersistedAnnoPatchFunc("test-mod", obj, "stamp", now,
			func(pctx context.Context, data []byte) error {
				called = true
				if heal.ModuleFromContext(pctx) != "test-mod" {
					t.Fatalf("module = %q, want test-mod", heal.ModuleFromContext(pctx))
				}
				return nil
			})
		if err := fn(t.Context(), []byte(`{}`)); err != nil {
			t.Fatalf("fn() error = %v", err)
		}
		if !called {
			t.Fatal("expected patch callback to execute")
		}
	})

	t.Run("returns ErrHealSuppressed on dry-run", func(t *testing.T) {
		pol := &heal.Policy{}
		pol.ConfigureDryRun(true, nil)
		d := &Deps{CS: cs, Policy: pol}
		var called bool
		fn := d.PersistedAnnoPatchFunc("test-mod", obj, "stamp", now,
			func(context.Context, []byte) error {
				called = true
				return nil
			})
		err := fn(t.Context(), []byte(`{}`))
		if !errors.Is(err, ErrHealSuppressed) {
			t.Fatalf("err = %v, want ErrHealSuppressed", err)
		}
		if called {
			t.Fatal("patch callback must not run under dry-run")
		}
	})
}

func TestPersistedWindow(t *testing.T) {
	var fs state.FirstSeenLedger
	now := time.Now()
	const minAge = 5 * time.Minute
	log := logr.Discard()

	// First sight: stamps the key and reports inside the window.
	if Persisted(&fs, "sig/one", now, minAge, log) {
		t.Fatal("first sight reported persisted")
	}
	// Tracked but younger than minAge — still inside the window.
	if Persisted(&fs, "sig/one", now.Add(minAge-time.Second), minAge, log) {
		t.Fatal("in-window observation reported persisted")
	}
	// age == minAge counts.
	if !Persisted(&fs, "sig/one", now.Add(minAge), minAge, log) {
		t.Fatal("age >= minAge did not report persisted")
	}
	// A different key tracks independently — first sight even now.
	if Persisted(&fs, "sig/two", now.Add(2*minAge), minAge, log) {
		t.Fatal("fresh second key reported persisted")
	}
}
