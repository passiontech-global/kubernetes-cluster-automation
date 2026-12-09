// freeze_test.go — unit tests for L1 emergency freeze ConfigMap evaluation and
// 30s FreezeWatcher caching/fail-open/transient-preserve semantics (W17-P0-4).
package nodecoord

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
)

func TestEvaluateFreezeConfigMap(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

	cases := []struct {
		name    string
		cm      *corev1.ConfigMap
		wantAct bool
		wantExp bool
		wantErr bool
	}{
		{name: "nil", cm: nil},
		{name: "false", cm: &corev1.ConfigMap{Data: map[string]string{"freeze": "false"}}},
		{name: "true no expiry", cm: &corev1.ConfigMap{Data: map[string]string{"freeze": " True ", "reason": "ops"}}, wantAct: true},
		{name: "future expiry", cm: &corev1.ConfigMap{Data: map[string]string{"freeze": "true", "expiresAt": now.Add(5 * time.Minute).Format(time.RFC3339)}}, wantAct: true, wantExp: true},
		{name: "expired", cm: &corev1.ConfigMap{Data: map[string]string{"freeze": "true", "expiresAt": now.Add(-time.Second).Format(time.RFC3339)}}},
		{name: "malformed expiry", cm: &corev1.ConfigMap{Data: map[string]string{"freeze": "true", "expiresAt": "bogus"}}, wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st, err := EvaluateFreezeConfigMap(tc.cm, now)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr=%v", err, tc.wantErr)
			}
			if st.Active != tc.wantAct || st.HasExpiry != tc.wantExp {
				t.Fatalf("got %+v, want Active=%v HasExpiry=%v", st, tc.wantAct, tc.wantExp)
			}
		})
	}
}

func TestFreezeWatcherCache404ForbiddenAndTransientPreserve(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	cs := fake.NewSimpleClientset()

	w := &FreezeWatcher{
		Client: cs,
		Now:    func() time.Time { return now },
	}

	// 404 -> not frozen, no error.
	st, err := w.State(context.Background())
	if err != nil || st.Active {
		t.Fatalf("404 State = (%+v, %v), want inactive/nil", st, err)
	}

	// Create freeze ConfigMap with 2m expiry; still cached inactive for <30s.
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: DefaultFreezeNamespace, Name: FreezeConfigMapName},
		Data: map[string]string{
			"freeze":    "true",
			"expiresAt": now.Add(2 * time.Minute).Format(time.RFC3339),
			"reason":    "incident",
		},
	}
	if _, err := cs.CoreV1().ConfigMaps(DefaultFreezeNamespace).Create(context.Background(), cm, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(10 * time.Second)
	if st, err := w.State(context.Background()); err != nil || st.Active {
		t.Fatalf("within 30s cache expected inactive, got (%+v, %v)", st, err)
	}

	// Past 30s -> active.
	now = now.Add(25 * time.Second)
	st, err = w.State(context.Background())
	if err != nil || !st.Active || st.Reason != "incident" {
		t.Fatalf("past 30s expected active, got (%+v, %v)", st, err)
	}

	// Transient GET error preserves active freeze while unexpired.
	var failErr atomic.Pointer[error]
	e := errors.New("apiserver timeout")
	failErr.Store(&e)
	cs.PrependReactor("get", "configmaps", func(ktesting.Action) (bool, runtime.Object, error) {
		if ep := failErr.Load(); ep != nil && *ep != nil {
			return true, nil, *ep
		}
		return false, nil, nil
	})

	now = now.Add(35 * time.Second)
	st, err = w.State(context.Background())
	if err == nil || !st.Active {
		t.Fatalf("transient error must preserve active freeze + surface err, got (%+v, %v)", st, err)
	}

	// 403 Forbidden fails open cleanly with nil error.
	var forb error = apierrors.NewForbidden(schema.GroupResource{Resource: "configmaps"}, FreezeConfigMapName, errors.New("rbac denied"))
	failErr.Store(&forb)
	now = now.Add(10 * time.Second)
	st, err = w.State(context.Background())
	if err != nil || st.Active {
		t.Fatalf("403 Forbidden must fail open cleanly, got (%+v, %v)", st, err)
	}
}
