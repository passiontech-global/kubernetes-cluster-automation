// precheck_test.go — regression test for P1 #8: PrecheckOnly mode must NEVER
// execute R2 DELETEs, upsert status ConfigMaps, or send Telegram alerts, even
// in fallback mode when a fresh backup and expired backups coexist.
package kinebackup

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestPrecheckOnlyHasNoSideEffectsInFallbackFreshMode(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	r2 := newMockR2()
	r2.clock = func() time.Time { return now }
	// Fresh backup (< 24h) + expired backup (> 30d) that normal fallback would prune.
	r2.add("kine/kine-prod-20261227T110000Z.dump.age", 0.04, now, []byte("fresh"))
	r2.add("kine/kine-prod-20261001T000000Z.dump.age", 87, now, []byte("old-expired"))

	r2Srv := httptest.NewServer(r2)
	defer r2Srv.Close()

	var tgCalls atomic.Int32
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		tgCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer tgSrv.Close()

	cs := fake.NewClientset()
	secretsDir := setupSecretDir(t, "pgpass", "writer-ak", "writer-sk", "reader-ak", "reader-sk")

	var out, errOut bytes.Buffer
	err := Run(context.Background(), Config{
		ClusterName:         "prod",
		Namespace:           "kine-system",
		StatusConfigMap:     "kine-r2-backup-status",
		Mode:                "fallback",
		PrecheckOnly:        true,
		FallbackMaxAgeHours: 24,
		RetentionDays:       30,
		RetentionMinCount:   1,
		R2Bucket:            "backups",
		R2Endpoint:          r2Srv.URL,
		R2Prefix:            "kine/",
		SecretsDir:          secretsDir,
		ScratchDir:          t.TempDir(),
		Kube:                cs,
		HTTPClient:          r2Srv.Client(),
		TelegramAPIBase:     tgSrv.URL,
		TelegramBotToken:    "tok",
		TelegramChatID:      "123",
		Now:                 func() time.Time { return now },
		Out:                 &out,
		ErrOut:              &errOut,
	})
	if err != nil {
		t.Fatalf("PrecheckOnly Run returned error: %v", err)
	}

	// Assert ZERO R2 DELETEs.
	r2.mu.Lock()
	reqs := append([]string(nil), r2.requests...)
	objCount := len(r2.objects)
	r2.mu.Unlock()
	for _, req := range reqs {
		if strings.HasPrefix(req, "DELETE ") {
			t.Fatalf("PrecheckOnly performed R2 DELETE: %s (all: %v)", req, reqs)
		}
	}
	if objCount != 2 {
		t.Fatalf("PrecheckOnly altered R2 object count = %d, want 2", objCount)
	}

	// Assert ZERO ConfigMaps created.
	cms, err := cs.CoreV1().ConfigMaps("kine-system").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(cms.Items) != 0 {
		t.Fatalf("PrecheckOnly upserted status ConfigMap: %+v", cms.Items)
	}

	// Assert ZERO Telegram sends.
	if tgCalls.Load() != 0 {
		t.Fatalf("PrecheckOnly sent %d Telegram notifications, want 0", tgCalls.Load())
	}
}
