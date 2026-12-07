package heal

import (
	json "encoding/json/v2"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/testhelp"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

func TestCapturePodForensicsPreviousLogsEventsAndNoSecretRead(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "api-0"},
		Spec: corev1.PodSpec{
			NodeName:   "worker-1",
			Containers: []corev1.Container{{Name: "api", Image: "ghcr.io/org/api:v1"}},
		},
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "db-creds"},
		Data:       map[string][]byte{"password": []byte("never-read-this-secret-body")},
	}
	warnOld := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "apps", Name: "ev-warn-old"},
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "api-0"},
		Type:           corev1.EventTypeWarning,
		Reason:         "BackOff",
		Message:        "Back-off restarting failed container password=supersecret",
		LastTimestamp:  metav1.NewTime(now.Add(-5 * time.Minute)),
	}
	warnNew := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "apps", Name: "ev-warn-new"},
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "api-0"},
		Type:           corev1.EventTypeWarning,
		Reason:         "Unhealthy",
		Message:        "Readiness probe failed token=ghp_1234567890abcdef12345678",
		LastTimestamp:  metav1.NewTime(now.Add(-1 * time.Minute)),
	}
	normalEv := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "apps", Name: "ev-norm"},
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "api-0"},
		Type:           corev1.EventTypeNormal,
		Reason:         "Pulled",
		Message:        "Successfully pulled image",
		LastTimestamp:  metav1.NewTime(now),
	}

	cs := fake.NewSimpleClientset(pod, secret, warnOld, warnNew, normalEv)
	cs.PrependReactor("get", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
		t.Fatal("CapturePodForensics must NEVER read Secrets")
		return true, nil, nil
	})
	cs.PrependReactor("list", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
		t.Fatal("CapturePodForensics must NEVER list Secrets")
		return true, nil, nil
	})
	// Exceed 4 KiB log cap + include sensitive credential to prove tail cap & redaction.
	bigLog := strings.Repeat("old-log-line\n", 400) +
		"FATAL dial https://admin:s3cr3tpass@db.internal:5432/prod Bearer secretbearer123\n"
	cs.PrependReactor("get", "pods", testhelp.ProbeLogReactor(bigLog, nil))

	fb := CapturePodForensics(t.Context(), cs, pod, now)
	if fb == nil {
		t.Fatal("expected non-nil ForensicBundle")
	}
	prevLog, ok := fb.Snippets["previous_logs"]
	if !ok || prevLog == "" {
		t.Fatalf("expected previous_logs snippet, got %+v", fb.Snippets)
	}
	if len(prevLog) > ForensicPodLogMaxBytes {
		t.Fatalf("previous_logs len = %d > %d", len(prevLog), ForensicPodLogMaxBytes)
	}
	if !strings.Contains(prevLog, "FATAL dial") {
		t.Fatalf("expected newest tail line preserved in previous_logs, got %q", prevLog)
	}
	if strings.Contains(prevLog, "s3cr3tpass") || strings.Contains(prevLog, "secretbearer123") {
		t.Fatalf("secret leaked in previous_logs: %q", prevLog)
	}

	evText := fb.Snippets["warning_events"]
	if !strings.Contains(evText, "Unhealthy") || !strings.Contains(evText, "BackOff") {
		t.Fatalf("expected warning events in warning_events, got %q", evText)
	}
	if strings.Contains(evText, "Pulled") {
		t.Fatalf("Normal event leaked into warning_events: %q", evText)
	}
	if strings.Contains(evText, "supersecret") || strings.Contains(evText, "ghp_1234567890abcdef12345678") {
		t.Fatalf("secret leaked in warning_events: %q", evText)
	}
	// Newest warning event appears before older one.
	if strings.Index(evText, "Unhealthy") > strings.Index(evText, "BackOff") {
		t.Fatalf("expected newest warning event first, got %q", evText)
	}
}

func TestCapturePodForensicsTwoSecondTimeoutSafety(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Hang until the client's 2s capture deadline cancels the HTTP request.
		<-r.Context().Done()
	}))
	defer srv.Close()

	cs, err := kubernetes.NewForConfig(&rest.Config{
		Host: srv.URL,
	})
	if err != nil {
		t.Fatalf("kubernetes.NewForConfig: %v", err)
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "wedged"},
		Spec: corev1.PodSpec{
			NodeName:   "worker-1",
			Containers: []corev1.Container{{Name: "app", Image: "ghcr.io/org/app:v1"}},
		},
	}

	start := time.Now()
	fb := CapturePodForensics(t.Context(), cs, pod, start)
	elapsed := time.Since(start)
	if elapsed > 4*time.Second {
		t.Fatalf("CapturePodForensics took %s, expected hard ~2s timeout cap", elapsed)
	}
	if fb != nil {
		t.Fatalf("expected nil bundle when all capture calls timed out, got %+v", fb)
	}
}

func TestCaptureManagedFieldsSummaryConflictsAndRedaction(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	ts1 := metav1.NewTime(now.Add(-5 * time.Minute))
	ts2 := metav1.NewTime(now.Add(-1 * time.Minute))
	obj := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps",
			Name:      "cfg",
			ManagedFields: []metav1.ManagedFieldsEntry{
				{
					Manager:   "helm-controller",
					Operation: metav1.ManagedFieldsOperationApply,
					Time:      &ts1,
					FieldsV1:  &metav1.FieldsV1{Raw: []byte(`{"f:data":{},"f:metadata":{"f:annotations":{}}}`)},
				},
				{
					Manager:   "node-automation-controller",
					Operation: metav1.ManagedFieldsOperationUpdate,
					Time:      &ts2,
					FieldsV1:  &metav1.FieldsV1{Raw: []byte(`{"f:data":{},"f:token=ghp_1234567890abcdef12345678":{}}`)},
				},
			},
		},
	}

	fb := CaptureManagedFieldsSummary(obj, now)
	if fb == nil {
		t.Fatal("expected non-nil managed fields summary")
	}
	if !strings.Contains(fb.Snippets["managed_fields"], "helm-controller") ||
		!strings.Contains(fb.Snippets["managed_fields"], "node-automation-controller") {
		t.Fatalf("expected managers in managed_fields snippet: %+v", fb.Snippets)
	}
	if !strings.Contains(fb.Snippets["managed_fields_conflicts"], "root:f:data -> helm-controller, node-automation-controller") {
		t.Fatalf("expected conflict diff on root:f:data, got %q", fb.Snippets["managed_fields_conflicts"])
	}
	if strings.Contains(fb.Snippets["managed_fields"], "ghp_1234567890abcdef12345678") {
		t.Fatalf("secret leaked in managed_fields snippet: %q", fb.Snippets["managed_fields"])
	}

	if CaptureManagedFieldsSummary(nil, now) != nil {
		t.Fatal("expected nil for nil object")
	}
}

func TestEscalationForensicsBoundedRedactionAndJSONDelivery(t *testing.T) {
	t.Parallel()

	var (
		mu        sync.Mutex
		rawBodies []string
		received  []EscalationEvent
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var ev EscalationEvent
		if err := json.Unmarshal(body, &ev); err != nil {
			t.Errorf("unmarshal escalation: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		rawBodies = append(rawBodies, string(body))
		received = append(received, ev)
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	pol := NewPolicy()
	if err := pol.ConfigureEscalation(EscalationConfig{WebhookURL: srv.URL}); err != nil {
		t.Fatalf("ConfigureEscalation: %v", err)
	}

	// 1. Nil Forensics -> omitted in JSON for backwards compatibility.
	pol.Escalate(t.Context(), EscalationEvent{
		SourceModule:    "test-mod",
		Severity:        "warning",
		GuardrailReason: "no_forensics",
		TargetKind:      "Node",
		TargetName:      "w1",
		EvidenceSummary: "plain summary",
	})

	// 2. Oversized (>16 KiB) + secret-bearing Forensics -> redacted & clamped <= 16 KiB.
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	fb := httpx.NewForensicBundle("pod", "apps/web", "worker-1", now)
	fb.Snippets = map[string]string{
		"a_logs": "Bearer topsecretbearer123456 " + strings.Repeat("🔥", 6000),
		"b_more": "password=mysecretpass " + strings.Repeat("x", 8000),
	}
	pol.Escalate(t.Context(), EscalationEvent{
		SourceModule:    "test-mod",
		Severity:        "critical",
		GuardrailReason: "with_forensics",
		TargetKind:      "Pod",
		TargetNamespace: "apps",
		TargetName:      "web",
		EvidenceSummary: "crashloop",
		Forensics:       fb,
	})
	pol.ShutdownEscalation(t.Context())

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 2 {
		t.Fatalf("expected 2 deliveries, got %d", len(received))
	}
	if strings.Contains(rawBodies[0], `"forensics"`) {
		t.Fatalf("expected nil Forensics omitted from JSON payload, got %s", rawBodies[0])
	}
	if received[0].Forensics != nil {
		t.Fatalf("expected nil Forensics on first payload, got %+v", received[0].Forensics)
	}

	gotFB := received[1].Forensics
	if gotFB == nil {
		t.Fatal("expected Forensics delivered on second payload")
	}
	if !gotFB.Truncated {
		t.Fatal("expected Truncated=true on oversized ForensicBundle")
	}
	totalBytes := 0
	for k, v := range gotFB.Snippets {
		totalBytes += len(v)
		if !utf8.ValidString(v) {
			t.Fatalf("snippet %q invalid UTF-8", k)
		}
		if strings.Contains(v, "topsecretbearer123456") || strings.Contains(v, "mysecretpass") {
			t.Fatalf("secret leaked in snippet %q: %q", k, v)
		}
	}
	if totalBytes > httpx.ForensicMaxBytes {
		t.Fatalf("total forensic snippet bytes = %d > %d", totalBytes, httpx.ForensicMaxBytes)
	}
}

func TestCaptureTargetBreakerForensicsNamespacedAndWarningFieldSelector(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	warnEv := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "prod", Name: "ev-hr-warn"},
		InvolvedObject: corev1.ObjectReference{Kind: "HelmRelease", Namespace: "prod", Name: "app-hr"},
		Type:           corev1.EventTypeWarning,
		Reason:         "ReconciliationFailed",
		Message:        "helm upgrade failed",
		LastTimestamp:  metav1.NewTime(now.Add(-time.Minute)),
	}
	cs := fake.NewSimpleClientset(warnEv)
	var eventFieldSelectors []string
	cs.PrependReactor("get", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
		t.Fatal("CaptureTargetBreakerForensics must NEVER call Nodes().Get for namespaced target prod/app-hr")
		return true, nil, nil
	})
	cs.PrependReactor("list", "events", func(a ktesting.Action) (bool, runtime.Object, error) {
		if la, ok := a.(ktesting.ListAction); ok {
			eventFieldSelectors = append(eventFieldSelectors, la.GetListRestrictions().Fields.String())
		}
		return false, nil, nil
	})

	fb := CaptureTargetBreakerForensics(t.Context(), cs, "helmrelease-unlocker", "prod/app-hr", "max_attempts", now)
	if fb == nil {
		t.Fatal("expected non-nil ForensicBundle for namespaced target")
	}
	if fb.Node != "" {
		t.Fatalf("expected empty Node for namespaced non-pod target, got %q", fb.Node)
	}
	if !strings.Contains(fb.Snippets["breaker_trip"], "target=prod/app-hr") {
		t.Fatalf("expected breaker_trip snippet, got %+v", fb.Snippets)
	}
	if !strings.Contains(fb.Snippets["warning_events"], "ReconciliationFailed") {
		t.Fatalf("expected namespaced warning_events snippet, got %+v", fb.Snippets)
	}
	if len(eventFieldSelectors) == 0 || !strings.Contains(eventFieldSelectors[0], "type=Warning") ||
		!strings.Contains(eventFieldSelectors[0], "involvedObject.name=app-hr") {
		t.Fatalf("expected FieldSelector with type=Warning and involvedObject.name=app-hr, got %v", eventFieldSelectors)
	}

	// CapturePartitionForensics also includes type=Warning in cluster-wide event list.
	eventFieldSelectors = nil
	_ = CapturePartitionForensics(t.Context(), cs, PartitionGuardSignal{Reason: "not_ready", Affected: 2, Total: 3}, now)
	if len(eventFieldSelectors) == 0 || !strings.Contains(eventFieldSelectors[0], "type=Warning") {
		t.Fatalf("expected partition forensics event list to filter type=Warning, got %v", eventFieldSelectors)
	}
}
