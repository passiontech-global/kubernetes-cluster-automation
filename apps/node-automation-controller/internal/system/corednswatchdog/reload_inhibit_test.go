// reload_inhibit_test.go — unit tests for P0-3 CoreDNS
// coredns_reload_failed_total single-pass scraping, restart/eviction
// inhibition, metric lifecycle, and 30m-deduped CoreDNSReloadFailed Events.
package corednswatchdog

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

type captureSink struct {
	buf *bytes.Buffer
}

func (s captureSink) Init(logr.RuntimeInfo) {}
func (s captureSink) Enabled(int) bool      { return true }
func (s captureSink) Info(_ int, msg string, keysAndValues ...any) {
	s.buf.WriteString(msg)
	for _, kv := range keysAndValues {
		_ = kv
	}
	s.buf.WriteByte('\n')
}
func (s captureSink) Error(err error, msg string, _ ...any) {
	s.buf.WriteString(msg)
	if err != nil {
		s.buf.WriteString(": " + err.Error())
	}
	s.buf.WriteByte('\n')
}
func (s captureSink) WithValues(...any) logr.LogSink { return s }
func (s captureSink) WithName(string) logr.LogSink   { return s }

func TestScrapeMetricsSinglePassPanicsAndReloadFailed(t *testing.T) {
	var hits atomic.Int32
	body := strings.Join([]string{
		`# TYPE coredns_panics_total counter`,
		`coredns_panics_total{zone="cluster.local"} 2`,
		`# TYPE coredns_reload_failed_total counter`,
		`coredns_reload_failed_total{reason="parse"} 3 1700000000`,
		`coredns_reload_failed_total_ignored{x="1"} 99`,
		`coredns_reload_failed_total{reason="nan"} NaN`,
	}, "\n") + "\n"

	w := &coreDNSWatchdog{
		http: &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				hits.Add(1)
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(body)),
				}, nil
			}),
		},
	}

	m, ok := w.scrapeMetrics(t.Context(), "10.0.0.5")
	if !ok {
		t.Fatal("scrapeMetrics returned ok=false, want true")
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 HTTP RTT, got %d", hits.Load())
	}
	if m.panics != 2 {
		t.Fatalf("panics = %v, want 2", m.panics)
	}
	if m.reloadFailed != 3 {
		t.Fatalf("reloadFailed = %v, want 3", m.reloadFailed)
	}
}

func TestReloadFailedInhibitsPodDeletionAndRolloutRestart(t *testing.T) {
	now := time.Date(2026, 12, 3, 14, 0, 0, 0, time.UTC)
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: corednsNS, Name: "coredns"},
		Data:       map[string]string{"Corefile": ".:53 {\n  broken_directive\n}\n"},
	}

	t.Run("partial stale fleet inhibits pod eviction", func(t *testing.T) {
		cs := fake.NewSimpleClientset(
			cdnsPod("cdns-a", "10.0.0.1"),
			cdnsPod("cdns-b", "10.0.0.2"),
			cdnsDeployment(2, 2, nil),
			cm.DeepCopy(),
		)
		w := newCDNSWatchdog(cs)
		w.now = func() time.Time { return now }
		w.queue = "coredns-stale-watchdog"
		w.logHitFn = func(_ context.Context, pod string) string {
			if pod == "cdns-a" {
				return "Failed to watch *v1.Endpoints: Unauthorized"
			}
			return ""
		}
		w.metricsFn = func(_ context.Context, podIP string) (podMetrics, bool) {
			if podIP == "10.0.0.2" {
				return podMetrics{reloadFailed: 1}, true
			}
			return podMetrics{}, true
		}

		var logBuf bytes.Buffer
		lctx := logf.IntoContext(t.Context(), logr.New(captureSink{buf: &logBuf}))

		// Two runs push cdns-a past corednsStreakMax=2.
		for range 2 {
			if err := w.run(lctx); err != nil {
				t.Fatalf("run: %v", err)
			}
		}

		if !testutil.PodExists(t, cs, corednsNS, "cdns-a") {
			t.Fatal("cdns-a was deleted despite coredns_reload_failed_total > 0")
		}
		if !strings.Contains(logBuf.String(), "SKIP recovery: CoreDNS Corefile reload failed — refusing to restart pods running last-good config") {
			t.Fatalf("expected skip log message, got:\n%s", logBuf.String())
		}

		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_coredns_reload_failed", map[string]string{"pod": "cdns-b"}); !ok || v != 1 {
			t.Fatalf("node_automation_coredns_reload_failed{pod=cdns-b} = (%v, %v), want (1, true)", v, ok)
		}
		events, err := cs.EventsV1().Events(corednsNS).List(t.Context(), metav1.ListOptions{})
		if err != nil {
			t.Fatalf("list events: %v", err)
		}
		if len(events.Items) != 1 || events.Items[0].Reason != corednsReloadFailedEventReason {
			t.Fatalf("expected 1 CoreDNSReloadFailed Warning event (30m deduped), got %+v", events.Items)
		}

		// ConfigMap must never be touched.
		for _, act := range cs.Actions() {
			if act.GetResource().Resource == "configmaps" && act.GetVerb() != "get" && act.GetVerb() != "list" {
				t.Fatalf("unexpected mutating action on configmaps: %s", act.GetVerb())
			}
		}
	})

	t.Run("whole fleet stale inhibits Deployment rollout-restart and clears metric on recovery", func(t *testing.T) {
		p1 := cdnsPod("cdns-a", "10.0.0.1")
		p1.UID = types.UID("uid-a")
		p2 := cdnsPod("cdns-b", "10.0.0.2")
		p2.UID = types.UID("uid-b")
		cs := fake.NewSimpleClientset(p1, p2, cdnsDeployment(2, 2, nil), cm.DeepCopy())
		w := newCDNSWatchdog(cs)
		w.now = func() time.Time { return now }
		w.queue = "coredns-stale-watchdog"

		reloadFailing := true
		w.metricsFn = func(_ context.Context, podIP string) (podMetrics, bool) {
			if reloadFailing && podIP == "10.0.0.1" {
				return podMetrics{panics: 2, reloadFailed: 2}, true
			}
			if podIP == "10.0.0.2" {
				return podMetrics{panics: 1}, true
			}
			return podMetrics{}, true
		}

		if err := w.run(t.Context()); err != nil {
			t.Fatalf("run 1: %v", err)
		}
		dep := getCDNSDeployment(t, cs)
		if dep.Spec.Template.Annotations["kubectl.kubernetes.io/restartedAt"] != "" {
			t.Fatal("Deployment rollout-restart fired despite coredns_reload_failed_total > 0")
		}
		if dep.Annotations[corednsTSAnno] != "" {
			t.Fatal("cooldown annotation stamped despite inhibited recovery")
		}

		// Advance 10m (inside 30m event cooldown) -> still 1 event.
		now = now.Add(10 * time.Minute)
		if err := w.run(t.Context()); err != nil {
			t.Fatalf("run 2: %v", err)
		}
		events, _ := cs.EventsV1().Events(corednsNS).List(t.Context(), metav1.ListOptions{})
		if len(events.Items) != 1 {
			t.Fatalf("expected 30m cooldown to dedup CoreDNSReloadFailed event, got %d", len(events.Items))
		}

		// Corefile is fixed: cumulative Prometheus counter remains non-decreasing at 2
		// (delta == 0) across consecutive sweeps -> clears inhibit and deletes gauge,
		// allowing stale-pod recovery to proceed without manual pod deletion.
		now = now.Add(31 * time.Minute)
		if err := w.run(t.Context()); err != nil {
			t.Fatalf("run 3: %v", err)
		}
		if _, ok := testutil.GaugeSeriesValue(t, "node_automation_coredns_reload_failed", map[string]string{"pod": "cdns-a"}); ok {
			t.Fatal("expected node_automation_coredns_reload_failed series deleted once counter stabilized (delta == 0)")
		}
		dep = getCDNSDeployment(t, cs)
		if dep.Spec.Template.Annotations["kubectl.kubernetes.io/restartedAt"] == "" {
			t.Fatal("expected stale recovery rollout-restart to run once reload-failure inhibit cleared")
		}

		// Subsequent counter re-increment (2 -> 3) must re-inhibit recovery and re-emit gauge.
		w.metricsFn = func(_ context.Context, podIP string) (podMetrics, bool) {
			if podIP == "10.0.0.1" {
				return podMetrics{panics: 3, reloadFailed: 3}, true
			}
			if podIP == "10.0.0.2" {
				return podMetrics{panics: 1}, true
			}
			return podMetrics{}, true
		}
		now = now.Add(31 * time.Minute)
		beforeRestart := getCDNSDeployment(t, cs).Spec.Template.Annotations["kubectl.kubernetes.io/restartedAt"]
		if err := w.run(t.Context()); err != nil {
			t.Fatalf("run 4: %v", err)
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_coredns_reload_failed", map[string]string{"pod": "cdns-a"}); !ok || v != 1 {
			t.Fatalf("expected re-increment (2 -> 3) to re-emit reload_failed=1, got (%v, %v)", v, ok)
		}
		afterRestart := getCDNSDeployment(t, cs).Spec.Template.Annotations["kubectl.kubernetes.io/restartedAt"]
		if afterRestart != beforeRestart {
			t.Fatal("expected re-increment (2 -> 3) to re-inhibit recovery rollout-restart")
		}
		_ = reloadFailing
	})
}

func TestReloadFailedBaselineSurvivesReadinessBlipAndNoRedirect(t *testing.T) {
	t.Run("CheckRedirect refuses redirects on :9153/metrics client", func(t *testing.T) {
		w := newCoreDNSWatchdog(shared.Deps{CS: fake.NewSimpleClientset()})
		if w.http.CheckRedirect == nil {
			t.Fatal("expected non-nil CheckRedirect on metrics HTTP client")
		}
		if err := w.http.CheckRedirect(nil, nil); !errors.Is(err, http.ErrUseLastResponse) {
			t.Fatalf("CheckRedirect = %v, want http.ErrUseLastResponse", err)
		}
	})

	t.Run("NotReady blip preserves reloadFailedPrev baseline for live non-terminating pod", func(t *testing.T) {
		now := time.Date(2026, 12, 3, 14, 0, 0, 0, time.UTC)
		p1 := cdnsPod("cdns-a", "10.0.0.1")
		p2 := cdnsPod("cdns-b", "10.0.0.2")
		cs := fake.NewSimpleClientset(p1, p2, cdnsDeployment(2, 2, nil))
		w := newCDNSWatchdog(cs)
		w.now = func() time.Time { return now }
		w.queue = "coredns-stale-watchdog"
		w.nxdomainProbeDisabled = true
		w.logHitFn = func(context.Context, string) string { return "" }
		w.metricsFn = func(_ context.Context, podIP string) (podMetrics, bool) {
			if podIP == "10.0.0.1" {
				return podMetrics{reloadFailed: 2}, true
			}
			return podMetrics{}, true
		}

		// Sweep 1: observe reloadFailed=2 -> active=true, prev=2.
		// Sweeps 2-3: stable at 2 -> clear active, prev remains 2.
		for range 3 {
			if err := w.run(t.Context()); err != nil {
				t.Fatalf("initial run: %v", err)
			}
			now = now.Add(time.Minute)
		}
		if len(w.reloadFailedPodNames()) != 0 {
			t.Fatalf("expected active reload-failure cleared after stable sweeps, got %v", w.reloadFailedPodNames())
		}

		// Sweep 4: cdns-a briefly blips NotReady (still live, DeletionTimestamp==nil).
		notReady := p1.DeepCopy()
		notReady.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionFalse}}
		if _, err := cs.CoreV1().Pods(corednsNS).UpdateStatus(t.Context(), notReady, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := w.run(t.Context()); err != nil {
			t.Fatalf("blip run: %v", err)
		}
		if got, ok := w.reloadFailedPrev["cdns-a"]; !ok || got != 2 {
			t.Fatalf("NotReady blip wiped reloadFailedPrev: got (%v, %v), want (2, true)", got, ok)
		}

		// Sweep 5: cdns-a returns Ready with same cumulative counter 2 -> delta==0 must NOT falsely re-trigger.
		if _, err := cs.CoreV1().Pods(corednsNS).UpdateStatus(t.Context(), p1, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := w.run(t.Context()); err != nil {
			t.Fatalf("post-blip run: %v", err)
		}
		if len(w.reloadFailedPodNames()) != 0 {
			t.Fatalf("expected delta==0 after readiness blip NOT to re-trigger inhibit, got %v", w.reloadFailedPodNames())
		}
	})
}
