package kubelet_test

import (
	"context"
	"testing"
	"time"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

func TestKubeletEventedPLEGMetricsDeltaAndJournal(t *testing.T) {
	e := fixture(t)
	metricsBody := "kubelet_evented_pleg_connection_error_count 2\nkubelet_pleg_discard_events 10\n"
	e.H.Cfg.Seams.Probe.KubeletMetricsFn = func(_ context.Context, _, _ string, _ time.Duration) (string, error) {
		return metricsBody, nil
	}

	chk := e.H.Check(wdeps.CheckKubeletEventedPLEG)
	ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true}

	// Cycle 1 establishes baseline -> degraded=0.
	chk.Run(context.Background(), ce)
	if got := promtest.ToFloat64(e.H.Deps.KubeletEventedPLEGDegraded); got != 0 {
		t.Fatalf("baseline degraded=%v want 0", got)
	}

	// Cycle 2: connection error counter increases -> degraded=1 + Warning Event.
	metricsBody = "kubelet_evented_pleg_connection_error_count 5\nkubelet_pleg_discard_events 10\n"
	chk.Run(context.Background(), ce)
	if got := promtest.ToFloat64(e.H.Deps.KubeletEventedPLEGDegraded); got != 1 {
		t.Fatalf("degraded=%v want 1 on conn error growth", got)
	}
	evs, err := e.CS.EventsV1().Events(e.H.Cfg.Host.EventNamespace).List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 1 || evs.Items[0].Reason != "EventedPLEGStreamDegraded" {
		t.Fatalf("events=%+v want EventedPLEGStreamDegraded", evs.Items)
	}

	// Cycle 3: steady counters -> clears to 0.
	chk.Run(context.Background(), ce)
	if got := promtest.ToFloat64(e.H.Deps.KubeletEventedPLEGDegraded); got != 0 {
		t.Fatalf("degraded=%v want 0 when counters stable", got)
	}

	// Cycle 4: benign Evented PLEG startup/info log MUST NOT trigger degraded.
	ce.JournalOnce = func() string {
		return "I1227 kubelet: Evented PLEG starting event stream\nI1227 kubelet: Evented PLEG relist period set to 3m0s\n"
	}
	ce.JournalOK = func() bool { return true }
	chk.Run(context.Background(), ce)
	if got := promtest.ToFloat64(e.H.Deps.KubeletEventedPLEGDegraded); got != 0 {
		t.Fatalf("benign Evented PLEG info logs false-positived degraded=%v, want 0", got)
	}

	// Cycle 5: journal reports Evented PLEG disconnect -> degraded=1.
	ce.JournalOnce = func() string { return "E1227 kubelet: Evented PLEG stream disconnect: EOF" }
	ce.JournalOK = func() bool { return true }
	chk.Run(context.Background(), ce)
	if got := promtest.ToFloat64(e.H.Deps.KubeletEventedPLEGDegraded); got != 1 {
		t.Fatalf("degraded=%v want 1 on journal Evented PLEG disconnect", got)
	}
}
