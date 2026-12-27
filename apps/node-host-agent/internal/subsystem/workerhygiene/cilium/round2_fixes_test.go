// round2_fixes_test.go — Round 2 regression tests for workerhygiene/cilium:
//   - Item 12: CiliumBPFNeighCheck emits RFC-1123-safe Event metadata.name
//     (no underscores) and prunes expired per-IP event & suspect budget files.
//   - Item 23: CiliumIPCacheCheck stamps lastProbeAt ONLY after
//     ParseCiliumIPCacheList succeeds and handles backward clock skew.
package cilium_test

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

func TestCiliumBPFNeighRFC1123EventNameAndBudgetPruning(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.NodeName = "node-a"
	e.MkCiliumTask(t, 9811)

	// Plant expired per-IP budget files for both prefixes.
	staleEvent := filepath.Join(e.StateDir, "last-cilium-bpf-neigh-event-10_99_0_1")
	staleSuspect := filepath.Join(e.StateDir, "last-suspect-cilium-bpf-neigh-10.99.0.1")
	wdepstest.WriteFile(t, staleEvent, "100\n")
	wdepstest.WriteFile(t, staleSuspect, "100\n")
	veryOld := e.Now.Add(-2 * time.Hour)
	_ = os.Chtimes(staleEvent, veryOld, veryOld)
	_ = os.Chtimes(staleSuspect, veryOld, veryOld)

	e.H.Cfg.Seams.Host.HostNeighListFn = func(int) ([]netlink.Neigh, map[int]string, error) {
		return []netlink.Neigh{
			{LinkIndex: 2, IP: net.ParseIP("10.0.0.5"), State: netlink.NUD_FAILED},
			{LinkIndex: 2, IP: net.ParseIP("2001:db8::1"), State: netlink.NUD_FAILED},
		}, map[int]string{2: "eth0"}, nil
	}

	ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true}
	chk := e.H.Check(wdeps.CheckCiliumBPFNeigh)
	chk.Run(context.Background(), ce)
	chk.Run(context.Background(), ce)

	// Stale per-IP files must be pruned.
	if _, err := os.Stat(staleEvent); !os.IsNotExist(err) {
		t.Fatalf("stale event budget %s was not pruned: err=%v", staleEvent, err)
	}
	if _, err := os.Stat(staleSuspect); !os.IsNotExist(err) {
		t.Fatalf("stale suspect budget %s was not pruned: err=%v", staleSuspect, err)
	}

	evs, err := e.CS.EventsV1().Events(e.H.Cfg.Host.EventNamespace).List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 2 {
		t.Fatalf("expected 2 events (IPv4 + IPv6), got %d", len(evs.Items))
	}
	for _, ev := range evs.Items {
		if strings.ContainsAny(ev.Name, "_:/") {
			t.Fatalf("Event metadata.name %q violates RFC 1123", ev.Name)
		}
	}
}

func TestCiliumIPCacheTransientExecOrParseErrorDoesNotSuppressRetryAndClockGuard(t *testing.T) {
	pod := makeLocalReadyPod("default", "app-1", "node-a", "10.244.1.10")
	e := fixture(t, pod)
	e.H.Cfg.NodeName = "node-a"
	e.H.Cfg.Census = makeSyncedCensus(t, e.CS)
	e.MkCiliumTask(t, 9812)

	var calls atomic.Int32
	mode := "err"
	e.H.Cfg.Seams.Ctr.ExecOut = func(_ context.Context, _ ...string) (string, error) {
		calls.Add(1)
		switch mode {
		case "err":
			return "", errors.New("transient exec failure")
		case "garbage":
			return "unparseable output\n", nil
		default:
			return realIPCacheOutputAllPresent, nil
		}
	}

	ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true}
	chk := e.H.Check(wdeps.CheckCiliumIPCache)

	// Cycle 1: ExecOut error -> must NOT stamp lastProbeAt.
	chk.Run(context.Background(), ce)
	if calls.Load() != 1 {
		t.Fatalf("calls=%d want 1", calls.Load())
	}

	// Cycle 2 (1m later, <10m interval): parse error -> MUST retry and still not stamp lastProbeAt.
	mode = "garbage"
	e.Now = e.Now.Add(time.Minute)
	chk.Run(context.Background(), ce)
	if calls.Load() != 2 {
		t.Fatalf("exec error suppressed retry for 10m: calls=%d want 2", calls.Load())
	}

	// Cycle 3 (1m later): succeeds -> stamps lastProbeAt!
	mode = "ok"
	e.Now = e.Now.Add(time.Minute)
	chk.Run(context.Background(), ce)
	if calls.Load() != 3 {
		t.Fatalf("parse error suppressed retry for 10m: calls=%d want 3", calls.Load())
	}

	// Cycle 4 (1m later): throttled within 10m window.
	e.Now = e.Now.Add(time.Minute)
	chk.Run(context.Background(), ce)
	if calls.Load() != 3 {
		t.Fatalf("expected throttled within 10m after success: calls=%d want 3", calls.Load())
	}

	// Cycle 5 (backward clock jump): now.Sub(lastProbeAt) < 0 must NOT stay suppressed.
	e.Now = e.Now.Add(-5 * time.Minute)
	chk.Run(context.Background(), ce)
	if calls.Load() != 4 {
		t.Fatalf("backward clock jump suppressed probe: calls=%d want 4", calls.Load())
	}
}
