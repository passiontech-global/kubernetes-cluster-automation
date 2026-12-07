package concoursecache

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/cycle"
)

func TestSweepRefreshesLivenessHeartbeatMidWalk(t *testing.T) {
	root := t.TempDir()
	pvc := ccPVCName("heartbeat")
	sc := mkSharedCache(t, root, pvc)
	ccFile(t, filepath.Join(sc, "build", "k1", "artifact"), 64, time.Hour)

	liv := cycle.NewLiveness()
	ctx, cancel := context.WithCancel(cycle.WithLiveness(context.Background(), liv))
	defer cancel()

	var (
		reclaimCalls atomic.Int32
		ageAtFirst   time.Duration
		ageAtSecond  time.Duration
		checked      atomic.Bool
	)
	p := ccPruner(t, func(c *Config) {
		c.reclaimSlabFn = func() {
			n := reclaimCalls.Add(1)
			beats := liv.LoopBeats()
			if len(beats) == 0 {
				return
			}
			switch n {
			case 1:
				time.Sleep(35 * time.Millisecond)
				ageAtFirst = beats[0].Age()
			case 2:
				ageAtSecond = beats[0].Age()
				checked.Store(true)
			}
		}
	})

	done := make(chan struct{})
	go func() {
		defer close(done)
		cycle.Every("concourse-cache", time.Hour, func(cctx context.Context) {
			if err := p.Sweep(cctx, root); err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("Sweep err: %v", err)
			}
			cancel()
		}).Run(ctx)
	}()
	<-done

	if !checked.Load() {
		t.Fatalf("expected >=2 reclaimSlabFn checkpoints, got %d", reclaimCalls.Load())
	}
	if ageAtFirst < 25*time.Millisecond {
		t.Fatalf("ageAtFirst = %v, expected >=25ms", ageAtFirst)
	}
	if ageAtSecond >= ageAtFirst {
		t.Fatalf("expected mid-sweep cycle.Heartbeat refresh (ageAtSecond=%v < ageAtFirst=%v)",
			ageAtSecond, ageAtFirst)
	}
}

func TestSweepCtxCancelStopsBeforeDownstreamBuckets(t *testing.T) {
	root := t.TempDir()
	pvc := ccPVCName("cancel")
	sc := mkSharedCache(t, root, pvc)

	// Aged mise entry that would be evicted if Sweep reached pruneMiseRoot.
	agedMiseFile := ccFile(t, filepath.Join(sc, "mise", "installs", "node", "20.0.0", "bin", "node"), 2048, 45*24*time.Hour)
	var bcWalked atomic.Bool

	ctx, cancel := context.WithCancel(context.Background())
	var reclaims atomic.Int32
	p := ccPruner(t, func(c *Config) {
		c.MiseHighMark = 100
		c.MiseLowMark = 100
		c.reclaimSlabFn = func() {
			if reclaims.Add(1) == 1 {
				cancel()
			}
		}
		c.baggageclaimWalkFn = func(context.Context, *os.Root, uint64, map[uint64]struct{}) uint64 {
			bcWalked.Store(true)
			return 0
		}
	})

	err := p.Sweep(ctx, root)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Sweep err = %v, want context.Canceled", err)
	}
	if reclaims.Load() != 1 {
		t.Fatalf("reclaims = %d, want 1 (should stop right after first cancel checkpoint)", reclaims.Load())
	}
	if bcWalked.Load() {
		t.Fatal("baggageclaimWalkFn ran after ctx cancellation")
	}
	ccPresent(t, agedMiseFile)
	if !p.lastSlowScan.IsZero() {
		t.Fatal("lastSlowScan marked despite cancelled Sweep")
	}
	if got := testutil.ToFloat64(p.cycles.WithLabelValues("abort")); got != 1 {
		t.Fatalf("abort cycles = %v, want 1", got)
	}
	if got := testutil.ToFloat64(p.cycles.WithLabelValues("ok")); got != 0 {
		t.Fatalf("ok cycles = %v, want 0", got)
	}
}
