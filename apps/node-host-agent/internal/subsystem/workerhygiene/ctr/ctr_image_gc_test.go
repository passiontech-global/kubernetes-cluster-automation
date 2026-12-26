// ctr_image_gc_test.go — unit tests for PreemptiveImageGCCheck
// (imagefs-preemptive-gc): watermark gate, !APIOK fail-closed,
// HoldLocalAction without burning cooldown, active pod ref + ImageID
// digest + core infra allowlist protection, <24h/unknown age safety,
// and oldest-first stale image pruning with 1h cooldown.
package ctr_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func seedBlobAge(t *testing.T, k0sDir, digest string, mtime time.Time) {
	t.Helper()
	hexDigest := strings.TrimPrefix(digest, "sha256:")
	p := filepath.Join(k0sDir, "containerd", "io.containerd.content.v1.content", "blobs", "sha256", hexDigest)
	wdepstest.WriteFile(t, p, "blob")
	if err := os.Chtimes(p, mtime, mtime); err != nil {
		t.Fatal(err)
	}
}

func TestPreemptiveImageGC(t *testing.T) {
	const imagesOut = "REF TYPE DIGEST SIZE PLATFORMS LABELS\n" +
		"docker.io/library/nginx:1.25 application/vnd.oci.image.index.v1+json sha256:1111 10MB - -\n" +
		"ghcr.io/org/by-digest:old application/vnd.oci.image.index.v1+json sha256:2222 10MB - -\n" +
		"registry.k8s.io/pause:3.9 application/vnd.oci.image.index.v1+json sha256:3333 1MB - -\n" +
		"quay.io/cilium/cilium:v1.15.0 application/vnd.oci.image.index.v1+json sha256:4444 50MB - -\n" +
		"ghcr.io/app/fresh:latest application/vnd.oci.image.index.v1+json sha256:5555 20MB - -\n" +
		"ghcr.io/app/unknown-age:latest application/vnd.oci.image.index.v1+json sha256:6666 20MB - -\n" +
		"ghcr.io/app/stale-older:v1 application/vnd.oci.image.index.v1+json sha256:7777 30MB - -\n" +
		"ghcr.io/app/stale-newer:v1 application/vnd.oci.image.index.v1+json sha256:8888 30MB - -\n"

	seedAll := func(t *testing.T, e *env) []corev1.Pod {
		t.Helper()
		seedBlobAge(t, e.H.Cfg.K0sDataDir, "sha256:1111", e.Now.Add(-72*time.Hour)) // protected by Spec.Image (nginx:1.25)
		seedBlobAge(t, e.H.Cfg.K0sDataDir, "sha256:2222", e.Now.Add(-72*time.Hour)) // protected by Status.ImageID digest
		seedBlobAge(t, e.H.Cfg.K0sDataDir, "sha256:3333", e.Now.Add(-72*time.Hour)) // core pause
		seedBlobAge(t, e.H.Cfg.K0sDataDir, "sha256:4444", e.Now.Add(-72*time.Hour)) // core cilium
		seedBlobAge(t, e.H.Cfg.K0sDataDir, "sha256:5555", e.Now.Add(-6*time.Hour))  // fresh (<24h)
		// sha256:6666 omitted from blobs AND omitted from content ls -> unknown age -> protected
		seedBlobAge(t, e.H.Cfg.K0sDataDir, "sha256:7777", e.Now.Add(-96*time.Hour)) // prune #1 (oldest)
		// sha256:8888 omitted from blobs, falls back to content ls -> 36 hours -> prune #2
		e.SDReply.Set("k0s ctr -n k8s.io images ls", imagesOut)
		e.SDReply.Set("k0s ctr -n k8s.io containers ls", "CONTAINER IMAGE RUNTIME\n")
		e.SDReply.Set("k0s ctr -n k8s.io content ls", "DIGEST SIZE AGE LABELS\n"+
			"sha256:8888 30MB 36 hours -\n")
		return []corev1.Pod{
			{
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Image: "nginx:1.25"}},
				},
				Status: corev1.PodStatus{
					ContainerStatuses: []corev1.ContainerStatus{
						{Image: "ghcr.io/org/other:tag", ImageID: "docker-pullable://ghcr.io/org/other@sha256:2222"},
					},
				},
			},
		}
	}

	t.Run("below_watermark_noop", func(t *testing.T) {
		e := fixture(t)
		pods := seedAll(t, e)
		e.DiskUsed = 0.77
		e.H.Check(wdeps.CheckPreemptiveImageGC).Run(context.Background(), &wdeps.CycleEnv{APIOK: true, WorkerActive: true, Pods: pods})
		if e.SDRan("images rm") {
			t.Fatal("pruned images below 78% watermark")
		}
		if e.SDRan("images ls") {
			t.Fatal("listed images below 78% watermark")
		}
	})

	t.Run("api_unavailable_aborts_fail_closed", func(t *testing.T) {
		e := fixture(t)
		_ = seedAll(t, e)
		e.DiskUsed = 0.80
		e.H.Check(wdeps.CheckPreemptiveImageGC).Run(context.Background(), &wdeps.CycleEnv{APIOK: false, WorkerActive: true})
		if e.SDRan("images rm") {
			t.Fatal("pruned images while !APIOK")
		}
	})

	t.Run("maint_hold_pauses_without_burning_cooldown_then_prunes_and_cooldown_holds", func(t *testing.T) {
		e := fixture(t)
		pods := seedAll(t, e)
		e.DiskUsed = 0.80
		ce := &wdeps.CycleEnv{APIOK: true, WorkerActive: true, Pods: pods}

		// HoldLocalAction pauses without spending 1h cooldown.
		e.H.Cfg.Coord = &nodecoord.Coord{
			Now: func() time.Time { return e.Now },
			GetAnnos: func(context.Context) (map[string]string, error) {
				return map[string]string{
					nodecond.AnnoClusterMaintenanceUntil: e.Now.Add(time.Hour).UTC().Format(time.RFC3339),
				}, nil
			},
		}
		chk := e.H.Check(wdeps.CheckPreemptiveImageGC)
		chk.Run(context.Background(), ce)
		if e.SDRan("images rm") {
			t.Fatal("pruned images during HoldLocalAction")
		}

		// Release maintenance: prunes immediately without waiting 1h!
		e.H.Cfg.Coord = nil
		chk.Run(context.Background(), ce)

		for _, mustKeep := range []string{
			"docker.io/library/nginx:1.25",
			"ghcr.io/org/by-digest:old",
			"registry.k8s.io/pause:3.9",
			"quay.io/cilium/cilium:v1.15.0",
			"ghcr.io/app/fresh:latest",
			"ghcr.io/app/unknown-age:latest",
		} {
			if e.SDRan("images rm --sync -- " + mustKeep) {
				t.Fatalf("protected/fresh image removed: %s", mustKeep)
			}
		}

		rmOlder := "images rm --sync -- ghcr.io/app/stale-older:v1"
		rmNewer := "images rm --sync -- ghcr.io/app/stale-newer:v1"
		if !e.SDRan(rmOlder) || !e.SDRan(rmNewer) {
			t.Fatalf("expected both stale unreferenced images pruned; log:\n%s", e.LogLines(t))
		}
		// Verify oldest-first order.
		idxOld, idxNew := -1, -1
		for i, cmd := range e.SDCmds {
			line := strings.Join(cmd, " ")
			if strings.Contains(line, "stale-older:v1") {
				idxOld = i
			}
			if strings.Contains(line, "stale-newer:v1") {
				idxNew = i
			}
		}
		if idxOld < 0 || idxNew < 0 || idxOld > idxNew {
			t.Fatalf("expected stale-older pruned before stale-newer, calls=%v", e.SDCmds)
		}

		// Second run inside 1h cooldown does not even list images again.
		prevCalls := len(e.SDCmds)
		e.Now = e.Now.Add(30 * time.Minute)
		chk.Run(context.Background(), ce)
		if len(e.SDCmds) != prevCalls {
			t.Fatalf("expected 1h cooldown to skip ctr calls, got new calls: %v", e.SDCmds[prevCalls:])
		}
	})

	t.Run("untagged_and_pending_pod_protect_companion_digest_records", func(t *testing.T) {
		e := fixture(t)
		e.DiskUsed = 0.80
		seedBlobAge(t, e.H.Cfg.K0sDataDir, "sha256:aaaa", e.Now.Add(-72*time.Hour))
		seedBlobAge(t, e.H.Cfg.K0sDataDir, "sha256:bbbb", e.Now.Add(-72*time.Hour))
		e.SDReply.Set("k0s ctr -n k8s.io images ls", "REF TYPE DIGEST SIZE PLATFORMS LABELS\n"+
			"docker.io/library/nginx:latest application/vnd.oci.image.index.v1+json sha256:aaaa 10MB - -\n"+
			"docker.io/library/nginx@sha256:aaaa application/vnd.oci.image.index.v1+json sha256:aaaa 10MB - -\n"+
			"ghcr.io/app/stale:v1 application/vnd.oci.image.index.v1+json sha256:bbbb 10MB - -\n")
		e.SDReply.Set("k0s ctr -n k8s.io containers ls", "CONTAINER IMAGE RUNTIME\n")

		pendingPod := corev1.Pod{
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Image: "nginx"}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodPending},
		}
		e.H.Check(wdeps.CheckPreemptiveImageGC).Run(context.Background(), &wdeps.CycleEnv{
			APIOK:        true,
			WorkerActive: true,
			Pods:         []corev1.Pod{pendingPod},
		})

		if e.SDRan("docker.io/library/nginx:latest") || e.SDRan("docker.io/library/nginx@sha256:aaaa") {
			t.Fatalf("Pending pod untagged image or its companion digest record was removed: %v", e.SDCmds)
		}
		if !e.SDRan("images rm --sync -- ghcr.io/app/stale:v1") {
			t.Fatalf("expected stale image removed; sdcmds=%v", e.SDCmds)
		}
	})

	t.Run("k0sproject_core_protected", func(t *testing.T) {
		e := fixture(t)
		e.DiskUsed = 0.80
		seedBlobAge(t, e.H.Cfg.K0sDataDir, "sha256:c001", e.Now.Add(-96*time.Hour))
		seedBlobAge(t, e.H.Cfg.K0sDataDir, "sha256:c002", e.Now.Add(-96*time.Hour))
		e.SDReply.Set("k0s ctr -n k8s.io images ls", "REF TYPE DIGEST SIZE PLATFORMS LABELS\n"+
			"docker.io/k0sproject/kine:v0.11.0 application/vnd.oci.image.index.v1+json sha256:c001 20MB - -\n"+
			"ghcr.io/app/stale:v1 application/vnd.oci.image.index.v1+json sha256:c002 20MB - -\n")
		e.SDReply.Set("k0s ctr -n k8s.io containers ls", "CONTAINER IMAGE RUNTIME\n")

		e.H.Check(wdeps.CheckPreemptiveImageGC).Run(context.Background(), &wdeps.CycleEnv{
			APIOK:        true,
			WorkerActive: true,
		})
		if e.SDRan("k0sproject/kine") {
			t.Fatalf("k0sproject image was removed: %v", e.SDCmds)
		}
		if !e.SDRan("images rm --sync -- ghcr.io/app/stale:v1") {
			t.Fatalf("expected stale image removed; sdcmds=%v", e.SDCmds)
		}
	})

	t.Run("periodic_trigger_below_watermark_and_metrics", func(t *testing.T) {
		e := fixture(t)
		e.DiskUsed = 0.25
		e.H.Cfg.Ctr.ImageGCInterval = 12 * time.Hour
		e.H.Cfg.Ctr.ImageGCMinAge = 12 * time.Hour
		seedBlobAge(t, e.H.Cfg.K0sDataDir, "sha256:d001", e.Now.Add(-48*time.Hour))
		seedBlobAge(t, e.H.Cfg.K0sDataDir, "sha256:d002", e.Now.Add(-6*time.Hour))
		e.SDReply.Set("k0s ctr -n k8s.io images ls", "REF TYPE DIGEST SIZE PLATFORMS LABELS\n"+
			"ghcr.io/app/old:v1 application/vnd.oci.image.index.v1+json sha256:d001 20MB - -\n"+
			"ghcr.io/app/fresh:v2 application/vnd.oci.image.index.v1+json sha256:d002 20MB - -\n")
		e.SDReply.Set("k0s ctr -n k8s.io containers ls", "CONTAINER IMAGE RUNTIME\n")

		ce := &wdeps.CycleEnv{APIOK: true, WorkerActive: true}
		chk := e.H.Check(wdeps.CheckPreemptiveImageGC)

		// Maintenance hold must NOT burn periodic or cooldown budget.
		e.H.Cfg.Coord = &nodecoord.Coord{
			Now: func() time.Time { return e.Now },
			GetAnnos: func(context.Context) (map[string]string, error) {
				return map[string]string{
					nodecond.AnnoClusterMaintenanceUntil: e.Now.Add(time.Hour).UTC().Format(time.RFC3339),
				}, nil
			},
		}
		chk.Run(context.Background(), ce)
		if e.SDRan("images rm") {
			t.Fatalf("periodic GC ran during maintenance hold: %v", e.SDCmds)
		}

		// Releasing maintenance immediately executes periodic sweep below watermark.
		e.H.Cfg.Coord = nil
		chk.Run(context.Background(), ce)
		if !e.SDRan("images rm --sync -- ghcr.io/app/old:v1") {
			t.Fatalf("expected periodic GC to prune stale image below watermark; sdcmds=%v", e.SDCmds)
		}
		if e.SDRan("ghcr.io/app/fresh:v2") {
			t.Fatalf("fresh image removed during periodic GC: %v", e.SDCmds)
		}
		if got := promtest.ToFloat64(e.H.Deps.ImageGCCandidates); got != 1 {
			t.Fatalf("ImageGCCandidates=%v want 1", got)
		}
		if got := promtest.ToFloat64(e.H.Deps.ImageGCRemovedTotal.WithLabelValues("periodic")); got != 1 {
			t.Fatalf("ImageGCRemovedTotal{periodic}=%v want 1", got)
		}
		if got := promtest.ToFloat64(e.H.Deps.ImageGCLastSuccessTimestamp); got != float64(e.Now.Unix()) {
			t.Fatalf("ImageGCLastSuccessTimestamp=%v want %v", got, float64(e.Now.Unix()))
		}

		// Inside 12h periodic interval (even past 1h cooldown), no images ls runs.
		prevCalls := len(e.SDCmds)
		e.Now = e.Now.Add(2 * time.Hour)
		chk.Run(context.Background(), ce)
		if len(e.SDCmds) != prevCalls {
			t.Fatalf("expected periodic budget to skip ctr calls, got: %v", e.SDCmds[prevCalls:])
		}

		// Past 12h periodic interval, runs again.
		e.Now = e.Now.Add(11 * time.Hour)
		chk.Run(context.Background(), ce)
		if len(e.SDCmds) == prevCalls {
			t.Fatal("expected periodic GC to run again after interval elapsed")
		}
	})

	t.Run("periodic_zero_candidates_spends_periodic_budget_and_updates_timestamp", func(t *testing.T) {
		e := fixture(t)
		e.DiskUsed = 0.20
		e.H.Cfg.Ctr.ImageGCInterval = 6 * time.Hour
		e.SDReply.Set("k0s ctr -n k8s.io images ls", "REF TYPE DIGEST SIZE PLATFORMS LABELS\n")
		e.SDReply.Set("k0s ctr -n k8s.io containers ls", "CONTAINER IMAGE RUNTIME\n")
		ce := &wdeps.CycleEnv{APIOK: true, WorkerActive: true}
		chk := e.H.Check(wdeps.CheckPreemptiveImageGC)
		chk.Run(context.Background(), ce)

		if got := promtest.ToFloat64(e.H.Deps.ImageGCCandidates); got != 0 {
			t.Fatalf("ImageGCCandidates=%v want 0", got)
		}
		if got := promtest.ToFloat64(e.H.Deps.ImageGCLastSuccessTimestamp); got != float64(e.Now.Unix()) {
			t.Fatalf("ImageGCLastSuccessTimestamp=%v want %v", got, float64(e.Now.Unix()))
		}
		prevCalls := len(e.SDCmds)
		e.Now = e.Now.Add(30 * time.Minute)
		chk.Run(context.Background(), ce)
		if len(e.SDCmds) != prevCalls {
			t.Fatalf("expected empty periodic scan to spend periodic budget, got: %v", e.SDCmds[prevCalls:])
		}
	})

	t.Run("max_tags_per_repo_keeps_newest_digests_and_companion_refs", func(t *testing.T) {
		e := fixture(t)
		e.DiskUsed = 0.20
		e.H.Cfg.Ctr.ImageGCInterval = 12 * time.Hour
		e.H.Cfg.Ctr.ImageGCMinAge = 12 * time.Hour
		e.H.Cfg.Ctr.ImageGCMaxTagsPerRepo = 2

		// Repo A: v4 (fresh 4h), v3 + @sha256:a003 (24h, same digest -> 1 slot), v2 (48h -> evict), v1 (72h -> evict).
		// Repo B: b2 (48h), b1 (72h) -> both kept (cap is per repo).
		seedBlobAge(t, e.H.Cfg.K0sDataDir, "sha256:a004", e.Now.Add(-4*time.Hour))
		seedBlobAge(t, e.H.Cfg.K0sDataDir, "sha256:a003", e.Now.Add(-24*time.Hour))
		seedBlobAge(t, e.H.Cfg.K0sDataDir, "sha256:a002", e.Now.Add(-48*time.Hour))
		seedBlobAge(t, e.H.Cfg.K0sDataDir, "sha256:a001", e.Now.Add(-72*time.Hour))
		seedBlobAge(t, e.H.Cfg.K0sDataDir, "sha256:b002", e.Now.Add(-48*time.Hour))
		seedBlobAge(t, e.H.Cfg.K0sDataDir, "sha256:b001", e.Now.Add(-72*time.Hour))

		e.SDReply.Set("k0s ctr -n k8s.io images ls", "REF TYPE DIGEST SIZE PLATFORMS LABELS\n"+
			"ghcr.io/org/app:v4 application/vnd.oci.image.index.v1+json sha256:a004 10MB - -\n"+
			"ghcr.io/org/app:v3 application/vnd.oci.image.index.v1+json sha256:a003 10MB - -\n"+
			"ghcr.io/org/app@sha256:a003 application/vnd.oci.image.index.v1+json sha256:a003 10MB - -\n"+
			"ghcr.io/org/app:v2 application/vnd.oci.image.index.v1+json sha256:a002 10MB - -\n"+
			"ghcr.io/org/app:v1 application/vnd.oci.image.index.v1+json sha256:a001 10MB - -\n"+
			"ghcr.io/org/other:b2 application/vnd.oci.image.index.v1+json sha256:b002 10MB - -\n"+
			"ghcr.io/org/other:b1 application/vnd.oci.image.index.v1+json sha256:b001 10MB - -\n")
		e.SDReply.Set("k0s ctr -n k8s.io containers ls", "CONTAINER IMAGE RUNTIME\n")

		e.H.Check(wdeps.CheckPreemptiveImageGC).Run(context.Background(), &wdeps.CycleEnv{
			APIOK:        true,
			WorkerActive: true,
		})

		for _, mustKeep := range []string{
			"ghcr.io/org/app:v4",
			"ghcr.io/org/app:v3",
			"ghcr.io/org/app@sha256:a003",
			"ghcr.io/org/other:b2",
			"ghcr.io/org/other:b1",
		} {
			if e.SDRan("images rm --sync -- " + mustKeep) {
				t.Fatalf("retained image removed: %s (cmds=%v)", mustKeep, e.SDCmds)
			}
		}
		for _, mustRemove := range []string{"ghcr.io/org/app:v2", "ghcr.io/org/app:v1"} {
			if !e.SDRan("images rm --sync -- " + mustRemove) {
				t.Fatalf("expected evicted image removed: %s (cmds=%v)", mustRemove, e.SDCmds)
			}
		}
	})

	t.Run("max_remove_configurable_cap", func(t *testing.T) {
		e := fixture(t)
		e.DiskUsed = 0.85
		e.H.Cfg.Ctr.ImageGCMaxRemove = 3
		var sb strings.Builder
		sb.WriteString("REF TYPE DIGEST SIZE PLATFORMS LABELS\n")
		for i := range 6 {
			digest := fmt.Sprintf("sha256:e00%d", i)
			seedBlobAge(t, e.H.Cfg.K0sDataDir, digest, e.Now.Add(-time.Duration(48+i)*time.Hour))
			fmt.Fprintf(&sb, "ghcr.io/app/img%d:v1 application/vnd.oci.image.index.v1+json %s 10MB - -\n", i, digest)
		}
		e.SDReply.Set("k0s ctr -n k8s.io images ls", sb.String())
		e.SDReply.Set("k0s ctr -n k8s.io containers ls", "CONTAINER IMAGE RUNTIME\n")

		e.H.Check(wdeps.CheckPreemptiveImageGC).Run(context.Background(), &wdeps.CycleEnv{
			APIOK:        true,
			WorkerActive: true,
		})

		rmCount := 0
		for _, cmd := range e.SDCmds {
			if strings.Contains(strings.Join(cmd, " "), "images rm --sync -- ") {
				rmCount++
			}
		}
		if rmCount != 3 {
			t.Fatalf("rmCount=%d want 3 (cmds=%v)", rmCount, e.SDCmds)
		}
		if got := promtest.ToFloat64(e.H.Deps.ImageGCCandidates); got != 6 {
			t.Fatalf("ImageGCCandidates=%v want 6", got)
		}
		if got := promtest.ToFloat64(e.H.Deps.ImageGCRemovedTotal.WithLabelValues("watermark")); got != 3 {
			t.Fatalf("ImageGCRemovedTotal{watermark}=%v want 3", got)
		}
	})

	t.Run("live_containerd_containers_and_digest_propagation", func(t *testing.T) {
		e := fixture(t)
		e.DiskUsed = 0.85
		seedBlobAge(t, e.H.Cfg.K0sDataDir, "sha256:f001", e.Now.Add(-72*time.Hour))
		seedBlobAge(t, e.H.Cfg.K0sDataDir, "sha256:f002", e.Now.Add(-72*time.Hour))
		e.SDReply.Set("k0s ctr -n k8s.io images ls", "REF TYPE DIGEST SIZE PLATFORMS LABELS\n"+
			"docker.io/library/redis:7 application/vnd.oci.image.index.v1+json sha256:f001 10MB - -\n"+
			"ghcr.io/mirror/redis-alias:7 application/vnd.oci.image.index.v1+json sha256:f001 10MB - -\n"+
			"ghcr.io/app/unused:v1 application/vnd.oci.image.index.v1+json sha256:f002 10MB - -\n")
		e.SDReply.Set("k0s ctr -n k8s.io containers ls", "CONTAINER IMAGE RUNTIME\n"+
			"ctr-live redis:7 io.containerd.runc.v2\n")

		// Empty e.Pods — only live containerd container protects redis:7 and its shared-digest alias.
		e.H.Check(wdeps.CheckPreemptiveImageGC).Run(context.Background(), &wdeps.CycleEnv{
			APIOK:        true,
			WorkerActive: true,
		})
		if e.SDRan("docker.io/library/redis:7") || e.SDRan("ghcr.io/mirror/redis-alias:7") {
			t.Fatalf("live containerd container image or shared-digest alias was removed: %v", e.SDCmds)
		}
		if !e.SDRan("images rm --sync -- ghcr.io/app/unused:v1") {
			t.Fatalf("expected unused image removed; cmds=%v", e.SDCmds)
		}
	})

	t.Run("containers_ls_error_fails_closed_without_spending_periodic_budget", func(t *testing.T) {
		e := fixture(t)
		e.DiskUsed = 0.20
		e.H.Cfg.Ctr.ImageGCInterval = 12 * time.Hour
		seedBlobAge(t, e.H.Cfg.K0sDataDir, "sha256:f999", e.Now.Add(-72*time.Hour))
		e.SDReply.Set("k0s ctr -n k8s.io images ls", "REF TYPE DIGEST SIZE PLATFORMS LABELS\n"+
			"ghcr.io/app/stale:v1 application/vnd.oci.image.index.v1+json sha256:f999 10MB - -\n")
		// Omit containers ls from SDReply so sdRun returns ENOENT (fail-closed).

		chk := e.H.Check(wdeps.CheckPreemptiveImageGC)
		chk.Run(context.Background(), &wdeps.CycleEnv{APIOK: true, WorkerActive: true})
		if e.SDRan("images rm") {
			t.Fatalf("pruned images despite containers ls failure: %v", e.SDCmds)
		}
		if got := promtest.ToFloat64(e.H.Deps.ImageGCLastSuccessTimestamp); got != 0 {
			t.Fatalf("ImageGCLastSuccessTimestamp=%v want 0 after abort", got)
		}
		if got := promtest.ToFloat64(e.H.Deps.ImageGCErrorsTotal.WithLabelValues("containers")); got != 1 {
			t.Fatalf("ImageGCErrorsTotal{containers}=%v want 1", got)
		}

		// Recovery succeeds immediately because periodic budget was not spent.
		e.SDReply.Set("k0s ctr -n k8s.io containers ls", "CONTAINER IMAGE RUNTIME\n")
		chk.Run(context.Background(), &wdeps.CycleEnv{APIOK: true, WorkerActive: true})
		if !e.SDRan("images rm --sync -- ghcr.io/app/stale:v1") {
			t.Fatalf("expected retry after containers ls recovery to prune stale image; cmds=%v", e.SDCmds)
		}
	})

	t.Run("max_tags_per_repo_preserves_bare_sha256_refs_for_retained_digests", func(t *testing.T) {
		e := fixture(t)
		e.DiskUsed = 0.20
		e.H.Cfg.Ctr.ImageGCInterval = 12 * time.Hour
		e.H.Cfg.Ctr.ImageGCMinAge = 12 * time.Hour
		e.H.Cfg.Ctr.ImageGCMaxTagsPerRepo = 1

		// app:v2 (24h, sha256:a020) is retained; bare sha256:cfg20 shares sha256:a020 -> must be kept.
		// app:v1 (48h, sha256:a010) is evicted; bare sha256:cfg10 shares sha256:a010 -> evicted.
		// Extra bare sha256:cfg99 (12h, unrelated fresher digest) must NOT crowd out sha256:cfg20 in a fake bucket.
		seedBlobAge(t, e.H.Cfg.K0sDataDir, "sha256:a020", e.Now.Add(-24*time.Hour))
		seedBlobAge(t, e.H.Cfg.K0sDataDir, "sha256:a010", e.Now.Add(-48*time.Hour))
		seedBlobAge(t, e.H.Cfg.K0sDataDir, "sha256:a099", e.Now.Add(-13*time.Hour))
		e.SDReply.Set("k0s ctr -n k8s.io images ls", "REF TYPE DIGEST SIZE PLATFORMS LABELS\n"+
			"ghcr.io/org/app:v2 application/vnd.oci.image.index.v1+json sha256:a020 10MB - -\n"+
			"sha256:cfg20 application/vnd.oci.image.index.v1+json sha256:a020 10MB - -\n"+
			"ghcr.io/org/app:v1 application/vnd.oci.image.index.v1+json sha256:a010 10MB - -\n"+
			"sha256:cfg10 application/vnd.oci.image.index.v1+json sha256:a010 10MB - -\n"+
			"sha256:cfg99 application/vnd.oci.image.index.v1+json sha256:a099 10MB - -\n")
		e.SDReply.Set("k0s ctr -n k8s.io containers ls", "CONTAINER IMAGE RUNTIME\n")

		e.H.Check(wdeps.CheckPreemptiveImageGC).Run(context.Background(), &wdeps.CycleEnv{
			APIOK:        true,
			WorkerActive: true,
		})
		for _, mustKeep := range []string{"ghcr.io/org/app:v2", "sha256:cfg20"} {
			if e.SDRan("images rm --sync -- " + mustKeep) {
				t.Fatalf("retained image or its bare sha256 companion was removed: %s (cmds=%v)", mustKeep, e.SDCmds)
			}
		}
		for _, mustRemove := range []string{"ghcr.io/org/app:v1", "sha256:cfg10", "sha256:cfg99"} {
			if !e.SDRan("images rm --sync -- " + mustRemove) {
				t.Fatalf("expected evicted image removed: %s (cmds=%v)", mustRemove, e.SDCmds)
			}
		}
	})

	t.Run("all_rm_failures_abort_without_advancing_timestamp_or_burning_periodic_budget", func(t *testing.T) {
		e := fixture(t)
		e.DiskUsed = 0.20
		e.H.Cfg.Ctr.ImageGCInterval = 12 * time.Hour
		e.H.Cfg.Ctr.ImageGCMinAge = 12 * time.Hour
		seedBlobAge(t, e.H.Cfg.K0sDataDir, "sha256:f888", e.Now.Add(-72*time.Hour))
		e.SDReply.Set("k0s ctr -n k8s.io images ls", "REF TYPE DIGEST SIZE PLATFORMS LABELS\n"+
			"ghcr.io/app/stale:v1 application/vnd.oci.image.index.v1+json sha256:f888 10MB - -\n")
		e.SDReply.Set("k0s ctr -n k8s.io containers ls", "CONTAINER IMAGE RUNTIME\n")
		failRm := true
		origExec := e.H.Cfg.Seams.Ctr.Exec
		e.H.Cfg.Seams.Ctr.Exec = func(ctx context.Context, argv ...string) error {
			if failRm && strings.Contains(strings.Join(argv, " "), "images rm") {
				return errors.New("rm failed")
			}
			return origExec(ctx, argv...)
		}

		chk := e.H.Check(wdeps.CheckPreemptiveImageGC)
		chk.Run(context.Background(), &wdeps.CycleEnv{APIOK: true, WorkerActive: true})
		if got := promtest.ToFloat64(e.H.Deps.ImageGCLastSuccessTimestamp); got != 0 {
			t.Fatalf("ImageGCLastSuccessTimestamp=%v want 0 when all removals fail", got)
		}
		if got := promtest.ToFloat64(e.H.Deps.ImageGCRemovedTotal.WithLabelValues("periodic")); got != 0 {
			t.Fatalf("ImageGCRemovedTotal{periodic}=%v want 0", got)
		}
		if got := promtest.ToFloat64(e.H.Deps.Cycles.WithLabelValues(wdeps.CheckPreemptiveImageGC, "abort")); got != 1 {
			t.Fatalf("Cycles{abort}=%v want 1", got)
		}
		if got := promtest.ToFloat64(e.H.Deps.ImageGCErrorsTotal.WithLabelValues("rm")); got != 1 {
			t.Fatalf("ImageGCErrorsTotal{rm}=%v want 1", got)
		}

		// After the 1h cooldown (well before 12h periodic interval), retry succeeds because
		// periodic budget was NOT burned on 100% rm failure.
		failRm = false
		e.Now = e.Now.Add(61 * time.Minute)
		chk.Run(context.Background(), &wdeps.CycleEnv{APIOK: true, WorkerActive: true})
		if got := promtest.ToFloat64(e.H.Deps.ImageGCRemovedTotal.WithLabelValues("periodic")); got != 1 {
			t.Fatalf("ImageGCRemovedTotal{periodic}=%v want 1 after retry", got)
		}
		if got := promtest.ToFloat64(e.H.Deps.ImageGCLastSuccessTimestamp); got != float64(e.Now.Unix()) {
			t.Fatalf("ImageGCLastSuccessTimestamp=%v want %v after retry", got, float64(e.Now.Unix()))
		}
	})

	t.Run("images_ls_error_increments_images_error_counter", func(t *testing.T) {
		e := fixture(t)
		e.DiskUsed = 0.85
		// Omit images ls from SDReply so sdRun returns ENOENT.
		if got := promtest.ToFloat64(e.H.Deps.ImageGCErrorsTotal.WithLabelValues("images")); got != 0 {
			t.Fatalf("pre-init ImageGCErrorsTotal{images}=%v want 0", got)
		}
		e.H.Check(wdeps.CheckPreemptiveImageGC).Run(context.Background(), &wdeps.CycleEnv{
			APIOK:        true,
			WorkerActive: true,
		})
		if got := promtest.ToFloat64(e.H.Deps.ImageGCErrorsTotal.WithLabelValues("images")); got != 1 {
			t.Fatalf("ImageGCErrorsTotal{images}=%v want 1", got)
		}
	})

	t.Run("cpu_psi_backoff_defers_periodic_but_not_watermark", func(t *testing.T) {
		e := fixture(t)
		procRoot := t.TempDir()
		e.H.Cfg.ProcRoot = procRoot
		e.H.Cfg.Ctr.ImageGCInterval = 12 * time.Hour
		e.H.Cfg.Ctr.ImageGCMinAge = 12 * time.Hour
		seedBlobAge(t, e.H.Cfg.K0sDataDir, "sha256:9001", e.Now.Add(-72*time.Hour))
		wdepstest.WriteFile(t, filepath.Join(procRoot, "pressure", "cpu"),
			"some avg10=50.00 avg60=45.00 avg300=30.00 total=1234\n")
		e.SDReply.Set("k0s ctr -n k8s.io images ls", "REF TYPE DIGEST SIZE PLATFORMS LABELS\n"+
			"ghcr.io/app/stale:v1 application/vnd.oci.image.index.v1+json sha256:9001 10MB - -\n")
		e.SDReply.Set("k0s ctr -n k8s.io containers ls", "CONTAINER IMAGE RUNTIME\n")

		chk := e.H.Check(wdeps.CheckPreemptiveImageGC)
		// Periodic sweep defers below watermark under heavy CPU PSI.
		e.DiskUsed = 0.20
		chk.Run(context.Background(), &wdeps.CycleEnv{APIOK: true, WorkerActive: true})
		if e.SDRan("images ls") || e.SDRan("images rm") {
			t.Fatalf("periodic image GC should defer under CPU PSI >= 40, got cmds=%v", e.SDCmds)
		}

		// Watermark emergency GC STILL runs despite CPU PSI >= 40.
		e.DiskUsed = 0.85
		chk.Run(context.Background(), &wdeps.CycleEnv{APIOK: true, WorkerActive: true})
		if !e.SDRan("images rm --sync -- ghcr.io/app/stale:v1") {
			t.Fatalf("watermark emergency image GC must NOT defer under CPU PSI, cmds=%v", e.SDCmds)
		}
	})
}
