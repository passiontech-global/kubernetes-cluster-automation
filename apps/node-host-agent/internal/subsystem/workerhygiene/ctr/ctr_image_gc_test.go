// ctr_image_gc_test.go — unit tests for PreemptiveImageGCCheck
// (imagefs-preemptive-gc): watermark gate, !APIOK fail-closed,
// HoldLocalAction without burning cooldown, active pod ref + ImageID
// digest + core infra allowlist protection, <24h/unknown age safety,
// and oldest-first stale image pruning with 1h cooldown.
package ctr_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
}
