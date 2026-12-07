// runtime_overlayfs_stale.go — the overlayfs-stale-mount guard
// (wdeps.CheckOverlayFSStale). An ESTALE / missing-lowerdir overlay
// mount failure does not heal by kubelet retrying the same corrupt
// snapshot — the layer on disk IS the problem. After the evidence
// persists for ConsecNeeded cycles the check removes the image
// through the same Seams.Ctr.RmImage + shared 15m last-ctr-image-rm
// budget the corrupted-image healer uses, so kubelet's next pull
// re-fetches the layer.
package runtime

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/ctr"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

// overlayStaleRe matches the overlayfs mount-failure signatures a
// stuck container surfaces in its Waiting message (ESTALE from a
// stale NFS-backed lowerdir, a lowerdir path containerd lost, or
// the rwlayer create error the CRI reports).
var overlayStaleRe = regexp.MustCompile(
	`ESTALE|stale file handle|failed to mount overlay: no such file or directory|failed to create ?rwlayer`)

type OverlayFSStaleCheck struct {
	d                *wdeps.Deps
	fails            int
	healedFailedUIDs map[string]bool
}

// Name returns the check label / WD_SIG key.
func (c *OverlayFSStaleCheck) Name() string { return wdeps.CheckOverlayFSStale }

// Run executes one overlayfs-stale round.
func (c *OverlayFSStaleCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckOverlayFSStale) {
		return
	}
	if !e.APIOK {
		// Inconclusive — same "keep state, never act" rule as the
		// other pod-list checks.
		c.d.CycleResult(wdeps.CheckOverlayFSStale, "abort")
		return
	}
	if c.healedFailedUIDs == nil {
		c.healedFailedUIDs = map[string]bool{}
	}
	stale := 0
	seen := map[string]bool{}
	activeUIDs := make(map[string]bool, len(e.Pods))
	var failedUIDs []string
	var runningPods []corev1.Pod
	for i := range e.Pods {
		p := &e.Pods[i]
		uid := string(p.UID)
		if uid != "" {
			activeUIDs[uid] = true
		}
		if p.Status.Phase == corev1.PodRunning && p.DeletionTimestamp == nil {
			runningPods = append(runningPods, *p)
		}
		statuses := slices.Concat(p.Status.InitContainerStatuses,
			p.Status.ContainerStatuses, p.Status.EphemeralContainerStatuses)
		match := false
		for _, cs := range statuses {
			if w := cs.State.Waiting; w != nil &&
				overlayStaleRe.MatchString(w.Message) {
				match = true
				break
			}
		}
		// A pod that exhausted retries reports the same mount
		// failure at pod level — cover that too (the container
		// Waiting state is already gone). Skip Failed pods whose UID
		// was already healed so a retained PodFailed object never
		// triggers Ctr.RmImage every 15m forever.
		if !match && p.Status.Phase == corev1.PodFailed &&
			overlayStaleRe.MatchString(p.Status.Message) {
			if uid != "" && c.healedFailedUIDs[uid] {
				continue
			}
			match = true
			if uid != "" {
				failedUIDs = append(failedUIDs, uid)
			}
		}
		if !match {
			continue
		}
		stale++
		// The image refs to rm come from the pod's OWN statuses —
		// a stale lowerdir is a layer of the image the pod asked
		// for. Normalized like the corrupted-image healer (ctr rm
		// matches store names verbatim).
		for _, cs := range statuses {
			if cs.Image != "" {
				seen[ctr.NormalizeCRIImageName(cs.Image)] = true
			}
			if cs.ImageID != "" {
				seen[ctr.NormalizeCRIImageName(cs.ImageID)] = true
			}
		}
	}
	for uid := range c.healedFailedUIDs {
		if !activeUIDs[uid] {
			delete(c.healedFailedUIDs, uid)
		}
	}
	if stale == 0 {
		c.fails = 0
		c.d.CycleResult(wdeps.CheckOverlayFSStale, "ok")
		return
	}
	c.d.OverlayFSStaleMounts += int64(stale)
	if c.d.StreakPending(&c.fails, fmt.Sprintf(
		"suspect: overlayfs-stale-mount stale_pods=%d", stale)) {
		c.d.CycleResult(wdeps.CheckOverlayFSStale, "ok")
		return
	}
	protectedRefs, protectedDigests := ctr.ActivePodImageSets(runningPods)
	for img := range seen {
		if ctr.IsImageRefProtected(img, protectedRefs, protectedDigests) {
			delete(seen, img)
		}
	}
	if len(seen) == 0 {
		// Stale evidence but no removable image ref (or all refs are
		// actively used by Running pods) — counted and logged.
		for _, uid := range failedUIDs {
			c.healedFailedUIDs[uid] = true
		}
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: overlayfs-stale-mount stale_pods=%d but no removable image refs", stale))
		c.d.CycleResult(wdeps.CheckOverlayFSStale, "ok")
		return
	}
	images := make([]string, 0, len(seen))
	for img := range seen {
		images = append(images, img)
	}
	slices.Sort(images)
	if c.d.CycleHoldLocalAction(ctx, e) {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: overlayfs-stale-mount image(s) %s - cluster maintenance hold, skip",
			strings.Join(images, " ")))
		c.d.CycleResult(wdeps.CheckOverlayFSStale, "ok")
		return
	}
	if !c.d.State.RateTrySpend("last-ctr-image-rm", wdeps.CtrImageRmInterval) {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: overlayfs-stale-mount image(s) %s - in rm cooldown (<15m), skip",
			strings.Join(images, " ")))
		c.d.CycleResult(wdeps.CheckOverlayFSStale, "ok")
		return
	}
	for _, uid := range failedUIDs {
		c.healedFailedUIDs[uid] = true
	}
	// Budget spent atomically BEFORE acting (lib.sh rate_spend
	// parity): a failed rm still consumed it.
	for _, img := range images {
		if err := c.d.Cfg.Seams.Ctr.RmImage(ctx, img); err != nil {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: overlayfs-stale-mount image rm %s failed: %v", img, err))
			continue
		}
		c.d.State.AppendLog("ACTION: overlayfs-stale-mount removed image " + img)
		c.d.Actions.WithLabelValues(wdeps.CheckOverlayFSStale, "image_rm").Inc()
	}
	c.d.CycleResult(wdeps.CheckOverlayFSStale, "ok")
}
