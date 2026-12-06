// ctr_image_gc.go — preemptive containerd image GC (imagefs-preemptive-gc).
//
// Triggers before kubelet's hard eviction threshold (92%): when the
// /var/lib/k0s filesystem reaches ImageGCWatermark (default 78%), prunes
// unreferenced containerd images older than ImageGCMinAge (default 24h)
// on a ImageGCCooldown (default 1h) rate budget.
//
// Safety invariants:
//   - Never runs when !e.APIOK (fails closed if active node pods cannot
//     be verified from the apiserver).
//   - Respects HoldLocalAction (cluster maintenance window), checking
//     HoldLocalAction BEFORE RateTrySpend so maintenance never burns the
//     1h cooldown.
//   - Protects every image referenced by active pods on this node (both
//     normalized ref and ImageID digest), plus core infrastructure images
//     (pause, node-host-agent, cilium, calico, linkerd, kube-proxy, coredns).
//   - Confirms image age >= 24h via on-disk content blob mtime first,
//     falling back to `k0s ctr -n k8s.io content ls`; fails closed if
//     age cannot be verified.
package ctr

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

const (
	preemptiveImageGCCooldownKey = "last-imagefs-preemptive-gc"
	// preemptiveImageGCMaxRemove bounds per-pass removals so a single GC
	// pass cannot nuke the entire warm image cache and trigger pull storms.
	preemptiveImageGCMaxRemove = 20
)

var coreProtectedImageSubstrs = []string{
	"pause",
	"node-host-agent",
	"cilium",
	"calico",
	"linkerd",
	"kube-proxy",
	"coredns",
}

// PreemptiveImageGCCheck prunes stale unreferenced containerd images when
// /var/lib/k0s hits the preemptive watermark (default 78%).
type PreemptiveImageGCCheck struct {
	d *wdeps.Deps
}

// NewPreemptiveImageGC constructs the preemptive imagefs GC check.
func NewPreemptiveImageGC(d *wdeps.Deps) *PreemptiveImageGCCheck {
	return &PreemptiveImageGCCheck{d: d}
}

// Name returns the check label / WD_SIG key.
func (c *PreemptiveImageGCCheck) Name() string { return wdeps.CheckPreemptiveImageGC }

// Run executes one preemptive image GC pass.
func (c *PreemptiveImageGCCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckPreemptiveImageGC) {
		return
	}
	used, ok := c.d.DiskMaxUsageRatio(c.d.Cfg.K0sDataDir)
	if !ok || used < c.d.Cfg.Ctr.ImageGCWatermark {
		c.d.CycleResult(wdeps.CheckPreemptiveImageGC, "ok")
		return
	}
	// Fail closed if the node pod list could not be fetched: never prune
	// images blindly without knowing which containers are active.
	if !e.APIOK {
		c.d.CycleResult(wdeps.CheckPreemptiveImageGC, "abort")
		return
	}
	cooldown := c.d.Cfg.Ctr.ImageGCCooldown
	if !c.d.State.RateOK(preemptiveImageGCCooldownKey, cooldown) {
		c.d.CycleResult(wdeps.CheckPreemptiveImageGC, "ok")
		return
	}
	// Check maintenance hold BEFORE RateTrySpend so an active maintenance
	// window pauses GC without burning the 1h cooldown budget.
	if c.d.CycleHoldLocalAction(ctx, e) {
		c.d.State.SuspectLog("imagefs-preemptive-gc-hold",
			fmt.Sprintf("suspect: k0s disk %.1f%% >= %.1f%% but cluster maintenance in progress — holding preemptive image GC",
				used*100, c.d.Cfg.Ctr.ImageGCWatermark*100),
			time.Hour)
		c.d.CycleResult(wdeps.CheckPreemptiveImageGC, "ok")
		return
	}

	images, err := c.d.Cfg.Seams.Ctr.Images(ctx)
	if err != nil {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: imagefs-preemptive-gc images ls failed: %v", err))
		c.d.CycleResult(wdeps.CheckPreemptiveImageGC, "abort")
		return
	}

	protectedRefs, protectedDigests := ActivePodImageSets(e.Pods)
	for _, img := range images {
		if img.Digest != "" && (protectedRefs[img.Ref] || protectedRefs[NormalizeCRIImageName(img.Ref)]) {
			protectedDigests[img.Digest] = true
		}
	}
	now := c.d.Cfg.Seams.Host.Clock.Now()
	minAge := c.d.Cfg.Ctr.ImageGCMinAge

	var contentAgesLoaded bool
	var contentAges map[string]time.Duration
	getContentAges := func() map[string]time.Duration {
		if contentAgesLoaded {
			return contentAges
		}
		contentAgesLoaded = true
		ages, aerr := c.d.Cfg.Seams.Ctr.ContentAges(ctx)
		if aerr == nil {
			contentAges = ages
		}
		return contentAges
	}

	type candidate struct {
		img wdeps.CtrImage
		age time.Duration
	}
	var cands []candidate
	for _, img := range images {
		if isImageProtected(img, protectedRefs, protectedDigests) {
			continue
		}
		age, ageOK := c.imageAge(img, now, getContentAges)
		if !ageOK || age < minAge {
			continue
		}
		cands = append(cands, candidate{img: img, age: age})
	}
	if len(cands) == 0 {
		c.d.CycleResult(wdeps.CheckPreemptiveImageGC, "ok")
		return
	}

	if !c.d.State.RateTrySpend(preemptiveImageGCCooldownKey, cooldown) {
		c.d.CycleResult(wdeps.CheckPreemptiveImageGC, "ok")
		return
	}

	// Prune oldest unreferenced images first, deterministic tie-break on ref.
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].age != cands[j].age {
			return cands[i].age > cands[j].age
		}
		return cands[i].img.Ref < cands[j].img.Ref
	})

	removed := 0
	for _, cand := range cands {
		if removed >= preemptiveImageGCMaxRemove {
			break
		}
		if rerr := c.d.Cfg.Seams.Ctr.RmImage(ctx, cand.img.Ref); rerr != nil {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: imagefs-preemptive-gc rm %s failed: %v", cand.img.Ref, rerr))
			continue
		}
		removed++
		c.d.Actions.WithLabelValues(wdeps.CheckPreemptiveImageGC, "image_rm").Inc()
	}
	if removed > 0 {
		c.d.State.AppendLog(fmt.Sprintf(
			"ACTION: imagefs-preemptive-gc pruned %d/%d stale unreferenced images (disk=%.1f%% >= %.1f%%)",
			removed, len(cands), used*100, c.d.Cfg.Ctr.ImageGCWatermark*100))
	}
	c.d.CycleResult(wdeps.CheckPreemptiveImageGC, "ok")
}

func (c *PreemptiveImageGCCheck) imageAge(img wdeps.CtrImage, now time.Time,
	getContentAges func() map[string]time.Duration) (time.Duration, bool) {
	if hexDigest, ok := strings.CutPrefix(img.Digest, "sha256:"); ok && hexDigest != "" {
		blobPath := filepath.Join(c.d.Cfg.K0sDataDir,
			"containerd", "io.containerd.content.v1.content", "blobs", "sha256", hexDigest)
		if fi, err := os.Stat(blobPath); err == nil {
			return now.Sub(fi.ModTime()), true
		}
	}
	if img.Digest != "" {
		if ages := getContentAges(); ages != nil {
			if age, ok := ages[img.Digest]; ok {
				return age, true
			}
		}
	}
	// Unknown age -> fail closed so fresh pulls are never evicted blindly.
	return 0, false
}

// ActivePodImageSets returns normalized image refs and sha256 digests
// referenced by pods in the supplied slice.
func ActivePodImageSets(pods []corev1.Pod) (refs, digests map[string]bool) {
	refs = make(map[string]bool)
	digests = make(map[string]bool)
	recordRef := func(spec string) {
		if spec == "" {
			return
		}
		refs[spec] = true
		refs[NormalizeCRIImageName(spec)] = true
		if d := extractSHA256Digest(spec); d != "" {
			digests[d] = true
		}
	}
	for i := range pods {
		p := &pods[i]
		for _, c := range p.Spec.Containers {
			recordRef(c.Image)
		}
		for _, c := range p.Spec.InitContainers {
			recordRef(c.Image)
		}
		for _, c := range p.Spec.EphemeralContainers {
			recordRef(c.Image)
		}
		for _, cs := range p.Status.ContainerStatuses {
			recordRef(cs.Image)
			recordRef(cs.ImageID)
		}
		for _, cs := range p.Status.InitContainerStatuses {
			recordRef(cs.Image)
			recordRef(cs.ImageID)
		}
		for _, cs := range p.Status.EphemeralContainerStatuses {
			recordRef(cs.Image)
			recordRef(cs.ImageID)
		}
	}
	return refs, digests
}

func extractSHA256Digest(s string) string {
	idx := strings.Index(s, "sha256:")
	if idx < 0 {
		return ""
	}
	rest := s[idx:]
	if end := strings.IndexAny(rest, " \t\n/@"); end >= 0 {
		rest = rest[:end]
	}
	return rest
}

// IsImageRefProtected reports whether an image ref matches the protected
// ref or sha256 digest sets returned by ActivePodImageSets.
func IsImageRefProtected(ref string, refs, digests map[string]bool) bool {
	return isImageProtected(wdeps.CtrImage{Ref: ref}, refs, digests)
}

func isImageProtected(img wdeps.CtrImage, refs, digests map[string]bool) bool {
	if refs[img.Ref] || refs[NormalizeCRIImageName(img.Ref)] {
		return true
	}
	if img.Digest != "" && digests[img.Digest] {
		return true
	}
	if d := extractSHA256Digest(img.Ref); d != "" && digests[d] {
		return true
	}
	return isCoreProtectedImage(img.Ref)
}

func isCoreProtectedImage(ref string) bool {
	repo := ref
	if i := strings.IndexByte(repo, '@'); i >= 0 {
		repo = repo[:i]
	}
	if j := strings.LastIndexByte(repo, ':'); j > strings.LastIndexByte(repo, '/') {
		repo = repo[:j]
	}
	repo = strings.ToLower(repo)
	for _, sub := range coreProtectedImageSubstrs {
		if strings.Contains(repo, sub) {
			return true
		}
	}
	return false
}
