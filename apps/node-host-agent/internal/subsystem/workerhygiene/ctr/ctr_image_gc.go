// ctr_image_gc.go — preemptive & periodic containerd image GC (imagefs-preemptive-gc).
//
// Triggers before kubelet's hard eviction threshold (92%): when the
// /var/lib/k0s filesystem reaches ImageGCWatermark (default 78%), or
// optionally on a periodic schedule when ImageGCInterval > 0 (default 0,
// disabled), prunes unreferenced containerd images older than
// ImageGCMinAge (default 24h) on a ImageGCCooldown (default 1h) rate budget.
//
// On periodic runs with ImageGCMaxTagsPerRepo > 0 (default 0, disabled),
// retains up to N newest unreferenced digests per repository (in addition
// to protected images) and evicts older stale unreferenced digests.
// Per-pass removals are bounded by ImageGCMaxRemove (default 20).
//
// Safety invariants:
//   - Never runs when !e.APIOK (fails closed if active node pods cannot
//     be verified from the apiserver).
//   - Never runs when containerd containers ls fails (fails closed so
//     live containers without matching pod status are protected).
//   - Respects HoldLocalAction (cluster maintenance window), checking
//     HoldLocalAction BEFORE RateTrySpend so maintenance never burns the
//     cooldown or periodic budget.
//   - Protects every image referenced by active pods on this node (both
//     normalized ref and ImageID digest), every live containerd container
//     image ref/digest, ref→digest propagation across listed images, plus
//     core infrastructure images (pause, node-host-agent, cilium, calico,
//     linkerd, kube-proxy, coredns, k0sproject).
//   - Confirms image age >= ImageGCMinAge via on-disk content blob mtime
//     first, falling back to `k0s ctr -n k8s.io content ls`; fails closed
//     if age cannot be verified.
//   - Spegel compatible: removes image refs only via RmImage (never sets
//     discard_unpacked_layers = true or touches content/overlayfs directly).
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
	preemptiveImageGCPeriodicKey = "last-imagefs-preemptive-gc-periodic"
	// preemptiveImageGCMaxRemove is the fallback per-pass cap when
	// CtrConfig.ImageGCMaxRemove is unset/non-positive so a single GC pass
	// cannot nuke the entire warm image cache and trigger pull storms.
	preemptiveImageGCMaxRemove = 20

	imageGCReasonWatermark = "watermark"
	imageGCReasonPeriodic  = "periodic"
)

var coreProtectedImageSubstrs = []string{
	"pause",
	"node-host-agent",
	"cilium",
	"calico",
	"linkerd",
	"kube-proxy",
	"coredns",
	"k0sproject",
}

// PreemptiveImageGCCheck prunes stale unreferenced containerd images when
// /var/lib/k0s hits the preemptive watermark (default 78%) or on an
// optional periodic interval (ImageGCInterval > 0).
type PreemptiveImageGCCheck struct {
	d *wdeps.Deps
}

// NewPreemptiveImageGC constructs the preemptive imagefs GC check.
func NewPreemptiveImageGC(d *wdeps.Deps) *PreemptiveImageGCCheck {
	return &PreemptiveImageGCCheck{d: d}
}

// Name returns the check label / WD_SIG key.
func (c *PreemptiveImageGCCheck) Name() string { return wdeps.CheckPreemptiveImageGC }

type imageGCCandidate struct {
	img wdeps.CtrImage
	age time.Duration
}

// Run executes one preemptive or periodic image GC pass.
func (c *PreemptiveImageGCCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckPreemptiveImageGC) {
		return
	}
	used, ok := c.d.DiskMaxUsageRatio(c.d.Cfg.K0sDataDir)
	reason := ""
	switch {
	case ok && used >= c.d.Cfg.Ctr.ImageGCWatermark:
		reason = imageGCReasonWatermark
	case c.d.Cfg.Ctr.ImageGCInterval > 0 &&
		c.d.State.RateOK(preemptiveImageGCPeriodicKey, c.d.Cfg.Ctr.ImageGCInterval):
		reason = imageGCReasonPeriodic
	default:
		c.d.CycleResult(wdeps.CheckPreemptiveImageGC, "ok")
		return
	}
	// Fail closed if the node pod list could not be fetched: never prune
	// images blindly without knowing which containers are active.
	if !e.APIOK {
		c.d.CycleResult(wdeps.CheckPreemptiveImageGC, "abort")
		return
	}
	// Defer non-critical periodic sweeps under heavy CPU PSI stall; NEVER
	// defer watermark emergency GC when disk is already past threshold.
	if reason == imageGCReasonPeriodic {
		if avg60, overloaded := c.d.CPUPSIOverloaded(e); overloaded {
			c.d.State.SuspectLog("imagefs-preemptive-gc-cpu-backoff",
				fmt.Sprintf("deferring periodic image GC under CPU PSI pressure (some avg60=%.1f)", avg60),
				15*time.Minute)
			c.d.CycleResult(wdeps.CheckPreemptiveImageGC, "ok")
			return
		}
	}
	cooldown := c.d.Cfg.Ctr.ImageGCCooldown
	if !c.d.State.RateOK(preemptiveImageGCCooldownKey, cooldown) {
		c.d.CycleResult(wdeps.CheckPreemptiveImageGC, "ok")
		return
	}
	// Check maintenance hold BEFORE RateTrySpend so an active maintenance
	// window pauses GC without burning the cooldown or periodic budget.
	if c.d.CycleHoldLocalAction(ctx, e) {
		var msg string
		if reason == imageGCReasonWatermark {
			msg = fmt.Sprintf("suspect: k0s disk %.1f%% >= %.1f%% but cluster maintenance in progress — holding preemptive image GC",
				used*100, c.d.Cfg.Ctr.ImageGCWatermark*100)
		} else {
			msg = fmt.Sprintf("suspect: periodic image GC due (interval=%s) but cluster maintenance in progress — holding image GC",
				c.d.Cfg.Ctr.ImageGCInterval)
		}
		c.d.State.SuspectLog("imagefs-preemptive-gc-hold", msg, time.Hour)
		c.d.CycleResult(wdeps.CheckPreemptiveImageGC, "ok")
		return
	}

	images, viaGRPC, err := c.d.Cfg.Seams.Ctr.ImagesWithTransport(ctx)
	if err != nil {
		if c.d.ImageGCErrorsTotal != nil {
			c.d.ImageGCErrorsTotal.WithLabelValues("images").Inc()
		}
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: imagefs-preemptive-gc images ls failed: %v", err))
		c.d.CycleResult(wdeps.CheckPreemptiveImageGC, "abort")
		return
	}

	// Pin containers listing to the exact same transport as images ls so
	// live containers without pod status (e.g. Created/exiting) stay protected.
	containers, cerr := c.d.Cfg.Seams.Ctr.ContainersStrict(ctx, viaGRPC)
	if cerr != nil {
		if c.d.ImageGCErrorsTotal != nil {
			c.d.ImageGCErrorsTotal.WithLabelValues("containers").Inc()
		}
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: imagefs-preemptive-gc containers ls failed: %v — fail closed", cerr))
		c.d.CycleResult(wdeps.CheckPreemptiveImageGC, "abort")
		return
	}

	protectedRefs, protectedDigests := ActivePodImageSets(e.Pods)
	for _, ct := range containers {
		recordProtectedRef(ct.Image, protectedRefs, protectedDigests)
	}
	// Propagate protection from matched refs/digests to the listed image digest
	// so companion tag/digest records sharing a digest are never pruned.
	for _, img := range images {
		if img.Digest == "" {
			continue
		}
		if protectedRefs[img.Ref] || protectedRefs[NormalizeCRIImageName(img.Ref)] {
			protectedDigests[img.Digest] = true
			continue
		}
		if d := extractSHA256Digest(img.Ref); d != "" && protectedDigests[d] {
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

	// Gather all unprotected images with verifiable age so periodic
	// MAX_TAGS_PER_REPO ranks fresh unreferenced tags ahead of stale ones
	// (still never evicting anything with age < minAge).
	var knownUnprotected []imageGCCandidate
	for _, img := range images {
		if isImageProtected(img, protectedRefs, protectedDigests) {
			continue
		}
		age, ageOK := c.imageAge(img, now, getContentAges)
		if !ageOK {
			continue
		}
		knownUnprotected = append(knownUnprotected, imageGCCandidate{img: img, age: age})
	}

	cands := selectImageGCCandidates(knownUnprotected, minAge, reason, c.d.Cfg.Ctr.ImageGCMaxTagsPerRepo)
	if c.d.ImageGCCandidates != nil {
		c.d.ImageGCCandidates.Set(float64(len(cands)))
	}
	if len(cands) == 0 {
		if reason == imageGCReasonPeriodic {
			c.d.State.RateSpend(preemptiveImageGCPeriodicKey)
		}
		if c.d.ImageGCLastSuccessTimestamp != nil {
			c.d.ImageGCLastSuccessTimestamp.Set(float64(now.Unix()))
		}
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

	maxRemove := c.d.Cfg.Ctr.ImageGCMaxRemove
	if maxRemove <= 0 {
		maxRemove = preemptiveImageGCMaxRemove
	}
	removed := 0
	rmErrs := 0
	for _, cand := range cands {
		if removed >= maxRemove {
			break
		}
		if rerr := c.d.Cfg.Seams.Ctr.RmImage(ctx, cand.img.Ref); rerr != nil {
			rmErrs++
			if c.d.ImageGCErrorsTotal != nil {
				c.d.ImageGCErrorsTotal.WithLabelValues("rm").Inc()
			}
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: imagefs-preemptive-gc rm %s failed: %v", cand.img.Ref, rerr))
			continue
		}
		removed++
		c.d.Actions.WithLabelValues(wdeps.CheckPreemptiveImageGC, "image_rm").Inc()
		if c.d.ImageGCRemovedTotal != nil {
			c.d.ImageGCRemovedTotal.WithLabelValues(reason).Inc()
		}
	}
	// Only consume the periodic interval and advance last-success when at least
	// one removal succeeded (or zero errors occurred). On 100% failure, let the
	// shorter cooldown throttle retries instead of sleeping ImageGCInterval.
	if removed == 0 && rmErrs > 0 {
		c.d.CycleResult(wdeps.CheckPreemptiveImageGC, "abort")
		return
	}
	if reason == imageGCReasonPeriodic {
		c.d.State.RateSpend(preemptiveImageGCPeriodicKey)
	}
	if c.d.ImageGCLastSuccessTimestamp != nil {
		c.d.ImageGCLastSuccessTimestamp.Set(float64(now.Unix()))
	}
	if removed > 0 {
		diskDesc := "unknown"
		if ok {
			diskDesc = fmt.Sprintf("%.1f%%", used*100)
		}
		c.d.State.AppendLog(fmt.Sprintf(
			"ACTION: imagefs-preemptive-gc pruned %d/%d stale unreferenced images (reason=%s disk=%s watermark=%.1f%%)",
			removed, len(cands), reason, diskDesc, c.d.Cfg.Ctr.ImageGCWatermark*100))
	}
	c.d.CycleResult(wdeps.CheckPreemptiveImageGC, "ok")
}

// selectImageGCCandidates applies the minAge gate and, on periodic runs with
// maxTagsPerRepo > 0, keeps the newest N unique digests per repository.
// Bare CRI `sha256:<hex>` refs are excluded from repo bucketing and retained
// whenever any real repository retains their manifest digest.
func selectImageGCCandidates(known []imageGCCandidate, minAge time.Duration, reason string, maxTagsPerRepo int) []imageGCCandidate {
	var keepSet map[string]bool
	var keepDigests map[string]bool
	if reason == imageGCReasonPeriodic && maxTagsPerRepo > 0 {
		type digestEntry struct {
			key       string
			age       time.Duration // smallest (newest) age observed for this digest in the repo
			hasDigest bool
		}
		byRepo := make(map[string]map[string]digestEntry)
		for _, cand := range known {
			if strings.HasPrefix(cand.img.Ref, "sha256:") {
				continue
			}
			repo := imageRepo(cand.img.Ref)
			dkey := cand.img.Digest
			hasDigest := dkey != ""
			if !hasDigest {
				dkey = cand.img.Ref
			}
			m := byRepo[repo]
			if m == nil {
				m = make(map[string]digestEntry)
				byRepo[repo] = m
			}
			if prev, exists := m[dkey]; !exists || cand.age < prev.age {
				m[dkey] = digestEntry{key: dkey, age: cand.age, hasDigest: hasDigest}
			}
		}
		keepSet = make(map[string]bool)
		keepDigests = make(map[string]bool)
		for repo, digests := range byRepo {
			entries := make([]digestEntry, 0, len(digests))
			for _, entry := range digests {
				entries = append(entries, entry)
			}
			sort.Slice(entries, func(i, j int) bool {
				if entries[i].age != entries[j].age {
					return entries[i].age < entries[j].age // newest first
				}
				return entries[i].key < entries[j].key
			})
			limit := min(maxTagsPerRepo, len(entries))
			for i := range limit {
				keepSet[repo+"\x00"+entries[i].key] = true
				if entries[i].hasDigest {
					keepDigests[entries[i].key] = true
				}
			}
		}
	}

	var cands []imageGCCandidate
	for _, cand := range known {
		if cand.age < minAge {
			continue
		}
		if keepSet != nil {
			if strings.HasPrefix(cand.img.Ref, "sha256:") {
				if cand.img.Digest != "" && keepDigests[cand.img.Digest] {
					continue
				}
			} else {
				repo := imageRepo(cand.img.Ref)
				dkey := cand.img.Digest
				if dkey == "" {
					dkey = cand.img.Ref
				}
				if keepSet[repo+"\x00"+dkey] {
					continue
				}
			}
		}
		cands = append(cands, cand)
	}
	return cands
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

func recordProtectedRef(spec string, refs, digests map[string]bool) {
	if spec == "" || spec == "-" {
		return
	}
	refs[spec] = true
	refs[NormalizeCRIImageName(spec)] = true
	if d := extractSHA256Digest(spec); d != "" {
		digests[d] = true
	}
}

// ActivePodImageSets returns normalized image refs and sha256 digests
// referenced by pods in the supplied slice.
func ActivePodImageSets(pods []corev1.Pod) (refs, digests map[string]bool) {
	refs = make(map[string]bool)
	digests = make(map[string]bool)
	for i := range pods {
		p := &pods[i]
		for _, c := range p.Spec.Containers {
			recordProtectedRef(c.Image, refs, digests)
		}
		for _, c := range p.Spec.InitContainers {
			recordProtectedRef(c.Image, refs, digests)
		}
		for _, c := range p.Spec.EphemeralContainers {
			recordProtectedRef(c.Image, refs, digests)
		}
		for _, cs := range p.Status.ContainerStatuses {
			recordProtectedRef(cs.Image, refs, digests)
			recordProtectedRef(cs.ImageID, refs, digests)
		}
		for _, cs := range p.Status.InitContainerStatuses {
			recordProtectedRef(cs.Image, refs, digests)
			recordProtectedRef(cs.ImageID, refs, digests)
		}
		for _, cs := range p.Status.EphemeralContainerStatuses {
			recordProtectedRef(cs.Image, refs, digests)
			recordProtectedRef(cs.ImageID, refs, digests)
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

func imageRepo(ref string) string {
	repo := NormalizeCRIImageName(ref)
	if i := strings.IndexByte(repo, '@'); i >= 0 {
		repo = repo[:i]
	}
	if j := strings.LastIndexByte(repo, ':'); j > strings.LastIndexByte(repo, '/') {
		repo = repo[:j]
	}
	return repo
}

func isCoreProtectedImage(ref string) bool {
	repo := strings.ToLower(imageRepo(ref))
	for _, sub := range coreProtectedImageSubstrs {
		if strings.Contains(repo, sub) {
			return true
		}
	}
	return false
}
