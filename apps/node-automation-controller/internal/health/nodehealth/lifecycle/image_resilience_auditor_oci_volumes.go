// image_resilience_auditor_oci_volumes.go — W20-6 K8s 1.35–1.37 OCI
// ImageVolume (spec.volumes[].image) digest-pinning posture and stuck
// pull/mount Event correlation guard inside image-resilience-auditor.
//
// Strictly observe-only: exports node_automation_image_volume_issue
// {namespace,pod,volume,reason}, emits cooldown-deduped ImageVolumeIssue
// Warning Events, and escalates via heal.ResolvePolicy. Zero pod deletions.
package lifecycle

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	imageVolumeStuckMinAge        = 10 * time.Minute
	imageVolumeEventCooldown      = time.Hour
	imageVolumeEventReason        = "ImageVolumeIssue"
	imageVolumeReasonUnpinnedTag  = "unpinned_tag"
	imageVolumeReasonFailedMount  = "failed_mount"
	imageVolumeReasonImageInspect = "image_inspect_error"
	imageVolumeReasonErrImagePull = "err_image_pull"
)

type imageVolumeFinding struct {
	ns       string
	pod      string
	uid      types.UID
	volume   string
	reason   string
	detail   string
	severity string
	failHard bool
}

type imageVolumePodCandidate struct {
	pod  *corev1.Pod
	vols []corev1.Volume
}

func (c *imageResilienceAuditorCheck) auditImageVolumes(
	ctx context.Context,
	sc *probefw.SweepContext,
	pods []corev1.Pod,
	imgVolRep *probefw.SweepReport,
) {
	var findings []imageVolumeFinding
	var stuckCandidates []imageVolumePodCandidate

	for i := range pods {
		pod := &pods[i]
		if pod.DeletionTimestamp != nil || kube.IsPodDeleted(ctx, pod.UID) {
			continue
		}
		if pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
			continue
		}
		if pod.Annotations["kubernetes.io/config.mirror"] != "" {
			continue
		}

		imgVols := podImageVolumes(pod)
		if len(imgVols) == 0 {
			continue
		}

		if !isMutableImageExempt(ctx, pod) {
			for _, v := range imgVols {
				ref := strings.TrimSpace(v.Image.Reference)
				if ref == "" || !isUnpinnedImageVolumeRef(ref) {
					continue
				}
				findings = append(findings, imageVolumeFinding{
					ns:       pod.Namespace,
					pod:      pod.Name,
					uid:      pod.UID,
					volume:   v.Name,
					reason:   imageVolumeReasonUnpinnedTag,
					detail:   fmt.Sprintf("Pod %s/%s OCI ImageVolume %q uses mutable/unpinned reference %q (pin @sha256: digest)", pod.Namespace, pod.Name, v.Name, ref),
					severity: "warning",
					failHard: c.failOnRisk,
				})
			}
		}

		if isPodPendingOrCreating(pod) &&
			!pod.CreationTimestamp.IsZero() &&
			k8sevents.AgeAtLeast(pod.CreationTimestamp.Time, sc.Now, imageVolumeStuckMinAge) {
			stuckCandidates = append(stuckCandidates, imageVolumePodCandidate{
				pod:  pod,
				vols: imgVols,
			})
		}
	}

	if len(stuckCandidates) > 0 {
		events, err := c.deps.AllEvents(ctx)
		if err != nil {
			if apierrors.IsForbidden(err) {
				sc.Log.V(1).Info("Event list skipped (403) in image-resilience-auditor OCI ImageVolume check", "error", err)
			} else {
				sc.Report.InfraErr(fmt.Errorf("list events for OCI ImageVolume correlation: %w", err))
			}
			activeCandVol := make(map[string]bool, len(stuckCandidates))
			for _, cand := range stuckCandidates {
				for _, v := range cand.vols {
					activeCandVol[cand.pod.Namespace+"/"+cand.pod.Name+"/"+v.Name] = true
				}
			}
			imgVolRep.CarryLedgerTo(&c.imageVolumeEmitted, "events list unavailable", &sc.Report, func(_ string, lv []string) bool {
				return len(lv) >= 4 && lv[3] != imageVolumeReasonUnpinnedTag && activeCandVol[lv[0]+"/"+lv[1]+"/"+lv[2]]
			})
		} else {
			findings = append(findings, correlateImageVolumeEvents(stuckCandidates, events)...)
		}
	}

	deduped := dedupAndSortImageVolumeFindings(findings)
	if len(deduped) == 0 {
		return
	}

	em := k8sevents.NewEventEmitter(c.deps.CS, sc.Log, &c.emptyDirEvents, imageVolumeEventCooldown,
		imageResilienceMaxEventsSweep, cmp.Or(c.deps.Name, CheckNameImageResilienceAuditor), sc.Now)
	pol := heal.ResolvePolicy(ctx, c.deps.Policy)

	for _, f := range deduped {
		key := f.ns + "/" + f.pod + "/" + f.volume + "/" + f.reason
		imgVolRep.Flag(metrics.ImageVolumeIssue, key, []string{f.ns, f.pod, f.volume, f.reason})
		if f.failHard {
			sc.Report.Find(f.detail)
		}
		if !em.Capped() {
			em.Emit(ctx, "imgvol/"+key, k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("imgvol."+f.pod+"."+f.volume, key, sc.Now),
				Namespace: f.ns,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Pod",
					Namespace:  f.ns,
					Name:       f.pod,
					UID:        f.uid,
				},
				Reason:            imageVolumeEventReason,
				Note:              f.detail,
				ReportingInstance: cmp.Or(c.deps.Name, CheckNameImageResilienceAuditor),
				Now:               sc.Now,
			})
		}
		pol.Escalate(ctx, heal.EscalationEvent{
			SourceModule:      sc.Check.SpecName(),
			Severity:          f.severity,
			GuardrailReason:   "image_volume_issue",
			TargetKind:        "Pod",
			TargetNamespace:   f.ns,
			TargetName:        f.pod,
			EvidenceSummary:   f.detail,
			ManualRunbookHint: fmt.Sprintf("Inspect OCI ImageVolume %q on Pod %s/%s (pin @sha256: digest, verify imagePullSecrets and kubelet ImageVolume mount support)", f.volume, f.ns, f.pod),
		})
	}
}

func podImageVolumes(pod *corev1.Pod) []corev1.Volume {
	var out []corev1.Volume
	for i := range pod.Spec.Volumes {
		if pod.Spec.Volumes[i].Image != nil {
			out = append(out, pod.Spec.Volumes[i])
		}
	}
	return out
}

// isUnpinnedImageVolumeRef returns true when an OCI ImageVolume reference is
// missing an immutable @sha256:/@sha512: digest or explicitly uses the :latest tag.
func isUnpinnedImageVolumeRef(ref string) bool {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" {
		return false
	}
	nameAndTag, digest, hasDigest := strings.Cut(trimmed, "@")
	if !hasDigest {
		return true
	}
	lowerDigest := strings.ToLower(digest)
	if (!strings.HasPrefix(lowerDigest, "sha256:") || len(lowerDigest) <= len("sha256:")) &&
		(!strings.HasPrefix(lowerDigest, "sha512:") || len(lowerDigest) <= len("sha512:")) {
		return true
	}
	// Even with a digest, flag explicit :latest tag posture.
	tail := nameAndTag
	if slash := strings.LastIndexByte(tail, '/'); slash >= 0 {
		tail = tail[slash+1:]
	}
	if colon := strings.LastIndexByte(tail, ':'); colon >= 0 {
		if strings.EqualFold(tail[colon+1:], "latest") {
			return true
		}
	}
	return false
}

func isPodPendingOrCreating(pod *corev1.Pod) bool {
	if pod.Status.Phase == corev1.PodPending {
		return true
	}
	check := func(statuses []corev1.ContainerStatus) bool {
		for i := range statuses {
			if w := statuses[i].State.Waiting; w != nil && w.Reason == "ContainerCreating" {
				return true
			}
		}
		return false
	}
	return check(pod.Status.InitContainerStatuses) || check(pod.Status.ContainerStatuses)
}

func classifyImageVolumeEventReason(ev *corev1.Event) (string, bool) {
	switch ev.Reason {
	case "FailedMount":
		return imageVolumeReasonFailedMount, true
	case "ImageInspectError":
		return imageVolumeReasonImageInspect, true
	case "ErrImagePull":
		return imageVolumeReasonErrImagePull, true
	}
	msg := ev.Message
	switch {
	case strings.Contains(msg, "ImageInspectError"):
		return imageVolumeReasonImageInspect, true
	case strings.Contains(msg, "ErrImagePull"):
		return imageVolumeReasonErrImagePull, true
	default:
		return "", false
	}
}

func correlateImageVolumeEvents(
	candidates []imageVolumePodCandidate,
	events []corev1.Event,
) []imageVolumeFinding {
	type podKey struct {
		ns   string
		name string
	}
	byPod := make(map[podKey][]*corev1.Event)
	for i := range events {
		ev := &events[i]
		if ev.InvolvedObject.Kind != "Pod" {
			continue
		}
		if _, ok := classifyImageVolumeEventReason(ev); !ok {
			continue
		}
		k := podKey{ns: ev.InvolvedObject.Namespace, name: ev.InvolvedObject.Name}
		byPod[k] = append(byPod[k], ev)
	}

	var out []imageVolumeFinding
	for _, cand := range candidates {
		pod := cand.pod
		podEvs := byPod[podKey{ns: pod.Namespace, name: pod.Name}]
		for _, ev := range podEvs {
			if ev.InvolvedObject.UID != "" && pod.UID != "" && ev.InvolvedObject.UID != pod.UID {
				continue
			}
			reason, ok := classifyImageVolumeEventReason(ev)
			if !ok {
				continue
			}
			matchedVols := matchImageVolumesToEvent(pod, cand.vols, ev)
			for _, vol := range matchedVols {
				out = append(out, imageVolumeFinding{
					ns:       pod.Namespace,
					pod:      pod.Name,
					uid:      pod.UID,
					volume:   vol.Name,
					reason:   reason,
					detail:   fmt.Sprintf("Pod %s/%s stuck >%s with OCI ImageVolume %q (%s: %s)", pod.Namespace, pod.Name, imageVolumeStuckMinAge, vol.Name, ev.Reason, truncateImageVolMsg(ev.Message, 140)),
					severity: "warning",
					failHard: true,
				})
			}
		}
	}
	return out
}

func matchImageVolumesToEvent(pod *corev1.Pod, vols []corev1.Volume, ev *corev1.Event) []corev1.Volume {
	msg := ev.Message
	citedNames, hasExplicitVol := extractCitedVolumeNames(msg)
	var matched []corev1.Volume
	for _, v := range vols {
		nameMatch := v.Name != "" && slices.Contains(citedNames, v.Name)
		refMatch := v.Image != nil && v.Image.Reference != "" && strings.Contains(msg, v.Image.Reference)
		if nameMatch || refMatch {
			matched = append(matched, v)
		}
	}
	if len(matched) > 0 {
		return matched
	}
	msgLower := strings.ToLower(msg)
	explicitImgVol := ev.Reason == "ImageInspectError" ||
		strings.Contains(msg, "ImageInspectError") ||
		strings.Contains(msgLower, "image volume") ||
		strings.Contains(msgLower, "imagevolume")
	if explicitImgVol && !citesOtherVolumeName(pod, vols, citedNames, hasExplicitVol) {
		return vols
	}
	return nil
}

func indexFoldASCII(s, lowerNeedle string) int {
	n := len(lowerNeedle)
	if n == 0 {
		return 0
	}
	for i := 0; i <= len(s)-n; i++ {
		matched := true
		for j := range n {
			b := s[i+j]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if b != lowerNeedle[j] {
				matched = false
				break
			}
		}
		if matched {
			return i
		}
	}
	return -1
}

func extractCitedVolumeNames(msg string) (names []string, hasExplicitVol bool) {
	for _, marker := range []string{`volume "`, `volume '`} {
		quote := marker[len(marker)-1]
		rest := msg
		for {
			idx := indexFoldASCII(rest, marker)
			if idx < 0 {
				break
			}
			hasExplicitVol = true
			rest = rest[idx+len(marker):]
			end := strings.IndexByte(rest, quote)
			if end < 0 {
				break
			}
			if name := strings.TrimSpace(rest[:end]); name != "" {
				names = append(names, name)
			}
			rest = rest[end+1:]
		}
	}

	rest := msg
	for {
		idx := indexFoldASCII(rest, "volumes=[")
		if idx < 0 {
			break
		}
		rest = rest[idx+len("volumes=["):]
		end := strings.IndexByte(rest, ']')
		if end < 0 {
			break
		}
		for _, tok := range strings.FieldsFunc(rest[:end], func(r rune) bool {
			return r == ' ' || r == '\t' || r == ','
		}) {
			if tok != "" {
				hasExplicitVol = true
				names = append(names, tok)
			}
		}
		rest = rest[end+1:]
	}

	rest = msg
	for {
		idx := indexFoldASCII(rest, "volume ")
		if idx < 0 {
			break
		}
		if idx > 0 && isVolIdentChar(rest[idx-1]) {
			rest = rest[idx+len("volume "):]
			continue
		}
		rest = rest[idx+len("volume "):]
		if len(rest) == 0 || rest[0] == '"' || rest[0] == '\'' {
			continue
		}
		end := strings.IndexFunc(rest, func(r rune) bool {
			return r == ' ' || r == '\t' || r == '\n' || r == ':' || r == ',' ||
				r == ';' || r == ')' || r == ']' || r == '"' || r == '\'' || r == '\\'
		})
		tok := rest
		if end >= 0 {
			tok = rest[:end]
		}
		if tok != "" {
			names = append(names, tok)
		}
	}

	return names, hasExplicitVol
}

func isVolIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-' || b == '_' || b == '.'
}

func citesOtherVolumeName(pod *corev1.Pod, imgVols []corev1.Volume, citedNames []string, hasExplicitVol bool) bool {
	if hasExplicitVol {
		return true
	}
	if pod == nil {
		return false
	}
	isImgVol := make(map[string]bool, len(imgVols))
	for _, v := range imgVols {
		if v.Name != "" {
			isImgVol[v.Name] = true
		}
	}
	for i := range pod.Spec.Volumes {
		name := pod.Spec.Volumes[i].Name
		if name != "" && !isImgVol[name] && slices.Contains(citedNames, name) {
			return true
		}
	}
	return false
}

func truncateImageVolMsg(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

func dedupAndSortImageVolumeFindings(in []imageVolumeFinding) []imageVolumeFinding {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]imageVolumeFinding, 0, len(in))
	for _, f := range in {
		k := f.ns + "/" + f.pod + "/" + f.volume + "/" + f.reason
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b imageVolumeFinding) int {
		if x := cmp.Compare(a.ns, b.ns); x != 0 {
			return x
		}
		if x := cmp.Compare(a.pod, b.pod); x != 0 {
			return x
		}
		if x := cmp.Compare(a.volume, b.volume); x != 0 {
			return x
		}
		return cmp.Compare(a.reason, b.reason)
	})
	return out
}
