// kubelet_posture_guard_localhost_profiles.go — W20-13 (controller half)
// Localhost Seccomp/AppArmor profile drift guard inside kubelet-posture-guard.
//
// Correlates Pods stuck in CreateContainerError or RunContainerError whose
// pod or container securityContext declares seccompProfile.type == Localhost
// or appArmorProfile.type == Localhost (extracting localhostProfile) with
// profile-missing container runtime error patterns.
//
// Emits node_automation_localhost_profile_missing{node,kind,profile},
// cooldown-deduped LocalhostProfileMissing Warning Events, and Escalate
// notifications. Strictly observe-only.
package lifecycle

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	localhostProfileKindSeccomp      = "seccomp"
	localhostProfileKindAppArmor     = "apparmor"
	localhostProfileEventReason      = "LocalhostProfileMissing"
	appArmorBetaAnnotationKeyPrefix  = "container.apparmor.security.beta.kubernetes.io/"
	appArmorBetaLocalhostValuePrefix = "localhost/"
)

type localhostProfileFinding struct {
	node          string
	kind          string
	profile       string
	podNamespace  string
	podName       string
	podUID        types.UID
	containerName string
	waitReason    string
	detail        string
}

func (c *kubeletPostureGuardCheck) auditLocalhostSecurityProfiles(
	ctx context.Context,
	sc *probefw.SweepContext,
	profileRep *probefw.SweepReport,
) {
	pods, err := sc.Deps.AllPods(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			sc.Log.V(1).Info("Pod list skipped (403) in kubelet-posture-guard localhost profile check", "error", err)
		} else {
			sc.Report.InfraErr(fmt.Errorf("list pods for localhost profile check: %w", err))
		}
		profileRep.CarryLedgerTo(&c.localhostProfileEmitted, "pod list unavailable", &sc.Report, nil)
		return
	}

	var findings []localhostProfileFinding
	for i := range pods {
		pod := &pods[i]
		if pod.DeletionTimestamp != nil || pod.Spec.NodeName == "" {
			continue
		}
		if pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
			continue
		}
		findings = append(findings, detectPodLocalhostProfileDrift(pod)...)
	}

	deduped := dedupAndSortLocalhostProfileFindings(findings)
	if len(deduped) == 0 {
		return
	}

	pol := heal.ResolvePolicy(ctx, sc.Deps.Policy)
	for _, f := range deduped {
		key := f.node + "/" + f.kind + "/" + f.profile
		profileRep.Emit(metrics.LocalhostProfileMissing, key, []string{f.node, f.kind, f.profile}, f.detail)
		sc.Report.Find(f.detail)

		if sc.Events != nil && !sc.Events.Capped() {
			sc.Events.Emit(ctx, "localhost-profile/"+key, k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("localhost-profile."+f.node+"."+f.kind, key, sc.Now),
				Namespace: f.podNamespace,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Pod",
					Namespace:  f.podNamespace,
					Name:       f.podName,
					UID:        f.podUID,
				},
				Reason:            localhostProfileEventReason,
				Note:              f.detail,
				ReportingInstance: cmp.Or(sc.Check.CheckName(), CheckNameKubeletPostureGuard),
				Now:               sc.Now,
			})
		}

		pol.Escalate(ctx, heal.EscalationEvent{
			SourceModule:      sc.Check.SpecName(),
			Severity:          "warning",
			GuardrailReason:   "localhost_profile_missing",
			TargetKind:        "Node",
			TargetName:        f.node,
			EvidenceSummary:   f.detail,
			ManualRunbookHint: fmt.Sprintf("Deploy missing localhost %s profile %q on node %s (observed on Pod %s/%s container %s)", f.kind, f.profile, f.node, f.podNamespace, f.podName, f.containerName),
		})
	}
}

func detectPodLocalhostProfileDrift(pod *corev1.Pod) []localhostProfileFinding {
	var out []localhostProfileFinding
	inspect := func(statuses []corev1.ContainerStatus) {
		for i := range statuses {
			cs := &statuses[i]
			w := cs.State.Waiting
			if w == nil {
				continue
			}
			if w.Reason != "CreateContainerError" && w.Reason != "RunContainerError" {
				continue
			}
			msgLower := strings.ToLower(w.Message)
			if !hasProfileMissingMessageHint(msgLower) {
				continue
			}

			seccompProfile, appArmorProfile := effectiveLocalhostProfiles(pod, cs.Name)
			if seccompProfile == "" && appArmorProfile == "" {
				continue
			}

			matchSeccomp := seccompProfile != "" && matchesKindProfileError(msgLower, localhostProfileKindSeccomp, seccompProfile)
			matchAppArmor := appArmorProfile != "" && matchesKindProfileError(msgLower, localhostProfileKindAppArmor, appArmorProfile)

			if matchSeccomp {
				out = append(out, localhostProfileFinding{
					node:          pod.Spec.NodeName,
					kind:          localhostProfileKindSeccomp,
					profile:       seccompProfile,
					podNamespace:  pod.Namespace,
					podName:       pod.Name,
					podUID:        pod.UID,
					containerName: cs.Name,
					waitReason:    w.Reason,
					detail: fmt.Sprintf("node %s missing localhost seccomp profile %q (Pod %s/%s[%s] %s)",
						pod.Spec.NodeName, seccompProfile, pod.Namespace, pod.Name, cs.Name, w.Reason),
				})
			}
			if matchAppArmor {
				out = append(out, localhostProfileFinding{
					node:          pod.Spec.NodeName,
					kind:          localhostProfileKindAppArmor,
					profile:       appArmorProfile,
					podNamespace:  pod.Namespace,
					podName:       pod.Name,
					podUID:        pod.UID,
					containerName: cs.Name,
					waitReason:    w.Reason,
					detail: fmt.Sprintf("node %s missing localhost apparmor profile %q (Pod %s/%s[%s] %s)",
						pod.Spec.NodeName, appArmorProfile, pod.Namespace, pod.Name, cs.Name, w.Reason),
				})
			}
		}
	}

	inspect(pod.Status.InitContainerStatuses)
	inspect(pod.Status.ContainerStatuses)
	inspect(pod.Status.EphemeralContainerStatuses)
	return out
}

func effectiveLocalhostProfiles(pod *corev1.Pod, containerName string) (seccomp, appArmor string) {
	var sec *corev1.SeccompProfile
	var aa *corev1.AppArmorProfile
	if pod.Spec.SecurityContext != nil {
		sec = pod.Spec.SecurityContext.SeccompProfile
		aa = pod.Spec.SecurityContext.AppArmorProfile
	}

	applyCS := func(csc *corev1.SecurityContext) {
		if csc == nil {
			return
		}
		if csc.SeccompProfile != nil {
			sec = csc.SeccompProfile
		}
		if csc.AppArmorProfile != nil {
			aa = csc.AppArmorProfile
		}
	}

	found := false
	for i := range pod.Spec.Containers {
		if pod.Spec.Containers[i].Name == containerName {
			applyCS(pod.Spec.Containers[i].SecurityContext)
			found = true
			break
		}
	}
	if !found {
		for i := range pod.Spec.InitContainers {
			if pod.Spec.InitContainers[i].Name == containerName {
				applyCS(pod.Spec.InitContainers[i].SecurityContext)
				found = true
				break
			}
		}
	}
	if !found {
		for i := range pod.Spec.EphemeralContainers {
			if pod.Spec.EphemeralContainers[i].Name == containerName {
				applyCS(pod.Spec.EphemeralContainers[i].SecurityContext)
				break
			}
		}
	}

	if sec != nil && sec.Type == corev1.SeccompProfileTypeLocalhost && sec.LocalhostProfile != nil {
		seccomp = strings.TrimSpace(*sec.LocalhostProfile)
	}
	if aa != nil && aa.Type == corev1.AppArmorProfileTypeLocalhost && aa.LocalhostProfile != nil {
		appArmor = strings.TrimSpace(*aa.LocalhostProfile)
	}
	if appArmor == "" && len(pod.Annotations) > 0 {
		if raw, ok := pod.Annotations[appArmorBetaAnnotationKeyPrefix+containerName]; ok {
			if prof, cut := strings.CutPrefix(strings.TrimSpace(raw), appArmorBetaLocalhostValuePrefix); cut {
				appArmor = strings.TrimSpace(prof)
			}
		}
	}
	return seccomp, appArmor
}

func hasProfileMissingMessageHint(msgLower string) bool {
	return hasProfileFailureVerb(msgLower) &&
		(strings.Contains(msgLower, "apparmor") ||
			strings.Contains(msgLower, "seccomp") ||
			strings.Contains(msgLower, "profile"))
}

func hasProfileFailureVerb(msgLower string) bool {
	for _, verb := range []string{
		"not found",
		"not loaded",
		"no such file",
		"cannot load",
		"failed to load",
		"unable to load",
		"error loading",
		"failed to open",
		"unable to open",
		"failed to apply",
		"unable to apply",
		"failed to enforce",
		"unable to enforce",
		"failed to parse",
		"unable to parse",
		"cannot find",
		"missing",
		"unknown",
		"invalid",
	} {
		if strings.Contains(msgLower, verb) {
			return true
		}
	}
	return false
}

func matchesKindProfileError(msgLower, kind, profile string) bool {
	if !hasProfileFailureVerb(msgLower) {
		return false
	}
	// Strip quoted exec: "..." targets (and paired stat <target>) so a missing
	// executable named "/seccomp" or "/apparmor" does not trigger a profile alert.
	sanitized := stripQuotedExecTarget(msgLower)
	if hasKindProfileContext(sanitized, kind) {
		return true
	}
	return profile != "" &&
		strings.Contains(sanitized, "profile") &&
		strings.Contains(sanitized, strings.ToLower(profile))
}

func hasKindProfileContext(msgLower, kind string) bool {
	if kind == localhostProfileKindSeccomp {
		for _, tok := range []string{
			"seccomp profile",
			"/kubelet/seccomp/",
			"/seccomp/",
			"seccomp:",
			"load seccomp",
			"loading seccomp",
			"apply seccomp",
			"applying seccomp",
			"enforce seccomp",
			"enforcing seccomp",
			"parse seccomp",
			"parsing seccomp",
			"open seccomp",
		} {
			if strings.Contains(msgLower, tok) {
				return true
			}
		}
		return false
	}
	// kind == localhostProfileKindAppArmor
	for _, tok := range []string{
		"apparmor profile",
		"/apparmor/",
		"apparmor:",
		"apparmor_parser",
		"load apparmor",
		"loading apparmor",
		"apply apparmor",
		"applying apparmor",
		"enforce apparmor",
		"enforcing apparmor",
		"parse apparmor",
		"parsing apparmor",
		"open apparmor",
	} {
		if strings.Contains(msgLower, tok) {
			return true
		}
	}
	return false
}

func stripQuotedExecTarget(msgLower string) string {
	const marker = `exec: "`
	out := msgLower
	for {
		idx := strings.Index(out, marker)
		if idx < 0 {
			return out
		}
		start := idx + len(marker)
		end := strings.IndexByte(out[start:], '"')
		if end < 0 {
			return out[:idx]
		}
		target := out[start : start+end]
		out = out[:idx] + out[start+end+1:]
		if target != "" {
			out = strings.ReplaceAll(out, "stat "+target, "")
		}
	}
}

func dedupAndSortLocalhostProfileFindings(in []localhostProfileFinding) []localhostProfileFinding {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]localhostProfileFinding, 0, len(in))
	for _, f := range in {
		k := f.node + "/" + f.kind + "/" + f.profile
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b localhostProfileFinding) int {
		if x := cmp.Compare(a.node, b.node); x != 0 {
			return x
		}
		if x := cmp.Compare(a.kind, b.kind); x != 0 {
			return x
		}
		return cmp.Compare(a.profile, b.profile)
	})
	return out
}
