// fenceprobe_confirm.go — closed-loop read-only provider power verification
// before branch-(b) out-of-service fencing.
package deadnodesweeper

import (
	"context"
	"errors"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/fencecfg"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fenceprobe"
)

type fenceTemplateCache struct {
	fetched   bool
	avail     bool
	templates []fencecfg.Template
}

type hardwarePowerVerdict int

const (
	hardwarePowerFallback hardwarePowerVerdict = iota
	hardwarePowerOff
	hardwarePowerBlocked
)

// confirmHardwarePower queries read-only FAR template provider power status
// for a branch-(b) dead node candidate. PowerOff unlocks out-of-service
// tainting even with stateful holders; PowerOn, PowerUnknown, or ambiguous
// template/instance matches block tainting and escalate; missing templates,
// unmapped nodes, RBAC 403/404, or provider/credential errors fall back cleanly
// to the existing stateful-workload safety gate.
func (s *deadNodeSweeper) confirmHardwarePower(
	ctx context.Context,
	node *corev1.Node,
	stuckCount int,
	tplCache *fenceTemplateCache,
	secretCache map[fencecfg.SecretRef]*corev1.Secret,
) (hardwarePowerVerdict, string) {
	log := logf.FromContext(ctx)
	if s.fenceProbeDisabled || s.dyn == nil || node == nil {
		return hardwarePowerFallback, ""
	}
	if !tplCache.fetched {
		tplCache.fetched = true
		templates, avail, err := fencecfg.ListTemplates(ctx, s.dyn)
		if err != nil {
			log.Info("fencecfg template list unavailable — falling back to stateful gate",
				"node", node.Name, "err", heal.RedactSensitiveText(err.Error()))
			return hardwarePowerFallback, ""
		}
		tplCache.avail = avail
		tplCache.templates = templates
	}
	if !tplCache.avail || len(tplCache.templates) == 0 {
		return hardwarePowerFallback, ""
	}

	match, res, err := fencecfg.ProbeNodeFromTemplates(
		ctx,
		fencecfg.ClientsetSecretGetter(s.cs),
		secretCache,
		s.fenceClientFactory,
		tplCache.templates,
		node,
		fencecfg.DefaultCallTimeout,
	)
	if err == nil && res.PowerState == fenceprobe.PowerOff {
		log.Info("fenceprobe confirmed hardware PowerOff — out-of-service taint unlocked",
			"node", node.Name, "provider", match.Provider, "plug", match.Plug, "stuckPods", stuckCount)
		return hardwarePowerOff, fmt.Sprintf("%s/%s", match.Provider, match.Plug)
	}
	if err == nil && res.PowerState == fenceprobe.PowerOn {
		evidence := heal.RedactSensitiveText(fmt.Sprintf(
			"Dead node candidate %s (%d stuck pods) reported PowerOn by hardware fenceprobe (%s/%s); out-of-service taint blocked to prevent live-node split-brain",
			node.Name, stuckCount, match.Provider, match.Plug,
		))
		log.Info("BLOCK: dead node candidate is PowerOn per fenceprobe — out-of-service taint blocked",
			"node", node.Name, "provider", match.Provider, "plug", match.Plug, "stuckPods", stuckCount)
		heal.Escalate(ctx, heal.EscalationEvent{
			SourceModule:      s.queue,
			Severity:          "critical",
			GuardrailReason:   "fenceprobe_power_on",
			TargetKind:        "Node",
			TargetName:        node.Name,
			EvidenceSummary:   evidence,
			ManualRunbookHint: fmt.Sprintf("Investigate why host %s still reports PowerOn in %s while Ready=Unknown; check host networking/kubelet before fencing", node.Name, match.Provider),
			Node:              node,
		})
		return hardwarePowerBlocked, ""
	}
	if errors.Is(err, fencecfg.ErrPowerUnknown) || (err == nil && res.PowerState == fenceprobe.PowerUnknown) {
		errText := ""
		if err != nil {
			errText = heal.RedactSensitiveText(err.Error())
		}
		evidence := heal.RedactSensitiveText(fmt.Sprintf(
			"Dead node candidate %s (%d stuck pods) reported PowerUnknown by hardware fenceprobe (%s/%s): %s",
			node.Name, stuckCount, match.Provider, match.Plug, errText,
		))
		log.Info("BLOCK: dead node candidate returned PowerUnknown per fenceprobe — out-of-service taint blocked",
			"node", node.Name, "provider", match.Provider, "plug", match.Plug, "err", errText)
		heal.Escalate(ctx, heal.EscalationEvent{
			SourceModule:      s.queue,
			Severity:          "critical",
			GuardrailReason:   "fenceprobe_power_unknown",
			TargetKind:        "Node",
			TargetName:        node.Name,
			EvidenceSummary:   evidence,
			ManualRunbookHint: fmt.Sprintf("Confirm out-of-band power state of host %s in %s console before applying out-of-service taint", node.Name, match.Provider),
			Node:              node,
		})
		return hardwarePowerBlocked, ""
	}
	if errors.Is(err, fencecfg.ErrAmbiguousTemplate) || errors.Is(err, fencecfg.ErrAmbiguousInstance) {
		errText := heal.RedactSensitiveText(err.Error())
		evidence := fmt.Sprintf(
			"Dead node candidate %s (%d stuck pods) had ambiguous fenceprobe identity: %s",
			node.Name, stuckCount, errText,
		)
		log.Info("BLOCK: dead node candidate has ambiguous fenceprobe mapping — out-of-service taint blocked",
			"node", node.Name, "err", errText)
		heal.Escalate(ctx, heal.EscalationEvent{
			SourceModule:      s.queue,
			Severity:          "critical",
			GuardrailReason:   "fenceprobe_ambiguous",
			TargetKind:        "Node",
			TargetName:        node.Name,
			EvidenceSummary:   evidence,
			ManualRunbookHint: "Deduplicate FenceAgentsRemediationTemplate selector or provider instance naming for node " + node.Name,
			Node:              node,
		})
		return hardwarePowerBlocked, ""
	}

	// Missing template, unmapped node, RBAC 403, missing Secret, auth failure,
	// or transient provider error: degrade cleanly to the existing stateful gate.
	errText := ""
	if err != nil {
		errText = heal.RedactSensitiveText(err.Error())
	}
	log.Info("fenceprobe inconclusive — falling back to stateful-workload safety gate",
		"node", node.Name, "err", errText)
	return hardwarePowerFallback, ""
}
