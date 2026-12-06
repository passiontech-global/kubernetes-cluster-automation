// coredns_corefile_audit.go — static Corefile posture audit for
// coredns-forward-saturation (P0-3): inspects kube-system/coredns ConfigMap
// (detect-only — never edits the ConfigMap) for two known DNS outage hazards:
//  1. autopath_kubernetes: `autopath @kubernetes` causes stale-IP/NXDOMAIN
//     and memory-bloat bugs in CoreDNS.
//  2. forward_resolv_conf_missing_loop: `forward . /etc/resolv.conf` without
//     a `loop` plugin in the same server block causes infinite forwarding loops
//     when node resolv.conf points to cluster/host CoreDNS.
//
// Emits GaugeLedger-managed node_automation_coredns_config_risk{namespace,name,reason}
// and 6h-deduped CoreDNSCorefileRisk Warning Events.
package coredns

import (
	"cmp"
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	coreDNSConfigMapNS          = "kube-system"
	coreDNSConfigMapName        = "coredns"
	coreDNSCorefileKey          = "Corefile"
	coreDNSCorefileEventReason  = "CoreDNSCorefileRisk"
	coreDNSCorefileEventCool    = 6 * time.Hour
	corefileReasonAutopath      = "autopath_kubernetes"
	corefileReasonForwardNoLoop = "forward_resolv_conf_missing_loop"
)

var coreDNSConfigRiskGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_coredns_config_risk",
	Help: "1 while kube-system/coredns Corefile carries a hazardous plugin posture (autopath_kubernetes, forward_resolv_conf_missing_loop).",
}, []string{"namespace", "name", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(coreDNSConfigRiskGauge)
}

type corefileRisk struct {
	reason string
	note   string
}

func (p *coreDNSForwardSaturationCheck) auditCorefilePosture(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	summaryRep *probefw.SweepReport,
	corefileRep *probefw.SweepReport,
) {
	cm, err := p.GetConfigMap(ctx, coreDNSConfigMapNS, coreDNSConfigMapName)
	if err != nil {
		if apierrors.IsNotFound(err) {
			return
		}
		if apierrors.IsForbidden(err) {
			log.V(1).Info("coredns corefile audit skipped (403)", "error", err)
			corefileRep.CarryLedgerTo(&p.corefileEmitted, "coredns configmap forbidden (403)", summaryRep, nil)
			return
		}
		corefileRep.CarryLedgerTo(&p.corefileEmitted, "coredns configmap get error", summaryRep, nil)
		summaryRep.InfraErr(fmt.Errorf("get %s/%s configmap: %w", coreDNSConfigMapNS, coreDNSConfigMapName, err))
		return
	}
	if cm == nil {
		return
	}
	corefile := cm.Data[coreDNSCorefileKey]
	if strings.TrimSpace(corefile) == "" {
		return
	}
	risks := analyzeCorefilePosture(corefile)
	for _, r := range risks {
		key := coreDNSConfigMapNS + "/" + coreDNSConfigMapName + "/" + r.reason
		corefileRep.Flag(coreDNSConfigRiskGauge, key, []string{coreDNSConfigMapNS, coreDNSConfigMapName, r.reason})
		summaryRep.Find(fmt.Sprintf("%s/%s (%s)", coreDNSConfigMapNS, coreDNSConfigMapName, r.reason))
		ck := probefw.SelfHealKey(CheckNameCoreDNSForwardSaturation, "corefile/"+r.reason)
		probefw.EmitWarningDeduped(ctx, p.CS, log, &p.corefileEventCooldown, ck, coreDNSCorefileEventCool, now, k8sevents.WarningEvent{
			Name:      k8sevents.TruncatedEventName("coredns-corefile."+r.reason, key, now),
			Namespace: coreDNSConfigMapNS,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "ConfigMap",
				Namespace:  coreDNSConfigMapNS,
				Name:       coreDNSConfigMapName,
				UID:        cm.UID,
			},
			Reason:            coreDNSCorefileEventReason,
			Note:              r.note,
			ReportingInstance: cmp.Or(p.Name, CheckNameCoreDNSForwardSaturation),
			Now:               now,
		})
	}
}

func analyzeCorefilePosture(corefile string) []corefileRisk {
	type blockState struct {
		hasForwardResolvConf bool
		hasLoop              bool
	}

	var (
		hasAutopath bool
		hasTopBlock bool
		depth0Stmts [][]string
		blocks      []blockState
		cur         blockState
		depth       int
	)

	checkDirective := func(fields []string, target *blockState) {
		if len(fields) == 0 {
			return
		}
		switch fields[0] {
		case "autopath":
			for _, arg := range fields[1:] {
				if arg == "@kubernetes" || strings.HasPrefix(arg, "@kubernetes.") {
					hasAutopath = true
					break
				}
			}
		case "forward":
			hasDot := false
			hasResolvConf := false
			for _, arg := range fields[1:] {
				if arg == "." {
					hasDot = true
				}
				if arg == "/etc/resolv.conf" {
					hasResolvConf = true
				}
			}
			if hasDot && hasResolvConf {
				target.hasForwardResolvConf = true
			}
		case "loop":
			target.hasLoop = true
		}
	}

	for rawLine := range strings.SplitSeq(corefile, "\n") {
		line := strings.TrimSpace(stripCorefileComment(rawLine))
		if line == "" {
			continue
		}
		tokens := tokenizeCorefileLine(line)
		var stmt []string
		flushStmt := func() {
			if len(stmt) == 0 {
				return
			}
			switch depth {
			case 0:
				depth0Stmts = append(depth0Stmts, stmt)
			case 1:
				checkDirective(stmt, &cur)
			}
			stmt = nil
		}
		for _, tok := range tokens {
			switch tok {
			case ";":
				flushStmt()
			case "{":
				if depth == 0 {
					// Tokens preceding a top-level `{` are server block labels.
					stmt = nil
					hasTopBlock = true
					cur = blockState{}
				} else {
					flushStmt()
				}
				depth++
			case "}":
				flushStmt()
				if depth > 0 {
					depth--
					if depth == 0 {
						blocks = append(blocks, cur)
					}
				}
			default:
				stmt = append(stmt, tok)
			}
		}
		flushStmt()
	}
	if depth > 0 {
		blocks = append(blocks, cur)
	}
	if !hasTopBlock {
		var topBlock blockState
		for _, stmt := range depth0Stmts {
			checkDirective(stmt, &topBlock)
		}
		blocks = append(blocks, topBlock)
	}

	var forwardMissingLoop bool
	for _, b := range blocks {
		if b.hasForwardResolvConf && !b.hasLoop {
			forwardMissingLoop = true
			break
		}
	}

	var out []corefileRisk
	if hasAutopath {
		out = append(out, corefileRisk{
			reason: corefileReasonAutopath,
			note:   "kube-system/coredns Corefile enables `autopath @kubernetes`, which is a known source of stale DNS answers and CoreDNS memory bloat",
		})
	}
	if forwardMissingLoop {
		out = append(out, corefileRisk{
			reason: corefileReasonForwardNoLoop,
			note:   "kube-system/coredns Corefile uses `forward . /etc/resolv.conf` without the `loop` plugin, risking an infinite DNS forwarding loop",
		})
	}
	return out
}

func stripCorefileComment(line string) string {
	inQuote := false
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inQuote {
			escaped = true
			continue
		}
		if c == '"' {
			inQuote = !inQuote
			continue
		}
		if c == '#' && !inQuote {
			return line[:i]
		}
	}
	return line
}

func tokenizeCorefileLine(line string) []string {
	// Separate '{', '}', and ';' outside quotes so single-line server blocks
	// such as `.:53 { forward . /etc/resolv.conf; loop }` parse cleanly
	// without splitting delimiters or spaces inside quoted arguments.
	var tokens []string
	inQuote := false
	escaped := false
	start := -1
	flush := func(end int) {
		if start >= 0 {
			tokens = append(tokens, line[start:end])
			start = -1
		}
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if inQuote {
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inQuote = false
			}
			continue
		}
		switch c {
		case '"':
			if start < 0 {
				start = i
			}
			inQuote = true
		case ' ', '\t', '\r', '\n', '\v', '\f':
			flush(i)
		case '{', '}', ';':
			flush(i)
			tokens = append(tokens, line[i:i+1])
		default:
			if start < 0 {
				start = i
			}
		}
	}
	flush(len(line))
	return tokens
}
