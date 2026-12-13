// oom_inplace_resize_guard_heap.go — HeavyCadence strictly observe-only
// static runtime heap/memlimit vs container memory limit audit for
// oom-inplace-resize-guard (W17-P2-6).
//
// Inspects Pod container Command, Args, and Env (JAVA_OPTS, JAVA_TOOL_OPTIONS,
// _JAVA_OPTIONS, JDK_JAVA_OPTIONS, CATALINA_OPTS, JVM_OPTS, NODE_OPTIONS,
// GOMEMLIMIT) for -Xmx, --max-old-space-size, and GOMEMLIMIT, flagging when the
// configured runtime ceiling exceeds 90% of container.resources.limits.memory.
//
// SYMBOL HYGIENE: package-private symbols use the oomHeap* prefix.
package resources

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	oomHeapMaxLimitRatio  = 0.90
	oomHeapEventReason    = "RuntimeHeapExceedsMemoryLimit"
	oomHeapEventCooldown  = 6 * time.Hour
	oomHeapMaxEventsSweep = 20
)

var oomHeapExceedsLimitGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_runtime_heap_exceeds_limit",
	Help: "1 while a Running pod container configures static runtime heap/memlimit (-Xmx, --max-old-space-size, GOMEMLIMIT) >90% of container resources.limits.memory.",
}, []string{"namespace", "pod", "container"})

func init() {
	ctrlmetrics.Registry.MustRegister(oomHeapExceedsLimitGauge)
}

type oomHeapFinding struct {
	namespace    string
	podName      string
	podUID       types.UID
	container    string
	runtimeKind  string
	configured   int64
	limitBytes   int64
	ratioPercent float64
}

func (c *oomResizeGuardCheck) runHeapLimitAuditDue(ctx context.Context, sc *probefw.SweepContext, pods []corev1.Pod) {
	findings := c.heapLastFindings
	if due, _ := c.heapAuditCadence.DueIn(ctx, sc.Now); due {
		findings = scanPodsStaticHeapLimits(pods)
		c.heapLastFindings = findings
		c.heapAuditCadence.Record(sc.Now, probefw.Result{Pass: len(findings) == 0})
	}

	var heapRep probefw.SweepReport
	em := k8sevents.NewEventEmitter(sc.Deps.CS, sc.Log, &c.heapEventCooldown, oomHeapEventCooldown, oomHeapMaxEventsSweep, sc.Check.CheckName(), sc.Now)
	for _, f := range findings {
		tupleKey := f.namespace + "/" + f.podName + "/" + f.container
		detail := fmt.Sprintf("heap>90%% limit: %s/%s[%s] %s=%s > 90%% of memory limit %s (%.1f%%)",
			f.namespace, f.podName, f.container, f.runtimeKind, oomHeapFormatMiB(f.configured), oomHeapFormatMiB(f.limitBytes), f.ratioPercent)
		heapRep.Flag(oomHeapExceedsLimitGauge, tupleKey, []string{f.namespace, f.podName, f.container})
		sc.Report.Find(detail)
		if !em.Capped() {
			em.Emit(ctx, "oomheap."+f.namespace+"."+f.podName+"."+f.container, k8sevents.WarningEvent{
				Namespace: f.namespace,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Pod",
					Namespace:  f.namespace,
					Name:       f.podName,
					UID:        f.podUID,
				},
				Reason: oomHeapEventReason,
				Note:   detail,
			})
		}
	}
	heapRep.Close(&c.heapAuditEmitted, oomHeapExceedsLimitGauge.DeleteLabelValues)
}

func scanPodsStaticHeapLimits(pods []corev1.Pod) []oomHeapFinding {
	var findings []oomHeapFinding
	for i := range pods {
		pod := &pods[i]
		if pod.DeletionTimestamp != nil || pod.Status.Phase != corev1.PodRunning {
			continue
		}
		scanContainers := func(containers []corev1.Container) {
			for j := range containers {
				ctr := &containers[j]
				lim, ok := ctr.Resources.Limits[corev1.ResourceMemory]
				if !ok || lim.Value() <= 0 {
					continue
				}
				limitBytes := lim.Value()
				kind, parsedBytes, found := oomHeapInspectContainer(ctr)
				if !found || parsedBytes <= 0 {
					continue
				}
				ratio := float64(parsedBytes) / float64(limitBytes)
				if ratio > oomHeapMaxLimitRatio {
					findings = append(findings, oomHeapFinding{
						namespace:    pod.Namespace,
						podName:      pod.Name,
						podUID:       pod.UID,
						container:    ctr.Name,
						runtimeKind:  kind,
						configured:   parsedBytes,
						limitBytes:   limitBytes,
						ratioPercent: ratio * 100.0,
					})
				}
			}
		}
		scanContainers(pod.Spec.Containers)
		for j := range pod.Spec.InitContainers {
			ic := &pod.Spec.InitContainers[j]
			if ic.RestartPolicy != nil && *ic.RestartPolicy == corev1.ContainerRestartPolicyAlways {
				scanContainers([]corev1.Container{*ic})
			}
		}
	}
	slices.SortFunc(findings, func(a, b oomHeapFinding) int {
		if x := cmp.Compare(a.namespace, b.namespace); x != 0 {
			return x
		}
		if x := cmp.Compare(a.podName, b.podName); x != 0 {
			return x
		}
		return cmp.Compare(a.container, b.container)
	})
	return findings
}

func oomHeapInspectContainer(ctr *corev1.Container) (kind string, bytes int64, found bool) {
	var bestKind string
	var bestBytes int64

	consider := func(k string, b int64, ok bool) {
		if !ok || b <= 0 {
			return
		}
		if b > bestBytes {
			bestBytes = b
			bestKind = k
		}
	}

	// Collect tokens from Command, Args (splitting shell-wrapped command strings), and runtime *OPTS env vars.
	var tokens []string
	for _, cmd := range ctr.Command {
		tokens = append(tokens, strings.Fields(cmd)...)
	}
	for _, arg := range ctr.Args {
		tokens = append(tokens, strings.Fields(arg)...)
	}
	for _, env := range ctr.Env {
		if env.Name == "GOMEMLIMIT" && env.Value != "" {
			if b, ok := oomHeapParseGoMemLimit(env.Value); ok {
				consider("GOMEMLIMIT", b, true)
			}
			continue
		}
		if env.Value == "" {
			continue
		}
		switch env.Name {
		case "JAVA_OPTS", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS",
			"CATALINA_OPTS", "JVM_OPTS", "NODE_OPTIONS":
			tokens = append(tokens, strings.Fields(env.Value)...)
		}
	}

	for i := 0; i < len(tokens); i++ {
		tok := strings.Trim(tokens[i], `"'`)
		if tok == "" {
			continue
		}
		if strings.HasPrefix(tok, "-Xmx") {
			if b, ok := oomHeapParseJVMSize(strings.TrimPrefix(tok, "-Xmx")); ok {
				consider("-Xmx", b, true)
			}
			continue
		}
		if val, ok := strings.CutPrefix(tok, "--max-old-space-size="); ok {
			if b, ok := oomHeapParseNodeOldSpace(val); ok {
				consider("--max-old-space-size", b, true)
			}
			continue
		}
		if val, ok := strings.CutPrefix(tok, "--max_old_space_size="); ok {
			if b, ok := oomHeapParseNodeOldSpace(val); ok {
				consider("--max-old-space-size", b, true)
			}
			continue
		}
		if (tok == "--max-old-space-size" || tok == "--max_old_space_size") && i+1 < len(tokens) {
			next := strings.Trim(tokens[i+1], `"'`)
			if b, ok := oomHeapParseNodeOldSpace(next); ok {
				consider("--max-old-space-size", b, true)
				i++
			}
		}
	}

	return bestKind, bestBytes, bestBytes > 0
}

func oomHeapParseJVMSize(raw string) (int64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	lower := strings.ToLower(s)
	var mult int64 = 1
	var numStr string
	switch {
	case strings.HasSuffix(lower, "ti"):
		mult = 1 << 40
		numStr = s[:len(s)-2]
	case strings.HasSuffix(lower, "gi"):
		mult = 1 << 30
		numStr = s[:len(s)-2]
	case strings.HasSuffix(lower, "mi"):
		mult = 1 << 20
		numStr = s[:len(s)-2]
	case strings.HasSuffix(lower, "ki"):
		mult = 1 << 10
		numStr = s[:len(s)-2]
	case strings.HasSuffix(lower, "t"):
		mult = 1 << 40
		numStr = s[:len(s)-1]
	case strings.HasSuffix(lower, "g"):
		mult = 1 << 30
		numStr = s[:len(s)-1]
	case strings.HasSuffix(lower, "m"):
		mult = 1 << 20
		numStr = s[:len(s)-1]
	case strings.HasSuffix(lower, "k"):
		mult = 1 << 10
		numStr = s[:len(s)-1]
	default:
		numStr = s
	}
	return oomHeapScaleInt64(numStr, mult)
}

func oomHeapParseNodeOldSpace(raw string) (int64, bool) {
	return oomHeapScaleInt64(strings.TrimSpace(raw), 1<<20) // Node.js unit is MiB
}

func oomHeapParseGoMemLimit(raw string) (int64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	suffixUnits := []struct {
		suffix string
		mult   int64
	}{
		{"TiB", 1 << 40},
		{"GiB", 1 << 30},
		{"MiB", 1 << 20},
		{"KiB", 1 << 10},
		{"TB", 1_000_000_000_000},
		{"GB", 1_000_000_000},
		{"MB", 1_000_000},
		{"KB", 1_000},
		{"Ti", 1 << 40},
		{"Gi", 1 << 30},
		{"Mi", 1 << 20},
		{"Ki", 1 << 10},
		{"B", 1},
	}
	for _, u := range suffixUnits {
		if numStr, ok := strings.CutSuffix(s, u.suffix); ok {
			return oomHeapScaleInt64(numStr, u.mult)
		}
	}
	return oomHeapScaleInt64(s, 1)
}

func oomHeapScaleInt64(numStr string, mult int64) (int64, bool) {
	if numStr == "" || mult <= 0 {
		return 0, false
	}
	n, err := strconv.ParseInt(numStr, 10, 64)
	if err != nil || n <= 0 {
		return 0, false
	}
	if n > math.MaxInt64/mult {
		return 0, false
	}
	return n * mult, true
}

func oomHeapFormatMiB(b int64) string {
	const mib = 1024 * 1024
	if b >= mib && b%mib == 0 {
		return fmt.Sprintf("%dMi", b/mib)
	}
	return fmt.Sprintf("%.1fMi", float64(b)/float64(mib))
}
