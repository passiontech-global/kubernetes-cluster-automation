// ctr_runtimeclass.go — Wave 3 P3 #9 (global #22) observe-only RuntimeClass
// handler availability audit (wdeps.CheckCtrRuntimeClass).
//
// Cross-checks cluster node.k8s.io/v1 RuntimeClass objects whose scheduling
// nodeSelector matches this node against configured containerd CRI runtime
// handlers in config.toml on a HeavyCadence (10m). Strictly observe-only:
// exports node_host_agent_runtimeclass_missing_handlers, logs warning, and
// emits a rate-limited RuntimeClassHandlerMissing Warning Event.
package ctr

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

const (
	runtimeClassAuditCadence  = 10 * time.Minute
	runtimeClassEventCooldown = 1 * time.Hour
)

var ctrRuntimeHandlerRe = regexp.MustCompile(`(?m)^\s*\[plugins\.[^\]]*\.runtimes\.(?:"([^"]+)"|'([^']+)'|([a-zA-Z0-9_-]+))(?:\.[^\]]+)?\]`)

// RuntimeClassCheck audits RuntimeClass handlers scheduled for this node
// against containerd's configured runtime handlers. Strictly observe-only.
type RuntimeClassCheck struct {
	d         *wdeps.Deps
	lastAudit time.Time
}

// NewRuntimeClass builds the Wave 3 RuntimeClass handler audit check.
func NewRuntimeClass(d *wdeps.Deps) *RuntimeClassCheck {
	return &RuntimeClassCheck{d: d}
}

// Name returns the check label / WD_SIG key.
func (c *RuntimeClassCheck) Name() string { return wdeps.CheckCtrRuntimeClass }

// Run executes one observe-only RuntimeClass handler audit cycle.
func (c *RuntimeClassCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckCtrRuntimeClass) {
		return
	}
	if e == nil || !e.APIOK || c.d.Cfg.Client == nil || c.d.Cfg.NodeName == "" {
		c.d.CycleResult(wdeps.CheckCtrRuntimeClass, "ok")
		return
	}
	now := c.d.Cfg.Seams.Host.Clock.Now()
	if !c.lastAudit.IsZero() && now.Sub(c.lastAudit) >= 0 && now.Sub(c.lastAudit) < runtimeClassAuditCadence {
		c.d.CycleResult(wdeps.CheckCtrRuntimeClass, "ok")
		return
	}

	rcs, err := c.d.Cfg.Client.NodeV1().RuntimeClasses().List(ctx, metav1.ListOptions{ResourceVersion: "0"})
	if err != nil {
		// Fail open on missing RBAC or transient error; observe-only check.
		c.d.CycleResult(wdeps.CheckCtrRuntimeClass, "ok")
		return
	}
	if len(rcs.Items) == 0 {
		c.lastAudit = now
		if c.d.RuntimeClassMissingHandlers != nil {
			c.d.RuntimeClassMissingHandlers.Set(0)
		}
		c.d.CycleResult(wdeps.CheckCtrRuntimeClass, "ok")
		return
	}

	configured, foundConfig := c.configuredHandlers()
	if !foundConfig {
		c.d.CycleResult(wdeps.CheckCtrRuntimeClass, "abort")
		return
	}

	needNodeLabels := false
	for i := range rcs.Items {
		rc := &rcs.Items[i]
		handler := strings.TrimSpace(rc.Handler)
		if handler == "" || handler == "runc" {
			continue
		}
		if rc.Scheduling != nil && len(rc.Scheduling.NodeSelector) > 0 {
			needNodeLabels = true
			break
		}
	}
	var nodeLabels map[string]string
	if needNodeLabels {
		var labelsOK bool
		nodeLabels, labelsOK = c.nodeLabels(ctx)
		if !labelsOK {
			c.d.CycleResult(wdeps.CheckCtrRuntimeClass, "abort")
			return
		}
	}
	c.lastAudit = now

	var missing []string
	seenMissing := map[string]bool{}
	for i := range rcs.Items {
		rc := &rcs.Items[i]
		handler := strings.TrimSpace(rc.Handler)
		if handler == "" || handler == "runc" {
			continue
		}
		if rc.Scheduling != nil && len(rc.Scheduling.NodeSelector) > 0 {
			if !labelsMatchSelector(nodeLabels, rc.Scheduling.NodeSelector) {
				continue
			}
		}
		if !configured[handler] && !seenMissing[handler] {
			seenMissing[handler] = true
			missing = append(missing, fmt.Sprintf("%s(handler=%s)", rc.Name, handler))
		}
	}
	slices.Sort(missing)

	if c.d.RuntimeClassMissingHandlers != nil {
		c.d.RuntimeClassMissingHandlers.Set(float64(len(missing)))
	}
	if len(missing) == 0 {
		c.d.CycleResult(wdeps.CheckCtrRuntimeClass, "ok")
		return
	}

	msg := fmt.Sprintf("RuntimeClass handler(s) missing from containerd config on %s: %s",
		c.d.Cfg.NodeName, strings.Join(missing, ", "))
	c.d.State.SuspectLog(wdeps.CheckCtrRuntimeClass, "suspect: "+msg, runtimeClassEventCooldown)
	c.d.Actions.WithLabelValues(wdeps.CheckCtrRuntimeClass, "detect").Inc()

	if c.d.State.RateTrySpend("last-runtimeclass-missing-event", runtimeClassEventCooldown) {
		_ = c.d.EmitCheckEvent(ctx, wdeps.CheckEvent{
			Name:      fmt.Sprintf("%s.runtimeclass-missing.%x", c.d.Cfg.NodeName, now.UnixNano()),
			Namespace: c.d.Cfg.Host.EventNamespace,
			Reason:    "RuntimeClassHandlerMissing",
			Note:      msg,
			When:      now,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Node",
				Name:       c.d.Cfg.NodeName,
			},
			Owner: "node " + c.d.Cfg.NodeName,
		})
	}
	c.d.CycleResult(wdeps.CheckCtrRuntimeClass, "ok")
}

func (c *RuntimeClassCheck) nodeLabels(ctx context.Context) (map[string]string, bool) {
	if c.d.Cfg.Census != nil {
		if nodes, ok := c.d.Cfg.Census.Nodes(ctx); ok {
			for i := range nodes {
				if nodes[i].Name == c.d.Cfg.NodeName {
					return nodes[i].Labels, true
				}
			}
		}
	}
	n, err := c.d.Cfg.Client.CoreV1().Nodes().Get(ctx, c.d.Cfg.NodeName, metav1.GetOptions{ResourceVersion: "0"})
	if err != nil {
		return nil, false
	}
	return n.Labels, true
}

func (c *RuntimeClassCheck) configuredHandlers() (map[string]bool, bool) {
	text, ok := readContainerdConfigWithImports(c.d.Cfg.Ctr.ConfigPath, c.d.Cfg.HostRoot)
	if !ok {
		return nil, false
	}
	return ParseContainerdRuntimeHandlers(text), true
}

// ParseContainerdRuntimeHandlers extracts configured CRI runtime handler names
// from containerd config.toml (`[plugins.*.runtimes.<handler>]`), ignoring `#`
// TOML comments.
func ParseContainerdRuntimeHandlers(tomlText string) map[string]bool {
	cleaned := stripTOMLComments(tomlText)
	handlers := map[string]bool{"runc": true}
	for _, m := range ctrRuntimeHandlerRe.FindAllStringSubmatch(cleaned, -1) {
		for _, g := range m[1:] {
			if g != "" {
				handlers[g] = true
				break
			}
		}
	}
	return handlers
}

func labelsMatchSelector(labels, selector map[string]string) bool {
	if len(selector) == 0 {
		return true
	}
	for k, v := range selector {
		if got, ok := labels[k]; !ok || got != v {
			return false
		}
	}
	return true
}
