// goaway_audit.go — Wave 3 P1 #1: HA kube-apiserver --goaway-chance
// posture audit (L4 HTTP/2 connection hotspotting prevention).
//
// Behind an L4 TCP load balancer (api-local-lb HAProxy or cloud NLB),
// long-lived HTTP/2 client connections stay pinned to surviving older
// kube-apiserver instances after rolling restarts unless --goaway-chance
// is configured to a small positive probability (e.g. 0.001).
//
// Strictly observe-only: inspects kube-apiserver's /proc/<pid>/cmdline
// (zero-fork via Deps.FindAPIServerCmdline), exports Prometheus gauges,
// and emits a rate-limited warning log + Warning Event when an HA control
// plane (>=2 backends) runs with --goaway-chance=0 or unset.
package apiserver

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
)

const (
	goawayAuditLogKey      = "apiserver-goaway-chance"
	goawayAuditEventBudget = "last-apiserver-goaway-audit-event"
	goawayAuditEventCool   = time.Hour
)

// GoawayFlagFindings summarizes kube-apiserver's --goaway-chance posture.
type GoawayFlagFindings struct {
	Set      bool
	Chance   float64
	Disabled bool // true when unset, invalid, or <= 0
}

// ParseAPIServerGoawayFlag extracts --goaway-chance from kube-apiserver argv.
// Kubernetes defaults --goaway-chance to 0 (disabled), so both an absent flag
// and an explicit --goaway-chance=0 report Disabled=true.
func ParseAPIServerGoawayFlag(argv []string) GoawayFlagFindings {
	var f GoawayFlagFindings
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		name, val, hasEq := strings.Cut(arg, "=")
		if name != "--goaway-chance" {
			continue
		}
		raw := val
		if !hasEq {
			if i+1 < len(argv) {
				i++
				raw = argv[i]
			} else {
				raw = ""
			}
		}
		v, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			f.Set = true
			f.Chance = 0
			continue
		}
		f.Set = true
		f.Chance = v
	}
	f.Disabled = !f.Set || f.Chance <= 0
	return f
}

// GoawayAuditCheck audits HA kube-apiserver --goaway-chance posture
// (observe-only).
type GoawayAuditCheck struct {
	d *cdeps.Deps
}

// NewGoawayAudit constructs the Wave 3 P1 #1 kube-apiserver --goaway-chance audit.
func NewGoawayAudit(d *cdeps.Deps) *GoawayAuditCheck {
	return &GoawayAuditCheck{d: d}
}

// Name returns the check label / log context.
func (c *GoawayAuditCheck) Name() string { return cdeps.CheckGoawayAudit }

// Run audits kube-apiserver's --goaway-chance flag on HA control planes.
func (c *GoawayAuditCheck) Run(ctx context.Context) {
	if ctx.Err() != nil {
		c.d.Cycles.WithLabelValues(cdeps.CheckGoawayAudit, "aborted").Inc()
		return
	}
	argv, ok := findAPIServerCmdline(c.d)
	if !ok {
		c.setGauges(false, -1)
		c.d.Cycles.WithLabelValues(cdeps.CheckGoawayAudit, "ok").Inc()
		return
	}

	findings := ParseAPIServerGoawayFlag(argv)
	ha := c.isHAControlPlane()
	if !ha || !findings.Disabled {
		c.setGauges(false, findings.Chance)
		c.d.Cycles.WithLabelValues(cdeps.CheckGoawayAudit, "ok").Inc()
		return
	}

	c.setGauges(true, findings.Chance)
	detail := fmt.Sprintf(
		"kube-apiserver on HA control plane (>=2 backends) has --goaway-chance disabled (set=%v value=%.6g) — HTTP/2 clients stay pinned after rolling restarts behind L4 LB; set --goaway-chance=0.001 (observe-only)",
		findings.Set, findings.Chance)
	c.d.State.SuspectLog(goawayAuditLogKey, "suspect: "+detail, c.d.Cfg.SuspectLogCadence)
	if c.d.State.RateTrySpend(goawayAuditEventBudget, goawayAuditEventCool) {
		c.d.EmitNodeWarningEvent(ctx, "APIServerGoawayChanceDisabled", "Observe", detail)
	}
	c.d.Cycles.WithLabelValues(cdeps.CheckGoawayAudit, "ok").Inc()
}

func (c *GoawayAuditCheck) isHAControlPlane() bool {
	if c.d.Cfg.TotalControllers == 1 {
		return false
	}
	if !c.d.SingleController() {
		return true
	}
	backends := 0
	for _, s := range c.d.Cfg.CCMLeaseLoss.Servers {
		if !strings.HasSuffix(s.Name, "_lb") {
			backends++
		}
	}
	return backends >= 2
}

func (c *GoawayAuditCheck) setGauges(missing bool, chance float64) {
	if c.d.ApiserverGoawayChanceMissing != nil {
		if missing {
			c.d.ApiserverGoawayChanceMissing.Set(1)
		} else {
			c.d.ApiserverGoawayChanceMissing.Set(0)
		}
	}
	if c.d.ApiserverGoawayChance != nil {
		c.d.ApiserverGoawayChance.Set(chance)
	}
}
