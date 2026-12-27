// kubelet_evented_pleg.go — Wave 3 P3 #9 (global #22) observe-only kubelet
// EventedPLEG stream desync detector (wdeps.CheckKubeletEventedPLEG).
//
// Scrapes kubelet /metrics for `kubelet_evented_pleg_connection_error_count`
// and `kubelet_pleg_discard_events` growth, and scans the shared cycle
// journal snapshot for `Evented PLEG` stream disconnect loops. Strictly
// observe-only: exports node_host_agent_kubelet_evented_pleg_degraded,
// warning logs, and a rate-limited EventedPLEGStreamDegraded Warning Event.
package kubelet

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

const eventedPLEGEventCooldown = 30 * time.Minute

var eventedPLEGJournalRe = regexp.MustCompile(`(?i)evented\s*pleg.*(error|disconnect|eof|fallback|failed|watch.*closed|stream.*(?:closed|broken|reset|ended|terminated))`)

// EventedPLEGCheck observes kubelet EventedPLEG connection/discard stream
// errors via kubelet /metrics and journald. Strictly observe-only.
type EventedPLEGCheck struct {
	d            *wdeps.Deps
	seenBaseline bool
	prevConnErr  float64
	prevDiscard  float64
}

// NewEventedPLEG builds the Wave 3 EventedPLEG stream desync check.
func NewEventedPLEG(d *wdeps.Deps) *EventedPLEGCheck {
	return &EventedPLEGCheck{d: d}
}

// Name returns the check label / WD_SIG key.
func (c *EventedPLEGCheck) Name() string { return wdeps.CheckKubeletEventedPLEG }

// Run executes one observe-only EventedPLEG stream audit cycle.
func (c *EventedPLEGCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckKubeletEventedPLEG) {
		return
	}
	var reasons []string

	if c.d.Cfg.Seams.Probe.KubeletMetricsFn != nil {
		body, err := c.d.Cfg.Seams.Probe.KubeletMetricsFn(ctx,
			c.d.Cfg.Kubelet.MetricsURL, kubeletBearer(c.d), wdeps.ProbeTimeout)
		if err == nil {
			connErr, hasConn, discard, hasDiscard := parseEventedPLEGMetrics(body)
			if hasConn || hasDiscard {
				if c.seenBaseline {
					if hasConn && connErr > c.prevConnErr {
						reasons = append(reasons, fmt.Sprintf(
							"kubelet_evented_pleg_connection_error_count grew (+%.0f)", connErr-c.prevConnErr))
					}
					if hasDiscard && discard > c.prevDiscard {
						reasons = append(reasons, fmt.Sprintf(
							"kubelet_pleg_discard_events grew (+%.0f)", discard-c.prevDiscard))
					}
				}
				c.seenBaseline = true
				if hasConn {
					c.prevConnErr = connErr
				}
				if hasDiscard {
					c.prevDiscard = discard
				}
			}
		}
	}

	if e != nil && e.JournalOnce != nil {
		journal := e.JournalOnce()
		if (e.JournalOK == nil || e.JournalOK()) && eventedPLEGJournalRe.MatchString(journal) {
			reasons = append(reasons, "journald reports Evented PLEG stream error/disconnect")
		}
	}

	if len(reasons) == 0 {
		if c.d.KubeletEventedPLEGDegraded != nil {
			c.d.KubeletEventedPLEGDegraded.Set(0)
		}
		c.d.CycleResult(wdeps.CheckKubeletEventedPLEG, "ok")
		return
	}

	if c.d.KubeletEventedPLEGDegraded != nil {
		c.d.KubeletEventedPLEGDegraded.Set(1)
	}
	msg := "kubelet EventedPLEG stream degraded: " + strings.Join(reasons, "; ")
	c.d.State.SuspectLog(wdeps.CheckKubeletEventedPLEG, "suspect: "+msg, eventedPLEGEventCooldown)
	logger().Warn(msg)
	c.d.Actions.WithLabelValues(wdeps.CheckKubeletEventedPLEG, "detect").Inc()

	now := c.d.Cfg.Seams.Host.Clock.Now()
	if c.d.Cfg.Client != nil && c.d.Cfg.NodeName != "" &&
		c.d.State.RateTrySpend("last-evented-pleg-event", eventedPLEGEventCooldown) {
		_ = c.d.EmitCheckEvent(ctx, wdeps.CheckEvent{
			Name:      fmt.Sprintf("%s.evented-pleg.%x", c.d.Cfg.NodeName, now.UnixNano()),
			Namespace: c.d.Cfg.Host.EventNamespace,
			Reason:    "EventedPLEGStreamDegraded",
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
	c.d.CycleResult(wdeps.CheckKubeletEventedPLEG, "ok")
}

func parseEventedPLEGMetrics(body string) (connErr float64, hasConn bool, discard float64, hasDiscard bool) {
	for line := range strings.SplitSeq(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := fields[0]
		if idx := strings.IndexByte(name, '{'); idx >= 0 {
			name = name[:idx]
		}
		v, err := strconv.ParseFloat(fields[len(fields)-1], 64)
		if err != nil {
			continue
		}
		switch name {
		case "kubelet_evented_pleg_connection_error_count":
			connErr += v
			hasConn = true
		case "kubelet_pleg_discard_events":
			discard += v
			hasDiscard = true
		}
	}
	return connErr, hasConn, discard, hasDiscard
}
