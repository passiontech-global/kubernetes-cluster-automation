// cilium_init.go — sig15 cilium-init-stuck check (CiliumInitCheck):
// endpoints stuck in reserved:init while healthz stays green →
// latch + SIGKILL the agent (informer resync on restart).
package cilium

import (
	"bytes"
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

const ciliumReservedInitIdentityID int64 = 5

// countInitEndpoints decodes Cilium GET /v1/endpoint JSON structurally and
// counts endpoints whose current status.identity indicates reserved:init
// (label "reserved:init" or numeric identity id == 5) AND whose current
// status.state is not a teardown state ("disconnecting" or "disconnected").
// Note: "ready" endpoints with reserved:init MUST be counted — when Cilium's
// pod informer wedges, endpoints finish initial BPF regen with state="ready"
// while permanently black-holed on id=5/reserved:init. Historical status.log
// entries and realized policy blocks are ignored.
func countInitEndpoints(body []byte) (int, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return 0, errors.New("empty /v1/endpoint body")
	}
	if bytes.Equal(trimmed, []byte("null")) {
		return 0, nil
	}
	var raw []struct {
		Status struct {
			State    string `json:"state"`
			Identity struct {
				ID     int64    `json:"id"`
				Labels []string `json:"labels"`
			} `json:"identity"`
		} `json:"status"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return 0, err
	}
	count := 0
	for i := range raw {
		state := strings.TrimSpace(raw[i].Status.State)
		if strings.EqualFold(state, "disconnecting") || strings.EqualFold(state, "disconnected") {
			continue
		}
		id := &raw[i].Status.Identity
		if id.ID == ciliumReservedInitIdentityID || slices.Contains(id.Labels, "reserved:init") {
			count++
		}
	}
	return count, nil
}

// CiliumInitCheck — sig15: endpoints stuck in reserved:init
// while healthz stays green (informer wedge — every new pod gets a
// black-holed datapath). The shell ran `cilium-dbg endpoint list` via
// ctr exec; the agent reads the same data from the cilium agent unix
// socket (/v1/endpoint) — reserved:init counting is identical.
// Inconclusive (socket/exec fail) → keep counters, never reset.
// Fails is the consecutive stuck-endpoints streak (ex-Deps.
// CiliumInitFails) — tests poke it via the named Hygiene field.
type CiliumInitCheck struct {
	d     *wdeps.Deps
	Fails int
}

// Name returns the check label / WD_SIG key.
func (c *CiliumInitCheck) Name() string { return wdeps.CheckCiliumInit }

// Run executes one cilium-init-stuck round.
func (c *CiliumInitCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckCiliumInit) {
		return
	}
	tasks, reachable := ciliumAgentTasks(c.d, e)
	if !reachable {
		c.d.CycleResult(wdeps.CheckCiliumInit, "abort")
		return
	}
	if len(tasks) == 0 {
		c.Fails = 0
		c.d.State.Exit(latchdefs.LatchCiliumInitStuck, nil)
		c.d.CycleResult(wdeps.CheckCiliumInit, "ok")
		return
	}
	body, err := c.d.CiliumEndpoints(ctx, e)
	if err != nil {
		// Endpoint list unreadable — inconclusive: don't count, don't
		// reset (shell: tasks exec fail → exit 0).
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: cilium-init-stuck endpoint query on %s failed: %v — inconclusive, keeping state",
			c.d.Cfg.Cilium.Socket, err))
		c.d.CycleResult(wdeps.CheckCiliumInit, "abort")
		return
	}
	initEps, err := countInitEndpoints(body)
	if err != nil {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: cilium-init-stuck /v1/endpoint parse failed: %v — inconclusive, keeping state",
			err))
		c.d.CycleResult(wdeps.CheckCiliumInit, "abort")
		return
	}
	if initEps == 0 {
		c.Fails = 0
		c.d.State.Exit(latchdefs.LatchCiliumInitStuck, nil)
		c.d.CycleResult(wdeps.CheckCiliumInit, "ok")
		return
	}
	if c.d.StreakPending(&c.Fails,
		fmt.Sprintf("suspect: cilium-init-stuck init_eps=%d", initEps)) {
		c.d.CycleResult(wdeps.CheckCiliumInit, "ok")
		return
	}
	// Wedge confirmed — latch before any gate like the shell.
	c.d.State.Enter(latchdefs.LatchCiliumInitStuck, fmt.Sprintf("init_eps=%d", initEps))
	if killCiliumAgentGated(ctx, c.d, e, tasks, &c.Fails, ciliumAgentKillSpec{
		checkName:         wdeps.CheckCiliumInit,
		actionMetric:      "sigkill",
		requireAPIOK:      true,
		apiUnreachableLog: fmt.Sprintf("suspect: cilium-init-stuck init_eps=%d %dx but API unreachable — skip kill (agent still cannot resync even after restart)", initEps, c.Fails),
		checkOverloaded:   true,
		overloadedLog:     fmt.Sprintf("suspect: cilium-init-stuck init_eps=%d %dx but node overloaded — skip kill", initEps, c.Fails),
		heldLog:           fmt.Sprintf("suspect: cilium-init-stuck init_eps=%d %dx — emergency restart held by maintenance window, skip", initEps, c.Fails),
		cooldownLog:       fmt.Sprintf("suspect: cilium-init-stuck init_eps=%d %dx but restart cooldown — skip kill", initEps, c.Fails),
		actionLog:         fmt.Sprintf(latchdefs.ActionCiliumAgentKill+" container - init_eps=%d %dx (kubelet will restart -> informer resync)", initEps, c.Fails),
		noTaskLog:         fmt.Sprintf("suspect: cilium-init-stuck init_eps=%d %dx, no running task to kill (kubelet retries itself)", initEps, c.Fails),
	}) {
		c.d.CycleResult(wdeps.CheckCiliumInit, "abort")
		return
	}
	c.d.CycleResult(wdeps.CheckCiliumInit, "ok")
}
