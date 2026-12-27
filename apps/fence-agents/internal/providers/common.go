// common.go — shared session helpers for ClusterLabs power-mutation wrappers
// around libs/hostkit/fenceprobe read-only clients (plug->ID caching,
// action mapping, and Outlet conversion).
package providers

import (
	"context"
	"fmt"
	"sync"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/fence-agents/internal/fencing"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fenceprobe"
)

// plugCache caches resolved plug -> provider numeric ID mappings per session so
// 1-second waitAndPoll loops do not re-paginate instance/VPS lists on every tick.
type plugCache struct {
	mu  sync.Mutex
	ids map[string]string
}

func (c *plugCache) lookup(plug string) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	id, ok := c.ids[plug]
	return id, ok
}

func (c *plugCache) store(plug, id string) {
	if plug == "" || id == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ids == nil {
		c.ids = make(map[string]string)
	}
	c.ids[plug] = id
	if fenceprobe.IsDigits(id) {
		c.ids[id] = id
	}
}

func (c *plugCache) resolveID(ctx context.Context, resolver func(context.Context, string) (fenceprobe.Instance, error), plug string) (string, error) {
	if id, ok := c.lookup(plug); ok {
		return id, nil
	}
	inst, err := resolver(ctx, plug)
	if err != nil {
		return "", err
	}
	if inst.ID == "" {
		return "", fmt.Errorf("instance %q missing id", plug)
	}
	c.store(plug, inst.ID)
	return inst.ID, nil
}

func (c *plugCache) getPowerStatus(ctx context.Context, client fenceprobe.StatusLister, resolver func(context.Context, string) (fenceprobe.Instance, error), plug string) (fencing.PowerState, error) {
	if id, ok := c.lookup(plug); ok {
		st, err := client.GetPowerStatus(ctx, id)
		if err != nil {
			return toFencingPowerState(st), err
		}
		fst := toFencingPowerState(st)
		if fst != fencing.PowerOn && fst != fencing.PowerOff {
			return fencing.PowerUnknown, fmt.Errorf("instance %q power state is %s", plug, fst)
		}
		return fst, nil
	}
	inst, err := resolver(ctx, plug)
	if err != nil {
		return "", err
	}
	c.store(plug, inst.ID)
	fst := toFencingPowerState(inst.Status)
	if fst != fencing.PowerOn && fst != fencing.PowerOff {
		return fencing.PowerUnknown, fmt.Errorf("instance %q power state is %s", plug, fst)
	}
	return fst, nil
}

func powerActionName(action, onName, offName string) (string, error) {
	switch action {
	case "on":
		return onName, nil
	case "off":
		return offName, nil
	default:
		return "", fmt.Errorf("invalid action %q", action)
	}
}

func targetPowerState(action string) (fencing.PowerState, bool) {
	switch action {
	case "off":
		return fencing.PowerOff, true
	case "on":
		return fencing.PowerOn, true
	default:
		return fencing.PowerUnknown, false
	}
}

// tolerateAlreadyInState implements ClusterLabs fencing.py idempotent on/off
// semantics when a provider rejects a transition because the instance is
// already in the desired power state.
func tolerateAlreadyInState(
	ctx context.Context,
	action string,
	origErr error,
	getStatus func(context.Context) (fencing.PowerState, error),
) error {
	if fencing.CallerChecksIdempotency(ctx) || ctx.Err() != nil || fencing.IsAuthError(origErr) {
		return origErr
	}
	want, ok := targetPowerState(action)
	if !ok {
		return origErr
	}
	if st, err := getStatus(ctx); err == nil && st == want {
		return nil
	}
	return origErr
}

func toFencingPowerState(st fenceprobe.PowerState) fencing.PowerState {
	switch st {
	case fenceprobe.PowerOff:
		return fencing.PowerOff
	case fenceprobe.PowerOn:
		return fencing.PowerOn
	default:
		return fencing.PowerUnknown
	}
}

func toOutlets(instances []fenceprobe.Instance) []fencing.Outlet {
	out := make([]fencing.Outlet, 0, len(instances))
	for _, inst := range instances {
		out = append(out, fencing.Outlet{
			ID:     inst.ID,
			Alias:  inst.Alias,
			Status: toFencingPowerState(inst.Status),
		})
	}
	return out
}
