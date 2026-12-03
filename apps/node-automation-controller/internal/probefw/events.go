// events.go — cooldown-deduplicated Warning Event emission shared
// across probefw-based health checks so checks avoid duplicating the
// CooledDown / EmitWarningEvent / Stamp / RBAC-warning boilerplate.
package probefw

import (
	"context"
	"time"

	"github.com/go-logr/logr"
	"k8s.io/client-go/kubernetes"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
)

// EmitWarningDeduped emits we once per (cd, cooldownKey, cooldown)
// window. When we.Name is empty it defaults to
// kube.TruncatedEventName(cooldownKey, cooldownKey, now); when
// we.Now is zero it defaults to now. Returns true only when the API
// Event creation succeeded and stamped cd.
func EmitWarningDeduped(
	ctx context.Context,
	cs kubernetes.Interface,
	log logr.Logger,
	cd *state.CooldownSet,
	cooldownKey string,
	cooldown time.Duration,
	now time.Time,
	we k8sevents.WarningEvent,
) bool {
	return (&k8sevents.EventEmitter{
		CS:       cs,
		Log:      log,
		Cooldown: cd,
		Window:   cooldown,
		Now:      now,
	}).Emit(ctx, cooldownKey, we)
}
