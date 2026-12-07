// apiserver_storm_breaker.go — shared PromQL storm-breaker orchestration for
// apiserver-relist-storm-breaker and apiserver-write-storm-breaker.
package apiserver

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

type stormBreakerSpec struct {
	checkName     string
	sigQuery1Name string
	sigQuery1     string
	sigThreshold1 float64
	sigQuery2Name string
	sigQuery2     string
	sigThreshold2 float64
	topQuery      string
	topErrLabel   string
	topLogMsg     string

	eventCooldown time.Duration
	eventNamePref string
	eventReason   string
	eventFallback string
	eventOffender string

	onRecover func(ctx context.Context, log logr.Logger, now time.Time)
	onStorm   func(ctx context.Context, log logr.Logger, now time.Time)
}

func runAPIServerStormBreaker(ctx context.Context, sc *probefw.SweepContext, spec stormBreakerSpec) probefw.Result {
	log := sc.Log
	now := sc.Now
	sc.Check.EventCooldown().PruneExpired(now, spec.eventCooldown)

	runProm, gateErr := sc.Deps.ShouldRunAPIServerPromQL(ctx)
	if !runProm {
		if gateErr != nil && !errors.Is(gateErr, probefw.ErrNoPromEndpoint) {
			return sc.CarryInfraFinish("prometheus unavailable", gateErr)
		}
		if errors.Is(gateErr, probefw.ErrNoPromEndpoint) {
			return sc.CarryFinish("prometheus unconfigured")
		}
		sc.Check.FirstSeen().Forget("storm")
		return sc.Finish()
	}

	sw := sc.PromSweepManaged(ctx, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{
			{Name: spec.sigQuery1Name, Query: spec.sigQuery1},
			{Name: spec.sigQuery2Name, Query: spec.sigQuery2},
		},
	})
	if !sw.OK() {
		sc.TrackFirstSeen("storm")
		return sc.Finish()
	}

	storm := probefw.SumPromSamples(sw.At(0).Samples) > spec.sigThreshold1 &&
		probefw.SumPromSamples(sw.At(1).Samples) > spec.sigThreshold2
	if !storm {
		sc.Check.FirstSeen().Forget("storm")
		if spec.onRecover != nil {
			spec.onRecover(ctx, log, now)
		}
		return sc.Finish()
	}
	if !sc.PersistedSilent("storm") {
		return sc.Finish()
	}

	// Storm proven — name the offenders. The topk query is best-effort:
	// a failure still leaves the storm reported under "-/-".
	topSw := sc.PromSweep(ctx, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{{Name: "top_talkers", Query: spec.topQuery}},
	})
	if !topSw.OK() && !topSw.Unconfigured {
		log.Info(spec.topLogMsg, "error", topSw.Err)
		sc.Report.InfraErr(fmt.Errorf("%s: %w", spec.topErrLabel, topSw.Err))
	}
	top := topSw.At(0).Samples
	emitted := false
	for _, s := range top {
		client := cmp.Or(s.Label("client"), "-")
		resource := cmp.Or(s.Label("resource"), "-")
		key := client + "/" + resource
		sc.Emit(key, []string{client, resource}, key)
		emitted = true
	}
	if !emitted {
		sc.Emit("-/-", []string{"-", "-"}, "-")
	}

	emitStormBreakerEvent(ctx, sc, top, now, spec)
	if spec.onStorm != nil {
		spec.onStorm(ctx, log, now)
	}
	return sc.Finish()
}

func emitStormBreakerEvent(ctx context.Context, sc *probefw.SweepContext, top []promq.Sample, now time.Time, spec stormBreakerSpec) {
	if sc.Events == nil {
		return
	}
	ck := probefw.SelfHealKey(spec.checkName, "event")
	msg := spec.eventFallback
	if len(top) > 0 {
		s := top[0]
		client := cmp.Or(s.Label("client"), "-")
		resource := cmp.Or(s.Label("resource"), "-")
		msg = fmt.Sprintf(spec.eventOffender, client, resource)
	}
	sc.Events.OnError = func() { sc.Deps.IncError(ctx) }
	sc.Events.Emit(ctx, ck, k8sevents.WarningEvent{
		Name:      spec.eventNamePref + now.Format("20060102-150405"),
		Namespace: metav1.NamespaceDefault,
		Regarding: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Namespace",
			Name:       "kube-system",
		},
		Reason: spec.eventReason,
		Note:   msg,
	})
}
