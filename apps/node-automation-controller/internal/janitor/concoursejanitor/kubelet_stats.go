// kubelet_stats.go — the kubelet stats/summary side of the janitor:
// the typed stats projection (cjStats), the wipe-decision math that
// turns a summary + baseline annotation into workdir GiB
// (readStats), and the production nodeStatsReader that pulls the
// summary through the apiserver node proxy (split out of
// concourse_janitor.go — see its header for the module contract).
package concoursejanitor

import (
	"cmp"
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

// ---------------------------------------------------------------------------
// Stats — replaces the read_stats() sed pipeline.
// ---------------------------------------------------------------------------

const gib = 1024 * 1024 * 1024

// cjStats is the typed projection of a pod's disk reading; wipe
// decisions fail closed unless nodefsOK, workdirOK, and fromProm are
// all true.
type cjStats struct {
	node       string
	usedGiB    int64
	capGiB     int64
	pct        int64
	nodefsOK   bool
	workdirGiB int64
	bcBytes    int64
	workdirOK  bool
	fromProm   bool
}

// readStats turns kubelet stats/summary + the node-host-agent
// Concourse baggageclaim Prometheus metric into the numbers the wipe
// decision needs. Fails closed: never estimates workdir from
// nodefs - imageFs - 32GiB or a pod annotation.
//
// Metering contract: every terminal unreadable/non-Prometheus return
// IncErrors the queue once when meter=true; processPod skips without
// double-counting. Post-wipe informational re-reads pass meter=false.
func (j *concourseWorkdirJanitor) readStats(ctx context.Context, pod *corev1.Pod) cjStats {
	return j.readStatsMetered(ctx, pod, true)
}

func (j *concourseWorkdirJanitor) readStatsMetered(ctx context.Context, pod *corev1.Pod, meter bool) cjStats {
	queue := cmp.Or(j.queue, "concourse-workdir-janitor")
	s := cjStats{node: pod.Spec.NodeName}
	if s.node == "" {
		if meter {
			metrics.IncError(queue)
		}
		logf.FromContext(ctx).Info(
			"WARN: worker pod has no node — disk unknown, fail-closed",
			"pod", pod.Name)
		return s
	}
	cctx, cancel := context.WithTimeout(ctx, j.cfg.reqTimeout)
	defer cancel()
	used, capBytes, _, err := j.stats.Summary(cctx, s.node)
	if err != nil {
		if meter && ctx.Err() == nil && !errors.Is(err, context.Canceled) {
			metrics.IncError(queue)
		}
		logf.FromContext(ctx).Info(
			"WARN: stats/summary unreadable — disk unknown, fail-closed",
			"pod", pod.Name, "node", s.node, "error", err)
		return s
	}
	if used >= 0 && capBytes > 0 {
		s.usedGiB = used / gib
		s.capGiB = capBytes / gib
		s.pct = used * 100 / capBytes
		s.nodefsOK = true
	}
	if !s.nodefsOK {
		if meter {
			metrics.IncError(queue)
		}
		logf.FromContext(ctx).Info(
			"WARN: stats/summary counters missing — disk unknown, fail-closed",
			"pod", pod.Name, "node", s.node)
		return s
	}
	// Require accurate node-host-agent Concourse baggageclaim metric via
	// promq — excludes shared-cache, .trash-*, and non-Concourse PVCs
	// (Garage/CNPG/Loki). Never fall back to nodefs - imageFs - 32GiB.
	if j.prom == nil {
		if meter && ctx.Err() == nil {
			metrics.IncError(queue)
		}
		logf.FromContext(ctx).Info(
			"WARN: concourse baggageclaim Prometheus reader unavailable — workdir unknown, fail-closed",
			"pod", pod.Name, "node", s.node)
		return s
	}
	pctx, pcancel := context.WithTimeout(ctx, j.cfg.reqTimeout)
	bcBytes, ok, perr := j.prom.BaggageclaimBytes(pctx, s.node)
	pcancel()
	if perr != nil {
		if meter && ctx.Err() == nil && !errors.Is(perr, context.Canceled) {
			metrics.IncError(queue)
		}
		logf.FromContext(ctx).Info(
			"WARN: concourse baggageclaim Prometheus query failed — workdir unknown, fail-closed",
			"pod", pod.Name, "node", s.node, "error", perr)
		return s
	}
	if !ok {
		if meter && ctx.Err() == nil {
			metrics.IncError(queue)
		}
		logf.FromContext(ctx).Info(
			"WARN: concourse baggageclaim Prometheus metric missing — workdir unknown, fail-closed",
			"pod", pod.Name, "node", s.node)
		return s
	}
	if bcBytes < 0 {
		bcBytes = 0
	}
	s.bcBytes = bcBytes
	s.workdirGiB = bcBytes / gib
	s.workdirOK = true
	s.fromProm = true
	return s
}

// ---------------------------------------------------------------------------
// Production implementations of the seams.
// ---------------------------------------------------------------------------

// kubeletSummary is the typed shape of GET
// /api/v1/nodes/<node>/proxy/stats/summary — replaces the bash sed
// pipeline that carved pretty-printed "fs"/"imageFs" blocks out of
// `kubectl get --raw` output.
type kubeletSummary struct {
	Node struct {
		FS struct {
			UsedBytes     *int64 `json:"usedBytes"`
			CapacityBytes *int64 `json:"capacityBytes"`
		} `json:"fs"`
		Runtime struct {
			ImageFS struct {
				UsedBytes *int64 `json:"usedBytes"`
			} `json:"imageFs"`
		} `json:"runtime"`
	} `json:"node"`
}

// kubeletStatsReader is the production nodeStatsReader — the apiserver
// node-proxy subresource, same path the bash hit via `get --raw`.
type kubeletStatsReader struct {
	cs kubernetes.Interface
}

func (r *kubeletStatsReader) Summary(ctx context.Context, node string) (nodefsUsed, nodefsCap, imageFsUsed int64, err error) {
	rc, ok := kube.CoreRESTClient(r.cs)
	if !ok {
		return 0, 0, 0, errors.New("kubelet stats REST client unavailable")
	}
	raw, err := rc.Get().
		Resource("nodes").Name(node).
		SubResource("proxy").Suffix("stats", "summary").
		DoRaw(ctx)
	if err != nil {
		return 0, 0, 0, err
	}
	var s kubeletSummary
	if err := json.Unmarshal(raw, &s); err != nil {
		return 0, 0, 0, fmt.Errorf("parse stats/summary for node %s: %w", node, err)
	}
	deref := func(p *int64) int64 {
		if p == nil {
			return -1 // absent counter — not a real 0
		}
		return *p
	}
	return deref(s.Node.FS.UsedBytes), deref(s.Node.FS.CapacityBytes), deref(s.Node.Runtime.ImageFS.UsedBytes), nil
}
