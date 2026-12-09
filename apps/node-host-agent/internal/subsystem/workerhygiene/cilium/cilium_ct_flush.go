// cilium_ct_flush.go — S3 L3-authorized Cilium BPF conntrack table flush.
//
// When the L3 controller (node-automation-controller) authorizes an urgent
// conntrack flush by stamping AnnoCiliumCTFlushUntil on the local Node,
// this check verifies the stamp is valid and in the future, checks
// maintenance holds and the 1h per-node cooldown, locates the running
// cilium-agent container ID from CycleEnv.Pods, runs:
//
//	k0s ctr -n k8s.io tasks exec --exec-id <id> <containerID> cilium-dbg bpf ct flush
//
// via the wdeps.Ctr seam, clears the annotation via strategic/json merge-patch
// (null) after the flush attempt (or when cleaning up an expired/invalid
// stamp), logs an ACTION entry, and records cooldown.
package cilium

import (
	"context"
	json "encoding/json/v2"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/logx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

const (
	lastCiliumCTFlushFile  = "last-cilium-ct-flush"
	ciliumCTFlushCooldown  = time.Hour
	ciliumCTSuspectCadence = 15 * time.Minute
	maxTrackedCTFlushVals  = 64
)

var validContainerIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

func ctFlushLogger() *slog.Logger { return logx.For("workerhygiene") }

// CiliumCTFlushCheck consumes L3 Node AnnoCiliumCTFlushUntil flush authorizations.
type CiliumCTFlushCheck struct {
	d              *wdeps.Deps
	seq            atomic.Uint64
	mu             sync.Mutex
	forbiddenVals  map[string]struct{}
	forbiddenOrder []string
	flushedVals    map[string]struct{}
	flushedOrder   []string
}

// NewCiliumCTFlush constructs the CiliumCTFlushCheck.
func NewCiliumCTFlush(d *wdeps.Deps) *CiliumCTFlushCheck {
	return &CiliumCTFlushCheck{d: d}
}

// Name returns the check label / WD_SIG key.
func (c *CiliumCTFlushCheck) Name() string { return wdeps.CheckCiliumCTFlush }

// Run checks the local Node's AnnoCiliumCTFlushUntil annotation and executes
// `cilium-dbg bpf ct flush` inside the running cilium-agent container when authorized.
func (c *CiliumCTFlushCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckCiliumCTFlush) {
		return
	}
	if ctx.Err() != nil {
		c.d.CycleResult(wdeps.CheckCiliumCTFlush, "abort")
		return
	}
	rawVal, hasAnno, ok := c.readFlushAnnotation(ctx)
	if !ok {
		c.d.CycleResult(wdeps.CheckCiliumCTFlush, "abort")
		return
	}
	if !hasAnno {
		c.d.CycleResult(wdeps.CheckCiliumCTFlush, "ok")
		return
	}

	now := c.d.Cfg.Seams.Host.Clock.Now()
	until, valid := nodecond.ParseAnnoTime(rawVal)
	if !valid || !until.After(now) {
		if err := ctx.Err(); err != nil {
			c.d.CycleResult(wdeps.CheckCiliumCTFlush, "abort")
			return
		}
		c.clearAnnotation(ctx, rawVal)
		c.d.CycleResult(wdeps.CheckCiliumCTFlush, "ok")
		return
	}

	if c.hasFlushedVal(rawVal) {
		c.clearAnnotation(ctx, rawVal)
		c.d.CycleResult(wdeps.CheckCiliumCTFlush, "ok")
		return
	}

	if c.d.CycleHoldLocalAction(ctx, e) {
		c.d.State.SuspectLog(wdeps.CheckCiliumCTFlush+"-hold",
			"suspect: cilium-ct-flush held — cluster maintenance in progress",
			ciliumCTSuspectCadence)
		c.d.CycleResult(wdeps.CheckCiliumCTFlush, "ok")
		return
	}
	if !c.d.State.RateOK(lastCiliumCTFlushFile, ciliumCTFlushCooldown) {
		c.d.State.SuspectLog(wdeps.CheckCiliumCTFlush+"-cooldown",
			"suspect: cilium-ct-flush skipped — 1h per-node cooldown active",
			ciliumCTSuspectCadence)
		c.d.CycleResult(wdeps.CheckCiliumCTFlush, "ok")
		return
	}
	if ctx.Err() != nil {
		c.d.CycleResult(wdeps.CheckCiliumCTFlush, "abort")
		return
	}

	containerID := findCiliumAgentContainerID(e.Pods, c.d.Cfg.NodeName)
	if containerID == "" {
		c.d.State.SuspectLog(wdeps.CheckCiliumCTFlush+"-nocontainer",
			"suspect: cilium-ct-flush failed closed — running cilium-agent containerID not found (kube-system/cilium)",
			ciliumCTSuspectCadence)
		c.d.CycleResult(wdeps.CheckCiliumCTFlush, "ok")
		return
	}

	if ctx.Err() != nil {
		c.d.CycleResult(wdeps.CheckCiliumCTFlush, "abort")
		return
	}

	execID := fmt.Sprintf("nha-ct-flush-%d-%d", now.UnixNano(), c.seq.Add(1))
	err := c.d.Cfg.Seams.Ctr.TasksExec(ctx, execID, containerID, "cilium-dbg", "bpf", "ct", "flush")
	c.d.State.RateSpend(lastCiliumCTFlushFile)
	c.recordFlushedVal(rawVal)
	c.clearAnnotation(ctx, rawVal)

	if err != nil {
		c.d.State.AppendLogWarn(fmt.Sprintf(
			"suspect: cilium-ct-flush tasks exec %s failed: %v", containerID, err))
		c.d.Actions.WithLabelValues(wdeps.CheckCiliumCTFlush, "ct_flush_error").Inc()
		c.d.CycleResult(wdeps.CheckCiliumCTFlush, "abort")
		return
	}

	c.d.State.AppendLog(fmt.Sprintf(
		"ACTION: cilium-ct-flush flushed BPF conntrack table via cilium-agent container %s (execID=%s)",
		containerID, execID))
	c.d.Actions.WithLabelValues(wdeps.CheckCiliumCTFlush, "ct_flush").Inc()
	c.d.CycleResult(wdeps.CheckCiliumCTFlush, "ok")
}

func (c *CiliumCTFlushCheck) readFlushAnnotation(ctx context.Context) (val string, present bool, ok bool) {
	nodeName := c.d.Cfg.NodeName
	if nodeName == "" {
		return "", false, true
	}
	if c.d.Cfg.Census != nil {
		if nodes, synced := c.d.Cfg.Census.Nodes(ctx); synced {
			for _, n := range nodes {
				if n.Name != nodeName {
					continue
				}
				v, has := n.Annotations[nodecond.AnnoCiliumCTFlushUntil]
				return v, has, true
			}
		}
	}
	if c.d.Cfg.Client == nil {
		return "", false, true
	}
	n, err := c.d.Cfg.Client.CoreV1().Nodes().Get(ctx, nodeName, metav1.GetOptions{ResourceVersion: "0"})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return "", false, true
		}
		ctFlushLogger().Warn("cilium-ct-flush: failed to read local node annotations",
			"node", nodeName, "error", err)
		return "", false, false
	}
	v, has := n.Annotations[nodecond.AnnoCiliumCTFlushUntil]
	return v, has, true
}

func (c *CiliumCTFlushCheck) clearAnnotation(ctx context.Context, rawVal string) {
	if c.d.Cfg.Client == nil || c.d.Cfg.NodeName == "" {
		return
	}
	if c.hasForbiddenVal(rawVal) {
		return
	}
	escapedKey := strings.NewReplacer("~", "~0", "/", "~1").Replace(nodecond.AnnoCiliumCTFlushUntil)
	patch, err := json.Marshal([]map[string]any{
		{"op": "test", "path": "/metadata/annotations/" + escapedKey, "value": rawVal},
		{"op": "remove", "path": "/metadata/annotations/" + escapedKey},
	})
	if err != nil {
		return
	}
	if _, err := c.d.Cfg.Client.CoreV1().Nodes().Patch(ctx, c.d.Cfg.NodeName,
		types.JSONPatchType, patch, metav1.PatchOptions{}); err != nil {
		if apierrors.IsForbidden(err) {
			c.recordForbiddenVal(rawVal)
			ctFlushLogger().Warn("cilium-ct-flush: annotation clear forbidden (RBAC) — awaiting controller GC",
				"node", c.d.Cfg.NodeName, "value", rawVal, "error", err)
			return
		}
		if apierrors.IsConflict(err) || apierrors.IsInvalid(err) {
			ctFlushLogger().Info("cilium-ct-flush: annotation changed concurrently — preserving newer stamp",
				"node", c.d.Cfg.NodeName, "observed", rawVal)
			return
		}
		ctFlushLogger().Warn("cilium-ct-flush: failed to clear annotation",
			"node", c.d.Cfg.NodeName, "error", err)
	}
}

func (c *CiliumCTFlushCheck) hasForbiddenVal(val string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.forbiddenVals[val]
	return ok
}

func (c *CiliumCTFlushCheck) recordForbiddenVal(val string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	recordBoundedCTFlushVal(&c.forbiddenVals, &c.forbiddenOrder, val)
}

func (c *CiliumCTFlushCheck) hasFlushedVal(val string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.flushedVals[val]
	return ok
}

func (c *CiliumCTFlushCheck) recordFlushedVal(val string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	recordBoundedCTFlushVal(&c.flushedVals, &c.flushedOrder, val)
}

func recordBoundedCTFlushVal(set *map[string]struct{}, order *[]string, val string) {
	if *set == nil {
		*set = make(map[string]struct{})
	}
	if _, ok := (*set)[val]; ok {
		return
	}
	if len(*order) >= maxTrackedCTFlushVals {
		oldest := (*order)[0]
		*order = (*order)[1:]
		delete(*set, oldest)
	}
	(*set)[val] = struct{}{}
	*order = append(*order, val)
}

func findCiliumAgentContainerID(pods []corev1.Pod, nodeName string) string {
	for i := range pods {
		p := &pods[i]
		if (p.Namespace != "kube-system" && p.Namespace != "cilium") || !strings.HasPrefix(p.Name, "cilium-") {
			continue
		}
		if nodeName != "" && p.Spec.NodeName != "" && p.Spec.NodeName != nodeName {
			continue
		}
		if p.Status.Phase != corev1.PodRunning || p.DeletionTimestamp != nil {
			continue
		}
		for _, cs := range p.Status.ContainerStatuses {
			if cs.Name != "cilium-agent" || cs.State.Running == nil {
				continue
			}
			if !strings.HasPrefix(cs.ContainerID, "containerd://") {
				continue
			}
			id := strings.TrimPrefix(cs.ContainerID, "containerd://")
			if validContainerIDRe.MatchString(id) {
				return id
			}
		}
	}
	return ""
}
