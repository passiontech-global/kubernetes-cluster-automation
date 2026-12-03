// node-labeler — port of hooks/25-node-labeler-workload.sh.
//
// Re-asserts node labels that silently drift after redeploys
// (original incident: passiontech.dev/workload=app vanished and
// nodeSelector pods pended en masse). Each run does a full sweep:
//  1. node-role.kubernetes.io/worker on every non-control-plane node —
//     SelfNodeRemediation peer election needs it (medik8s #268).
//  2. Labels listed in configPath (mounted from CM
//     node-labeler-workload): "<key=val> <node1> <node2> ..." per line.
//
// Per-node failures only WARN — bash exits 0 deliberately so a deleted
// node still listed in labels.txt cannot hot-loop the queue; the 30m
// sweep retries.
package nodelabeler

import (
	"context"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const workerRoleLabel = "node-role.kubernetes.io/worker"

type nodeLabeler struct {
	cs kubernetes.Interface
	// nodeReader is the informer-backed node read — the sweep's
	// whole-cluster census rides the Node watch this reconciler
	// already registers instead of an apiserver LIST per run.
	nodeReader kube.CachedNodeReader
	// queue is the module's ops name — stamped from Deps.Name (the
	// registry row) so the controller name, the registration log and
	// every IncError label come from one place.
	queue      string
	configPath string
	// compatHeal gates the P0.2b one-way GA→deprecated label sync
	// (NODE_AUTOMATION_DEPRECATED_SELECTOR_HEAL_ENABLED, default
	// on): infra DaemonSets still selecting beta.kubernetes.io/*,
	// failure-domain.beta.kubernetes.io/* or the master role labels
	// starve on nodes that only carry the GA keys.
	compatHeal bool
}

// The watch wiring below installs these package-level units
// verbatim — tests exercise the exact predicate/mapfunc the
// controller runs instead of introspecting controller-runtime
// internals.

// nodeSweepRequests collapses every Node event onto the single fixed
// sweep key (see shared.SweepRequests).
var nodeSweepRequests = shared.SweepRequests("node-labeler-sweep")

// nodeLabelChanges is the Node watch predicate — the bash
// jqFilter='.metadata.labels': only label drift fires, everything
// else is dropped.
var nodeLabelChanges = shared.NodeUpdatePredicate(false, func(oldN, newN *corev1.Node) bool {
	return !maps.Equal(oldN.GetLabels(), newN.GetLabels())
})

// Setup wires the node-labeler reconciler. configPath is the
// labels.txt file (default /etc/node-labeler/labels.txt).
func Setup(d shared.Deps) error {
	return shared.SetupWithConfig(d, configFromEnv, func(cfg labelerConfig) error {
		logf.Log.WithName(d.Name).Info("registered", "configPath", cfg.configPath)
		r := &nodeLabeler{cs: d.CS, nodeReader: d.CachedClient(), queue: d.Name,
			configPath: cfg.configPath, compatHeal: cfg.compatHeal}
		return ctrl.NewControllerManagedBy(d.Mgr).
			Named(d.Name).
			// Watches with a single fixed workqueue key, not For(): the
			// reconcile ignores req.Name and always sweeps the whole
			// cluster, so per-node keys only produced N duplicate queued
			// requests + N independent RequeueAfter timers per informer
			// sync. One key collapses both to a single sweep (see
			// shared.SweepRequests). Predicate semantics are unchanged.
			Watches(&corev1.Node{},
				handler.EnqueueRequestsFromMapFunc(nodeSweepRequests),
				builder.WithPredicates(nodeLabelChanges)).
			Complete(shared.CountReconcile(d.Name, r.Reconcile))
	})
}

// labelerConfig is the module's env-resolved knob set — carried
// through SetupWithConfig's parse step.
type labelerConfig struct {
	configPath string
	compatHeal bool
}

// configFromEnv resolves NODE_LABELER_CONFIG_PATH and the P0.2b
// compat-heal gate. SetupWithConfig runs it before the
// Deps.Disabled check — moot today (node-labeler has no GateEnv)
// but it keeps the parse->gate->register shape uniform with the
// gated modules.
func configFromEnv() labelerConfig {
	return labelerConfig{
		configPath: envx.Getenv("NODE_LABELER_CONFIG_PATH",
			"/etc/node-labeler/labels.txt"),
		compatHeal: envx.Bool("NODE_AUTOMATION_DEPRECATED_SELECTOR_HEAL_ENABLED", true),
	}
}

func (r *nodeLabeler) Reconcile(ctx context.Context, _ reconcile.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)
	res := ctrl.Result{RequeueAfter: shared.RequeueAfter(30 * time.Minute)}

	// (a) worker role on every non-control-plane node lacking it.
	nodes, err := kube.ListNodesCached(ctx, r.nodeReader, r.cs)
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("list nodes: %w", err)
	}
	// The listed snapshot doubles as the labels.txt lookup index —
	// a per-entry Nodes().Get would N+1 the apiserver for a file
	// that names every node in the cluster.
	byName := make(map[string]*corev1.Node, len(nodes))
	labeled := 0
	for i := range nodes {
		n := &nodes[i]
		byName[n.Name] = n
		if kube.IsControlPlane(n) {
			continue
		}
		if _, ok := n.Labels[workerRoleLabel]; ok {
			continue
		}
		executed, err := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     r.cs,
			Obj:    n,
			Action: "patch-node-worker-label",
		}, func(ctx context.Context) error {
			return kube.PatchNodeLabels(ctx, r.cs, n.Name, map[string]string{workerRoleLabel: ""})
		})
		if err != nil {
			// bash exit "$failed" here — the metric must surface a
			// persistent patch failure even though the sweep continues.
			metrics.IncError(r.queue)
			log.Info("WARN: cannot label worker role on node", "node", n.Name, "error", err)
			continue
		}
		if !executed {
			continue
		}
		// Mirror the patch into a DeepCopy'd node in byName so we never
		// mutate shared objects returned by ListNodesCached while still
		// letting the labels.txt and compat passes below see the update.
		mirrorNodeLabels(byName, n, map[string]string{workerRoleLabel: ""})
		labeled++
		log.Info("labeled worker role", "node", n.Name, "label", workerRoleLabel+"=")
	}

	// (b) labels.txt — re-read every run: the ConfigMap volume refreshes
	// without a pod restart. Missing or empty file => nothing to do.
	data, err := os.ReadFile(r.configPath)
	if err != nil {
		// A missing file just means no ConfigMap is mounted on this
		// cluster — anything else (permissions, dangling symlink,
		// volume failure) silently disables file labels, so say so
		// and meter it like every other absorbed failure.
		if !os.IsNotExist(err) {
			metrics.IncError(r.queue)
			log.Info("WARN: cannot read labels file — skipping file labels",
				"path", r.configPath, "error", err)
		}
		labeled += r.syncCompatLabels(ctx, log, byName)
		log.Info("sweep done", "labeled", labeled)
		return res, nil
	}
	if len(data) == 0 {
		labeled += r.syncCompatLabels(ctx, log, byName)
		log.Info("sweep done", "labeled", labeled)
		return res, nil
	}
	// (c) Parse labels.txt into a per-node desired label map (last line
	// wins per key) BEFORE patching, then emit one coalesced patch per
	// node so duplicate conflicting keys in labels.txt converge in a
	// single patch instead of oscillating on every reconcile (M30).
	desiredByNode := map[string]map[string]string{}
	for line := range strings.SplitSeq(string(data), "\n") {
		// '#' starts a comment anywhere on the line — full-line
		// comments and trailing "n1 n2 # why" notes alike. Neither a
		// label key=value nor a node name can contain '#', so cutting
		// at the first one is unambiguous.
		line, _, _ = strings.Cut(line, "#")
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		label := fields[0]
		key, val, hasEq := strings.Cut(label, "=")
		if !hasEq {
			// A bare "<token> <nodes>" line applies an empty-valued
			// label — almost always a ConfigMap typo, so flag it.
			log.Info("WARN: labels.txt line has no key=value — applying empty value",
				"line", line, "path", r.configPath)
		}
		for _, name := range fields[1:] {
			if _, ok := byName[name]; !ok {
				// Likely a deleted node still listed in labels.txt —
				// warn and move on, never hot-loop (bash exit 0).
				// The run absorbs the miss (returns nil), so count it
				// here: a ghost entry that lingers for weeks would
				// otherwise stay invisible to alerting.
				metrics.IncError(r.queue)
				log.Info("WARN: node in labels.txt not found", "node", name, "label", label)
				continue
			}
			m := desiredByNode[name]
			if m == nil {
				m = map[string]string{}
				desiredByNode[name] = m
			}
			m[key] = val
		}
	}
	nodeNames := make([]string, 0, len(desiredByNode))
	for name := range desiredByNode {
		nodeNames = append(nodeNames, name)
	}
	slices.Sort(nodeNames)
	for _, name := range nodeNames {
		node := byName[name]
		diff := map[string]string{}
		for key, val := range desiredByNode[name] {
			// Comma-ok matters for empty-valued labels: a missing key
			// reads as "" through the plain map lookup.
			if cur, ok := node.Labels[key]; ok && cur == val {
				continue
			}
			diff[key] = val
		}
		if len(diff) == 0 {
			continue
		}
		executed, err := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     r.cs,
			Obj:    node,
			Action: "patch-node-label",
		}, func(ctx context.Context) error {
			return kube.PatchNodeLabels(ctx, r.cs, name, diff)
		})
		if err != nil {
			metrics.IncError(r.queue)
			log.Info("WARN: cannot label node", "node", name, "labels", diff, "error", err)
			continue
		}
		if !executed {
			continue
		}
		mirrorNodeLabels(byName, node, diff)
		labeled += len(diff)
		log.Info("labeled", "node", name, "labels", diff)
	}
	labeled += r.syncCompatLabels(ctx, log, byName)
	log.Info("sweep done", "labeled", labeled)
	return res, nil
}

// syncCompatLabels is the P0.2b one-way GA→deprecated label sync:
// infra DaemonSets still selecting beta.kubernetes.io/*,
// failure-domain.beta.kubernetes.io/* or the master role labels
// starve on nodes carrying only the GA keys; filling the deprecated
// twins (kube.CompatNodeLabels — the same mapping the
// critical-daemonset-starvation check patches on demand) restores
// scheduling without touching the workloads. Same per-node
// WARN-and-continue tolerance as the labels.txt pass; returns the
// number of nodes patched.
func (r *nodeLabeler) syncCompatLabels(ctx context.Context,
	log logr.Logger, byName map[string]*corev1.Node) int {

	if !r.compatHeal {
		return 0
	}
	patched := 0
	for _, n := range byName {
		compat := kube.CompatNodeLabels(n.Labels)
		if len(compat) == 0 {
			continue
		}
		executed, err := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     r.cs,
			Obj:    n,
			Action: "patch-node-compat-labels",
		}, func(ctx context.Context) error {
			return kube.PatchNodeLabels(ctx, r.cs, n.Name, compat)
		})
		if err != nil {
			metrics.IncError(r.queue)
			log.Info("WARN: cannot sync compat labels", "node", n.Name, "error", err)
			continue
		}
		if !executed {
			continue
		}
		mirrorNodeLabels(byName, n, compat)
		patched++
		log.Info("synced compat labels", "node", n.Name, "labels", compat)
	}
	return patched
}

// mirrorNodeLabels DeepCopys n before applying kv to Labels and updates
// byName so shared cached nodes from ListNodesCached are never mutated.
func mirrorNodeLabels(byName map[string]*corev1.Node, n *corev1.Node, kv map[string]string) {
	cp := n.DeepCopy()
	if cp.Labels == nil {
		cp.Labels = map[string]string{}
	}
	maps.Copy(cp.Labels, kv)
	byName[cp.Name] = cp
}
