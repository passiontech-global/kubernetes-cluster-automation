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

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/validation"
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

	// (a) List nodes once via informer cache; build desired label diffs
	// across worker-role enforcement, labels.txt, and compat twins, then
	// emit ONE coalesced PatchNodeLabels API call per node (combining all
	// 3 passes).
	nodes, err := kube.ListNodesCached(ctx, r.nodeReader, r.cs)
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("list nodes: %w", err)
	}
	byName := make(map[string]*corev1.Node, len(nodes))
	desiredByNode := map[string]map[string]string{}
	addDesired := func(name, key, val string) {
		m := desiredByNode[name]
		if m == nil {
			m = map[string]string{}
			desiredByNode[name] = m
		}
		m[key] = val
	}
	for i := range nodes {
		n := &nodes[i]
		byName[n.Name] = n
		if kube.IsControlPlane(n) || kube.IsVirtualNode(n) {
			continue
		}
		if _, ok := n.Labels[workerRoleLabel]; !ok {
			addDesired(n.Name, workerRoleLabel, "")
		}
	}

	// (b) labels.txt — re-read every run: the ConfigMap volume refreshes
	// without a pod restart.
	if data, rerr := os.ReadFile(r.configPath); rerr != nil {
		if !os.IsNotExist(rerr) {
			metrics.IncError(r.queue)
			log.Info("WARN: cannot read labels file — skipping file labels",
				"path", r.configPath, "error", rerr)
		}
	} else if len(data) > 0 {
		for line := range strings.SplitSeq(string(data), "\n") {
			line, _, _ = strings.Cut(line, "#")
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			label := fields[0]
			key, val, hasEq := strings.Cut(label, "=")
			if !hasEq {
				log.Info("WARN: labels.txt line has no key=value — applying empty value",
					"line", line, "path", r.configPath)
			}
			if errs := validation.IsQualifiedName(key); len(errs) > 0 {
				metrics.IncError(r.queue)
				log.Info("WARN: invalid label key in labels.txt — skipping entry",
					"key", key, "line", line, "path", r.configPath, "errors", errs)
				continue
			}
			if errs := validation.IsValidLabelValue(val); len(errs) > 0 {
				metrics.IncError(r.queue)
				log.Info("WARN: invalid label value in labels.txt — skipping entry",
					"key", key, "value", val, "line", line, "path", r.configPath, "errors", errs)
				continue
			}
			for _, name := range fields[1:] {
				if _, ok := byName[name]; !ok {
					metrics.IncError(r.queue)
					log.Info("WARN: node in labels.txt not found", "node", name, "label", label)
					continue
				}
				addDesired(name, key, val)
			}
		}
	}

	// (c) compatHeal: compute GA->deprecated twins on top of effective labels
	// so worker role + labels.txt + compat land in a single Patch per node.
	if r.compatHeal {
		for _, n := range byName {
			effective := n.Labels
			if pending := desiredByNode[n.Name]; len(pending) > 0 {
				effective = maps.Clone(n.Labels)
				if effective == nil {
					effective = map[string]string{}
				}
				maps.Copy(effective, pending)
			}
			for k, v := range kube.CompatNodeLabels(effective) {
				addDesired(n.Name, k, v)
			}
		}
	}

	labeled := 0
	nodeNames := make([]string, 0, len(desiredByNode))
	for name := range desiredByNode {
		nodeNames = append(nodeNames, name)
	}
	slices.Sort(nodeNames)
	for _, name := range nodeNames {
		node := byName[name]
		diff := map[string]string{}
		for key, val := range desiredByNode[name] {
			if cur, ok := node.Labels[key]; ok && cur == val {
				continue
			}
			diff[key] = val
		}
		if len(diff) == 0 {
			continue
		}
		executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     r.cs,
			Obj:    node,
			Action: "patch-node-label",
		}, func(ctx context.Context) error {
			return kube.PatchNodeLabels(ctx, r.cs, name, diff)
		})
		if perr != nil {
			metrics.IncError(r.queue)
			log.Info("WARN: cannot label node", "node", name, "labels", diff, "error", perr)
			continue
		}
		if !executed {
			continue
		}
		labeled += len(diff)
		log.Info("labeled", "node", name, "labels", diff)
	}
	log.Info("sweep done", "labeled", labeled)
	return res, nil
}
