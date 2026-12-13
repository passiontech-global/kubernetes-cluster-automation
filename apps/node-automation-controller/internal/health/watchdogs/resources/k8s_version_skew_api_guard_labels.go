// k8s_version_skew_api_guard_labels.go — HeavyCadence pre-upgrade deprecated
// node label/taint audit over cached workload snapshots for
// k8s-version-skew-api-guard (W17-P2-5).
//
// Strictly observe-only, zero extra API calls (reads sweep-cached Deployments,
// StatefulSets, DaemonSets, CronJobs, and standalone Pods). Flags references to
// node-role.kubernetes.io/master, failure-domain.beta.kubernetes.io/*, and
// beta.kubernetes.io/{os,arch,instance-type} across nodeSelector,
// nodeAffinity/podAffinity/podAntiAffinity, topologySpreadConstraints, and
// tolerations, emitting node_automation_deprecated_node_selector and a
// 24h-deduped Warning Event.
package resources

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	deprecatedNodeSelectorEventReason  = "DeprecatedNodeSelectorDetected"
	deprecatedNodeSelectorEventCool    = 24 * time.Hour
	deprecatedNodeSelectorMasterKey    = "node-role.kubernetes.io/master"
	deprecatedNodeSelectorFailurePfx   = "failure-domain.beta.kubernetes.io/"
	deprecatedNodeSelectorBetaOS       = "beta.kubernetes.io/os"
	deprecatedNodeSelectorBetaArch     = "beta.kubernetes.io/arch"
	deprecatedNodeSelectorBetaInstance = "beta.kubernetes.io/instance-type"
)

var deprecatedNodeSelectorGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_deprecated_node_selector",
	Help: "1 while a cached workload or pod references a deprecated Kubernetes node label or taint (node-role.kubernetes.io/master, failure-domain.beta.kubernetes.io/*, beta.kubernetes.io/{os,arch,instance-type}).",
}, []string{"namespace", "kind", "name", "key"})

func init() {
	ctrlmetrics.Registry.MustRegister(deprecatedNodeSelectorGauge)
}

type deprecatedNodeSelectorFinding struct {
	namespace  string
	apiVersion string
	kind       string
	name       string
	uid        types.UID
	key        string
	locations  []string
}

func isDeprecatedNodeLabelOrTaintKey(key string) bool {
	k := strings.TrimSpace(key)
	if k == deprecatedNodeSelectorMasterKey {
		return true
	}
	if strings.HasPrefix(k, deprecatedNodeSelectorFailurePfx) {
		return true
	}
	switch k {
	case deprecatedNodeSelectorBetaOS,
		deprecatedNodeSelectorBetaArch,
		deprecatedNodeSelectorBetaInstance:
		return true
	}
	return false
}

func collectDeprecatedKeysFromPodSpec(spec *corev1.PodSpec) map[string][]string {
	if spec == nil {
		return nil
	}
	hits := map[string][]string{}
	add := func(key, loc string) {
		k := strings.TrimSpace(key)
		if !isDeprecatedNodeLabelOrTaintKey(k) {
			return
		}
		if !slices.Contains(hits[k], loc) {
			hits[k] = append(hits[k], loc)
		}
	}

	for k := range spec.NodeSelector {
		add(k, "nodeSelector")
	}
	if spec.Affinity != nil {
		if na := spec.Affinity.NodeAffinity; na != nil {
			if req := na.RequiredDuringSchedulingIgnoredDuringExecution; req != nil {
				for _, term := range req.NodeSelectorTerms {
					for _, expr := range term.MatchExpressions {
						add(expr.Key, "nodeAffinity")
					}
					for _, fld := range term.MatchFields {
						add(fld.Key, "nodeAffinity")
					}
				}
			}
			for _, pref := range na.PreferredDuringSchedulingIgnoredDuringExecution {
				for _, expr := range pref.Preference.MatchExpressions {
					add(expr.Key, "nodeAffinity")
				}
				for _, fld := range pref.Preference.MatchFields {
					add(fld.Key, "nodeAffinity")
				}
			}
		}
		if pa := spec.Affinity.PodAffinity; pa != nil {
			for _, term := range pa.RequiredDuringSchedulingIgnoredDuringExecution {
				add(term.TopologyKey, "podAffinity")
			}
			for _, term := range pa.PreferredDuringSchedulingIgnoredDuringExecution {
				add(term.PodAffinityTerm.TopologyKey, "podAffinity")
			}
		}
		if paa := spec.Affinity.PodAntiAffinity; paa != nil {
			for _, term := range paa.RequiredDuringSchedulingIgnoredDuringExecution {
				add(term.TopologyKey, "podAntiAffinity")
			}
			for _, term := range paa.PreferredDuringSchedulingIgnoredDuringExecution {
				add(term.PodAffinityTerm.TopologyKey, "podAntiAffinity")
			}
		}
	}
	for _, tsc := range spec.TopologySpreadConstraints {
		add(tsc.TopologyKey, "topologySpreadConstraints")
	}
	for _, tol := range spec.Tolerations {
		add(tol.Key, "tolerations")
	}
	return hits
}

func (c *k8sVersionSkewAPIGuardCheck) scanDeprecatedSelectorsDue(ctx context.Context, sc *probefw.SweepContext) ([]deprecatedNodeSelectorFinding, error) {
	if due, _ := c.labelCadence.DueIn(ctx, sc.Now); !due {
		return c.lastLabelFindings, nil
	}
	findings, err := scanDeprecatedWorkloadSelectors(ctx, sc)
	if err != nil {
		return nil, err
	}
	c.lastLabelFindings = findings
	c.labelCadence.Record(sc.Now, probefw.Result{Pass: len(findings) == 0})
	return findings, nil
}

func scanDeprecatedWorkloadSelectors(ctx context.Context, sc *probefw.SweepContext) ([]deprecatedNodeSelectorFinding, error) {
	deps := sc.Deps
	var findings []deprecatedNodeSelectorFinding
	seen := map[string]bool{}
	appendSpec := func(ns, apiVersion, kind, name string, uid types.UID, spec *corev1.PodSpec) {
		hits := collectDeprecatedKeysFromPodSpec(spec)
		for _, key := range slices.Sorted(maps.Keys(hits)) {
			fk := ns + "/" + kind + "/" + name + "/" + key
			if seen[fk] {
				continue
			}
			seen[fk] = true
			locs := hits[key]
			slices.Sort(locs)
			findings = append(findings, deprecatedNodeSelectorFinding{
				namespace:  ns,
				apiVersion: apiVersion,
				kind:       kind,
				name:       name,
				uid:        uid,
				key:        key,
				locations:  locs,
			})
		}
	}

	knownDeploy := map[string]bool{}
	knownSTS := map[string]bool{}
	knownDS := map[string]bool{}
	var infraErr error

	depsList := func(resource string, err error) bool {
		if err == nil {
			return true
		}
		if apierrors.IsForbidden(err) {
			sc.Log.V(1).Info("deprecated node selector audit skipped resource (403)", "resource", resource, "error", err)
			return false
		}
		if infraErr == nil {
			infraErr = fmt.Errorf("list %s: %w", resource, err)
		}
		return false
	}

	if deployments, err := deps.AllDeployments(ctx); depsList("deployments", err) {
		for i := range deployments {
			d := &deployments[i]
			if d.DeletionTimestamp != nil {
				continue
			}
			knownDeploy[d.Namespace+"/"+d.Name] = true
			appendSpec(d.Namespace, "apps/v1", "Deployment", d.Name, d.UID, &d.Spec.Template.Spec)
		}
	}
	if stsList, err := deps.AllStatefulSets(ctx); depsList("statefulsets", err) {
		for i := range stsList {
			s := &stsList[i]
			if s.DeletionTimestamp != nil {
				continue
			}
			knownSTS[s.Namespace+"/"+s.Name] = true
			appendSpec(s.Namespace, "apps/v1", "StatefulSet", s.Name, s.UID, &s.Spec.Template.Spec)
		}
	}
	if dsList, err := deps.AllDaemonSets(ctx); depsList("daemonsets", err) {
		for i := range dsList {
			ds := &dsList[i]
			if ds.DeletionTimestamp != nil {
				continue
			}
			knownDS[ds.Namespace+"/"+ds.Name] = true
			appendSpec(ds.Namespace, "apps/v1", "DaemonSet", ds.Name, ds.UID, &ds.Spec.Template.Spec)
		}
	}
	if cronJobs, err := deps.AllCronJobs(ctx); depsList("cronjobs", err) {
		for i := range cronJobs {
			cj := &cronJobs[i]
			if cj.DeletionTimestamp != nil {
				continue
			}
			appendSpec(cj.Namespace, "batch/v1", "CronJob", cj.Name, cj.UID, &cj.Spec.JobTemplate.Spec.Template.Spec)
		}
	}
	if pods, err := deps.AllPods(ctx); depsList("pods", err) {
		for i := range pods {
			p := &pods[i]
			if p.DeletionTimestamp != nil || p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
				continue
			}
			if podCoveredByScannedController(p, knownDeploy, knownSTS, knownDS) {
				continue
			}
			appendSpec(p.Namespace, "v1", "Pod", p.Name, p.UID, &p.Spec)
		}
	}
	if infraErr != nil {
		return nil, infraErr
	}

	slices.SortFunc(findings, func(a, b deprecatedNodeSelectorFinding) int {
		if x := cmp.Compare(a.namespace, b.namespace); x != 0 {
			return x
		}
		if x := cmp.Compare(a.kind, b.kind); x != 0 {
			return x
		}
		if x := cmp.Compare(a.name, b.name); x != 0 {
			return x
		}
		return cmp.Compare(a.key, b.key)
	})
	return findings, nil
}

func podCoveredByScannedController(p *corev1.Pod, knownDeploy, knownSTS, knownDS map[string]bool) bool {
	ctrl := metav1.GetControllerOf(p)
	if ctrl == nil {
		return false
	}
	switch ctrl.Kind {
	case "StatefulSet":
		return knownSTS[p.Namespace+"/"+ctrl.Name]
	case "DaemonSet":
		return knownDS[p.Namespace+"/"+ctrl.Name]
	case "ReplicaSet":
		// Avoid an extra ReplicaSets snapshot slice by matching standard RS "<deploy>-<hash>" naming.
		if idx := strings.LastIndex(ctrl.Name, "-"); idx > 0 {
			return knownDeploy[p.Namespace+"/"+ctrl.Name[:idx]]
		}
	}
	return false
}

func (c *k8sVersionSkewAPIGuardCheck) emitDeprecatedSelectorFindings(
	ctx context.Context,
	sc *probefw.SweepContext,
	rep *probefw.SweepReport,
	findings []deprecatedNodeSelectorFinding,
) {
	em := k8sevents.NewEventEmitter(sc.Deps.CS, sc.Log, &c.labelEventCooldown, deprecatedNodeSelectorEventCool, k8sSkewMaxEventsSweep, sc.Check.CheckName(), sc.Now)
	for _, f := range findings {
		key := f.namespace + "/" + f.kind + "/" + f.name + "/" + f.key
		rep.Flag(deprecatedNodeSelectorGauge, key, []string{f.namespace, f.kind, f.name, f.key})
		sc.Report.Find(fmt.Sprintf("%s/%s/%s uses deprecated node label/taint %s (%s)",
			f.namespace, f.kind, f.name, f.key, strings.Join(f.locations, "+")))
		if !em.Capped() {
			ns := cmp.Or(f.namespace, metav1.NamespaceDefault)
			note := fmt.Sprintf("%s %s/%s references deprecated node label/taint %q in %s — migrate before Kubernetes upgrade",
				f.kind, f.namespace, f.name, f.key, strings.Join(f.locations, ", "))
			em.Emit(ctx, "depr-node-label:"+key, k8sevents.WarningEvent{
				Namespace: ns,
				Regarding: corev1.ObjectReference{
					APIVersion: f.apiVersion,
					Kind:       f.kind,
					Namespace:  f.namespace,
					Name:       f.name,
					UID:        f.uid,
				},
				Reason: deprecatedNodeSelectorEventReason,
				Note:   note,
			})
		}
	}
}
