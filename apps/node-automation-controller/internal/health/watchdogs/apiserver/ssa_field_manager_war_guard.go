// ssa_field_manager_war_guard.go — health check "ssa-field-manager-war-guard" (12A.3):
// detects Server-Side Apply (SSA) managedFields field-manager ping-pong wars on
// Deployments and StatefulSets without issuing extra quorum LISTs (rides
// AllDeployments + AllStatefulSets from the shared sweep snapshot).
//
// Flags objects where >=2 distinct non-status managedFields managers alternate
// advancing Time updates across sweeps with high generation churn or >=2 switches,
// or where len(managedFields) >= 8 with overlapping field paths across managers.
// Emits node_automation_ssa_field_manager_war{namespace,kind,name,managers} and
// deduped Warning Events (SSAFieldManagerWar).
//
// Opt-in breaker (NODE_AUTOMATION_SSA_WAR_PAUSE_ENABLED, default false): when
// enabled and sustained >=2 sweeps on a non-system Flux-managed Deployment or
// StatefulSet, patches a temporary Flux reconcile pause annotation + TTL via
// heal.PatchObject (dry-run, budget, TargetBreaker, maintenance, self-heal
// guardrails) and auto-clears on TTL expiry.
package apiserver

import (
	"cmp"
	"context"
	json "encoding/json/v2"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameSSAFieldManagerWarGuard is the registry check name for ssa-field-manager-war-guard.
	CheckNameSSAFieldManagerWarGuard = "ssa-field-manager-war-guard"

	ssaWarPauseEnv           = "NODE_AUTOMATION_SSA_WAR_PAUSE_ENABLED"
	ssaWarRecentWindow       = 30 * time.Minute
	ssaWarEventCooldown      = 30 * time.Minute
	ssaWarHealCooldown       = 30 * time.Minute
	ssaWarPauseTTL           = 30 * time.Minute
	ssaWarMinSustainedSweeps = 2
	ssaWarSprawlThreshold    = 8
	ssaWarHighChurnDelta     = 2
	ssaWarMaxEventsSweep     = 20
	ssaWarEventReason        = "SSAFieldManagerWar"

	ssaWarAnnoPauseUntil = "passiontech.dev/ssa-war-pause-until"
	ssaWarAnnoPausedBy   = "passiontech.dev/ssa-war-paused-by"
	ssaWarAnnoKustomize  = "kustomize.toolkit.fluxcd.io/reconcile"
	ssaWarAnnoHelm       = "helm.toolkit.fluxcd.io/reconcile"
	ssaWarLabelKustomize = "kustomize.toolkit.fluxcd.io/name"
	ssaWarLabelHelm      = "helm.toolkit.fluxcd.io/name"
)

var ssaWarGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_ssa_field_manager_war",
	Help: "1 while a Deployment or StatefulSet exhibits SSA managedFields field-manager ping-pong or overlapping sprawl.",
}, []string{"namespace", "kind", "name", "managers"})

func init() {
	ctrlmetrics.Registry.MustRegister(ssaWarGauge)
}

type ssaWarTrack struct {
	rv               string
	gen              int64
	latestManager    string
	latestTime       time.Time
	switches         int
	flaggedLastSweep bool
	recentManagers   map[string]bool
	overlapComputed  bool
	overlapMgrs      []string
}

type ssaWarWorkload struct {
	kind string
	ns   string
	name string
	uid  types.UID
	obj  metav1.Object
}

type ssaWarFinding struct {
	workload ssaWarWorkload
	managers string
	detail   string
}

type ssaWarCheck struct {
	*probefw.Deps

	pauseEnabled  bool
	tracks        map[string]*ssaWarTrack
	flaggedSweeps map[string]int
	emitted       state.GaugeLedger[string]
	eventCooldown state.CooldownSet
}

// NewSSAFieldManagerWarGuardCheck constructs the ssa-field-manager-war-guard check,
// resolving NODE_AUTOMATION_SSA_WAR_PAUSE_ENABLED once at construction.
func NewSSAFieldManagerWarGuardCheck(d *probefw.Deps) probefw.Check {
	return &ssaWarCheck{
		Deps:          d,
		pauseEnabled:  envx.Gate(ssaWarPauseEnv, false),
		tracks:        map[string]*ssaWarTrack{},
		flaggedSweeps: map[string]int{},
	}
}

func (c *ssaWarCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	em := k8sevents.NewEventEmitter(c.CS, log, &c.eventCooldown, ssaWarEventCooldown, ssaWarMaxEventsSweep, cmp.Or(c.Name, CheckNameSSAFieldManagerWarGuard), now)

	var rep probefw.SweepReport
	deps, depErr := c.AllDeployments(ctx)
	if depErr != nil {
		rep.CarryLedgerWhere(&c.emitted, "deployments list error", func(_ string, lv []string) bool {
			return len(lv) > 1 && lv[1] == "Deployment"
		})
		rep.InfraErr(fmt.Errorf("list deployments: %w", depErr))
	}

	stss, stsErr := c.AllStatefulSets(ctx)
	if stsErr != nil {
		rep.CarryLedgerWhere(&c.emitted, "statefulsets list error", func(_ string, lv []string) bool {
			return len(lv) > 1 && lv[1] == "StatefulSet"
		})
		rep.InfraErr(fmt.Errorf("list statefulsets: %w", stsErr))
	}

	rollouts, rolloutAvail, rolloutBlocked := c.ListOptionalCRD(ctx, log, k8smeta.GVRArgoRollout, probefw.OptionalCRDOpts{
		Kind:   "Rollout",
		Rep:    &rep,
		Ledger: &c.emitted,
		CarryPred: func(_ string, lv []string) bool {
			return len(lv) > 1 && lv[1] == "Rollout"
		},
	})

	var workloads []ssaWarWorkload
	liveKeys := map[string]bool{}
	if depErr == nil {
		for i := range deps {
			d := &deps[i]
			if d.DeletionTimestamp != nil {
				continue
			}
			w := ssaWarWorkload{kind: "Deployment", ns: d.Namespace, name: d.Name, uid: d.UID, obj: d}
			workloads = append(workloads, w)
			liveKeys[ssaWarObjKey(w.kind, w.ns, w.name)] = true
		}
	}
	if stsErr == nil {
		for i := range stss {
			s := &stss[i]
			if s.DeletionTimestamp != nil {
				continue
			}
			w := ssaWarWorkload{kind: "StatefulSet", ns: s.Namespace, name: s.Name, uid: s.UID, obj: s}
			workloads = append(workloads, w)
			liveKeys[ssaWarObjKey(w.kind, w.ns, w.name)] = true
		}
	}
	if rolloutAvail {
		for i := range rollouts {
			r := &rollouts[i]
			if r.GetDeletionTimestamp() != nil {
				continue
			}
			w := ssaWarWorkload{kind: "Rollout", ns: r.GetNamespace(), name: r.GetName(), uid: r.GetUID(), obj: r}
			workloads = append(workloads, w)
			liveKeys[ssaWarObjKey(w.kind, w.ns, w.name)] = true
		}
	}

	c.pruneAbsent(liveKeys, depErr == nil, stsErr == nil, !rolloutBlocked)

	if len(workloads) == 0 {
		return rep.Result(&c.emitted, ssaWarGauge.DeleteLabelValues,
			"ssa field-manager war: ", ", ")
	}

	var findings []ssaWarFinding
	for _, w := range workloads {
		if f, ok := c.evaluateWorkload(now, w); ok {
			findings = append(findings, f)
		}
	}

	slices.SortFunc(findings, func(a, b ssaWarFinding) int {
		if x := cmp.Compare(a.workload.ns, b.workload.ns); x != 0 {
			return x
		}
		if x := cmp.Compare(a.workload.kind, b.workload.kind); x != 0 {
			return x
		}
		return cmp.Compare(a.workload.name, b.workload.name)
	})

	for _, f := range findings {
		w := f.workload
		tupleKey := w.ns + "/" + w.kind + "/" + w.name + "/" + f.managers
		rep.Emit(ssaWarGauge, tupleKey,
			[]string{w.ns, w.kind, w.name, f.managers}, f.detail)
		if !em.Capped() {
			c.emitWarning(ctx, em, f)
		}
	}

	c.reconcilePauseBreakers(ctx, log, now, workloads, findings)

	return rep.Result(&c.emitted, ssaWarGauge.DeleteLabelValues,
		"ssa field-manager war: ", ", ")
}

func (c *ssaWarCheck) pruneAbsent(liveKeys map[string]bool, depsOK, stsOK, rolloutsOK bool) {
	shouldKeep := func(k string) bool {
		if liveKeys[k] {
			return true
		}
		if !depsOK && strings.HasPrefix(k, "Deployment/") {
			return true
		}
		if !stsOK && strings.HasPrefix(k, "StatefulSet/") {
			return true
		}
		if !rolloutsOK && strings.HasPrefix(k, "Rollout/") {
			return true
		}
		return false
	}
	for k := range c.tracks {
		if !shouldKeep(k) {
			delete(c.tracks, k)
		}
	}
	for k := range c.flaggedSweeps {
		if !shouldKeep(k) {
			delete(c.flaggedSweeps, k)
		}
	}
}

func (c *ssaWarCheck) evaluateWorkload(now time.Time, w ssaWarWorkload) (ssaWarFinding, bool) {
	objKey := ssaWarObjKey(w.kind, w.ns, w.name)
	allEntries := w.obj.GetManagedFields()

	var nonStatus []metav1.ManagedFieldsEntry
	for _, mf := range allEntries {
		if mf.Manager == "" || mf.Subresource == "status" {
			continue
		}
		nonStatus = append(nonStatus, mf)
	}
	if len(nonStatus) == 0 {
		delete(c.tracks, objKey)
		delete(c.flaggedSweeps, objKey)
		return ssaWarFinding{}, false
	}

	prev := c.tracks[objKey]
	prevLatest := ""
	if prev != nil {
		prevLatest = prev.latestManager
	}

	curRV := w.obj.GetResourceVersion()
	curGen := w.obj.GetGeneration()
	latestMgr, latestTime, recentMgrs := ssaWarInspectManagers(nonStatus, now, prevLatest)

	var overlapMgrs []string
	if prev != nil && curRV != "" && prev.rv == curRV && prev.overlapComputed {
		overlapMgrs = prev.overlapMgrs
	} else if len(allEntries) >= ssaWarSprawlThreshold {
		overlapMgrs = ssaWarOverlappingManagers(nonStatus)
	}

	if prev == nil {
		tr := &ssaWarTrack{
			rv:              curRV,
			gen:             curGen,
			latestManager:   latestMgr,
			latestTime:      latestTime,
			recentManagers:  map[string]bool{},
			overlapComputed: true,
			overlapMgrs:     overlapMgrs,
		}
		for _, m := range recentMgrs {
			tr.recentManagers[m] = true
		}
		if c.tracks == nil {
			c.tracks = map[string]*ssaWarTrack{}
		}
		if c.flaggedSweeps == nil {
			c.flaggedSweeps = map[string]int{}
		}
		c.tracks[objKey] = tr
		if len(overlapMgrs) >= 2 {
			tr.flaggedLastSweep = true
			c.flaggedSweeps[objKey] = 1
			mgrLabel := ssaWarJoinManagers(overlapMgrs)
			return ssaWarFinding{
				workload: w,
				managers: mgrLabel,
				detail: fmt.Sprintf("%s %s/%s managedFields sprawl (%d entries, overlapping managers=%s)",
					w.kind, w.ns, w.name, len(allEntries), mgrLabel),
			}, true
		}
		return ssaWarFinding{}, false
	}

	prev.overlapComputed = true
	prev.overlapMgrs = overlapMgrs

	rvDelta := ssaWarRVDelta(prev.rv, curRV)
	genDelta := curGen - prev.gen
	timeAdvanced := !latestTime.IsZero() && (prev.latestTime.IsZero() || latestTime.After(prev.latestTime))
	nonStatusChanged := genDelta > 0 || timeAdvanced
	highChurn := genDelta >= ssaWarHighChurnDelta

	if !nonStatusChanged {
		prev.switches = 0
		prev.flaggedLastSweep = false
		prev.recentManagers = nil
		prev.rv = curRV
		prev.gen = curGen
		prev.latestManager = latestMgr
		prev.latestTime = latestTime
	} else {
		if timeAdvanced && latestMgr != "" && prev.latestManager != "" && latestMgr != prev.latestManager {
			prev.switches++
		}
		if prev.recentManagers == nil {
			prev.recentManagers = map[string]bool{}
		}
		if prev.latestManager != "" {
			prev.recentManagers[prev.latestManager] = true
		}
		if latestMgr != "" {
			prev.recentManagers[latestMgr] = true
		}
		for _, m := range recentMgrs {
			prev.recentManagers[m] = true
		}
		prev.rv = curRV
		prev.gen = curGen
		prev.latestManager = latestMgr
		prev.latestTime = latestTime
	}

	pingPong := nonStatusChanged && len(recentMgrs) >= 2 &&
		((prev.switches >= 1 && highChurn) || prev.switches >= 2 || (prev.flaggedLastSweep && highChurn))
	sprawl := len(overlapMgrs) >= 2

	if !pingPong && !sprawl {
		prev.flaggedLastSweep = false
		delete(c.flaggedSweeps, objKey)
		return ssaWarFinding{}, false
	}

	prev.flaggedLastSweep = true
	c.flaggedSweeps[objKey]++

	mgrSet := map[string]bool{}
	for _, m := range overlapMgrs {
		mgrSet[m] = true
	}
	for _, m := range recentMgrs {
		mgrSet[m] = true
	}
	for m := range prev.recentManagers {
		mgrSet[m] = true
	}
	mgrList := make([]string, 0, len(mgrSet))
	for m := range mgrSet {
		mgrList = append(mgrList, m)
	}
	mgrLabel := ssaWarJoinManagers(mgrList)

	var detail string
	if pingPong {
		detail = fmt.Sprintf("%s %s/%s SSA ping-pong (managers=%s, rvDelta=%d, genDelta=%d, switches=%d)",
			w.kind, w.ns, w.name, mgrLabel, rvDelta, genDelta, prev.switches)
	} else {
		detail = fmt.Sprintf("%s %s/%s managedFields sprawl (%d entries, overlapping managers=%s)",
			w.kind, w.ns, w.name, len(allEntries), mgrLabel)
	}
	return ssaWarFinding{
		workload: w,
		managers: mgrLabel,
		detail:   detail,
	}, true
}

func ssaWarObjKey(kind, ns, name string) string {
	return kind + "/" + ns + "/" + name
}

func ssaWarRVDelta(prevRV, curRV string) int64 {
	if prevRV == curRV {
		return 0
	}
	p, perr := strconv.ParseInt(prevRV, 10, 64)
	c, cerr := strconv.ParseInt(curRV, 10, 64)
	if perr == nil && cerr == nil && c >= p {
		return c - p
	}
	return 1
}

func ssaWarInspectManagers(entries []metav1.ManagedFieldsEntry, now time.Time, prevLatest string) (string, time.Time, []string) {
	var maxT time.Time
	for _, e := range entries {
		if e.Time != nil && !e.Time.IsZero() && (maxT.IsZero() || e.Time.After(maxT)) {
			maxT = e.Time.Time
		}
	}
	recentSet := map[string]bool{}
	var tied []string
	for _, e := range entries {
		if e.Time == nil || e.Time.IsZero() {
			continue
		}
		if now.Sub(e.Time.Time) <= ssaWarRecentWindow {
			recentSet[e.Manager] = true
		}
		if !maxT.IsZero() && e.Time.Time.Equal(maxT) {
			tied = append(tied, e.Manager)
		}
	}
	slices.Sort(tied)
	tied = slices.Compact(tied)
	latest := ""
	if prevLatest != "" && slices.Contains(tied, prevLatest) {
		latest = prevLatest
	} else if len(tied) > 0 {
		latest = tied[0]
	}
	recent := make([]string, 0, len(recentSet))
	for m := range recentSet {
		recent = append(recent, m)
	}
	slices.Sort(recent)
	return latest, maxT, recent
}

func ssaWarJoinManagers(mgrs []string) string {
	if len(mgrs) == 0 {
		return "unknown"
	}
	sorted := slices.Clone(mgrs)
	slices.Sort(sorted)
	sorted = slices.Compact(sorted)
	if len(sorted) > 4 {
		sorted = append(sorted[:4], "...")
	}
	return strings.Join(sorted, ",")
}

func ssaWarOverlappingManagers(entries []metav1.ManagedFieldsEntry) []string {
	pathOwners := map[string]map[string]bool{}
	for _, e := range entries {
		if e.FieldsV1 == nil {
			continue
		}
		raw := e.FieldsV1.GetRawBytes()
		if len(raw) == 0 {
			continue
		}
		var tree map[string]any
		if err := json.Unmarshal(raw, &tree); err != nil {
			continue
		}
		for _, p := range ssaWarExtractLeafPaths("", tree) {
			if pathOwners[p] == nil {
				pathOwners[p] = map[string]bool{}
			}
			pathOwners[p][e.Manager] = true
		}
	}
	overlapMgrs := map[string]bool{}
	for _, mgrs := range pathOwners {
		if len(mgrs) >= 2 {
			for m := range mgrs {
				overlapMgrs[m] = true
			}
		}
	}
	out := make([]string, 0, len(overlapMgrs))
	for m := range overlapMgrs {
		out = append(out, m)
	}
	slices.Sort(out)
	return out
}

func ssaWarExtractLeafPaths(prefix string, m map[string]any) []string {
	if len(m) == 0 {
		if prefix == "" {
			return nil
		}
		return []string{prefix}
	}
	var out []string
	for k, v := range m {
		next := k
		if prefix != "" {
			next = prefix + "/" + k
		}
		if sub, ok := v.(map[string]any); ok {
			out = append(out, ssaWarExtractLeafPaths(next, sub)...)
		} else {
			out = append(out, next)
		}
	}
	return out
}
