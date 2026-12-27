// runtime_security_drift_guard.go — P16 health check
// "runtime-security-drift-guard": strictly observe-only + Escalate guard
// auditing:
//  1. Every 5m sweep (over memoized AllPods): non-allowlisted pods carrying
//     privileged: true, hostPID: true, hostIPC: true, CAP_SYS_ADMIN, or
//     sensitive hostPath mounts (/, /etc, /var/run, /proc).
//  2. HeavyCadence (30m): ClusterRoleBinding subjects bound to cluster-admin
//     against allowlist (NODE_AUTOMATION_SECURITY_DRIFT_ALLOW_ADMINS, degrading
//     gracefully on 403 Forbidden RBAC) and running containerStatuses[].imageID
//     digests against passiontech.dev/expected-image-digest or Flux ImagePolicy
//     when present.
//
// Zero pod kills, evictions, or RBAC mutations.
package security

import (
	"cmp"
	"context"
	json "encoding/json/v2"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameRuntimeSecurityDriftGuard is the registry check name for P16.
	CheckNameRuntimeSecurityDriftGuard = "runtime-security-drift-guard"

	fluxImagePolicyAnno       = "image.toolkit.fluxcd.io/image-policy"
	securityDriftCadence      = 30 * time.Minute
	securityDriftEventCool    = 6 * time.Hour
	securityDriftMaxEventsRun = 20
)

var defaultAllowNamespaces = []string{
	"kube-system",
	"node-ops",
	"cilium",
	"velero",
	"csi-*",
	"monitoring",
}

var defaultAllowClusterAdmins = []string{
	"Group:system:masters",
}

var sensitiveHostPathPrefixes = []string{
	"/etc",
	"/var/run",
	"/run",
	"/proc",
}

// defaultAllowPodHostPaths grants narrow, per-workload hostPath exceptions
// (never blanket namespace exemptions) for platform-managed DaemonSets such as
// k0smotron's ingress HAProxy DaemonSet in default mounting /etc/haproxy/certs.
var defaultAllowPodHostPaths = []struct {
	namespace  string
	namePrefix string
	hostPath   string
}{
	{
		namespace:  "default",
		namePrefix: "k0smotron-haproxy-",
		hostPath:   "/etc/haproxy/certs",
	},
}

// isAllowedPrivilegedBuildkitPod mirrors vap-baseline-security.yaml
// (scope-vibase-buildkitd): grants a narrow privileged-only exemption to the
// authorized vibase-dev/vibase-buildkitd-dev BuildKit daemon running only
// moby/buildkit:* with no hostPID/hostIPC, no init/ephemeral containers, and
// no extra capabilities or sensitive hostPath mounts. Any other violation on
// that pod (CAP_SYS_ADMIN, hostPID, hostIPC, sensitive hostPath) still fires.
func isAllowedPrivilegedBuildkitPod(p *corev1.Pod) bool {
	if p == nil || p.Namespace != "vibase-dev" {
		return false
	}
	if p.Name != "vibase-buildkitd-dev" && !strings.HasPrefix(p.Name, "vibase-buildkitd-dev-") {
		return false
	}
	if p.Spec.HostNetwork || p.Spec.HostPID || p.Spec.HostIPC {
		return false
	}
	if len(p.Spec.InitContainers) > 0 || len(p.Spec.EphemeralContainers) > 0 || len(p.Spec.Containers) == 0 {
		return false
	}
	for i := range p.Spec.Containers {
		c := &p.Spec.Containers[i]
		if c.Name != "buildkitd" || !isMobyBuildkitImage(c.Image) {
			return false
		}
	}
	return true
}

func isMobyBuildkitImage(image string) bool {
	img := strings.TrimSpace(image)
	return strings.HasPrefix(img, "moby/buildkit:") || strings.HasPrefix(img, "docker.io/moby/buildkit:")
}

type podAllowPattern struct {
	namespace string
	prefix    string
	isPrefix  bool
}

func parseAllowPodPatterns(raw []string) []podAllowPattern {
	var out []podAllowPattern
	for _, entry := range raw {
		ns, name, ok := strings.Cut(strings.TrimSpace(entry), "/")
		ns = strings.TrimSpace(ns)
		name = strings.TrimSpace(name)
		// Require exact non-wildcard namespace and non-empty pod name/prefix so
		// blanket wildcards ("*/*" or "ns/*") cannot silently disable the guard.
		if !ok || ns == "" || name == "" || strings.Contains(ns, "*") || name == "*" {
			continue
		}
		if pfx, hasStar := strings.CutSuffix(name, "*"); hasStar {
			if pfx == "" || strings.Contains(pfx, "*") {
				continue
			}
			out = append(out, podAllowPattern{namespace: ns, prefix: pfx, isPrefix: true})
			continue
		}
		if strings.Contains(name, "*") {
			continue
		}
		out = append(out, podAllowPattern{namespace: ns, prefix: name})
	}
	return out
}

func (g *runtimeSecurityDriftGuard) podAllowed(p *corev1.Pod) bool {
	for _, pat := range g.allowPods {
		if p.Namespace != pat.namespace {
			continue
		}
		if pat.isPrefix {
			if strings.HasPrefix(p.Name, pat.prefix) {
				return true
			}
			continue
		}
		if p.Name == pat.prefix {
			return true
		}
	}
	return false
}

func isAllowedPodHostPath(p *corev1.Pod, cleanPath string) bool {
	for _, entry := range defaultAllowPodHostPaths {
		if p.Namespace == entry.namespace &&
			strings.HasPrefix(p.Name, entry.namePrefix) &&
			cleanPath == entry.hostPath {
			return true
		}
	}
	return false
}

var (
	runtimeSecurityPodDriftGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_runtime_security_pod_drift",
		Help: "1 while a non-allowlisted Pod exposes privileged, hostPID, hostIPC, CAP_SYS_ADMIN, or sensitive hostPath mounts — runtime-security-drift-guard.",
	}, []string{"namespace", "pod", "reason"})

	rbacAdminDriftGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_rbac_admin_drift",
		Help: "1 while a ClusterRoleBinding grants cluster-admin to a non-allowlisted subject — runtime-security-drift-guard.",
	}, []string{"binding", "subject"})

	imageDigestDriftGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_image_digest_drift",
		Help: "1 while a running container imageID digest diverges from its pinned annotation or Flux ImagePolicy — runtime-security-drift-guard.",
	}, []string{"namespace", "pod", "container"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		runtimeSecurityPodDriftGauge,
		rbacAdminDriftGauge,
		imageDigestDriftGauge,
	)
}

type runtimeSecurityDriftGuard struct {
	allowNS     []string
	allowPods   []podAllowPattern
	allowAdmins map[string]bool

	heavy             probefw.HeavyCadence
	rbacEmitted       state.GaugeLedger[string]
	imageEmitted      state.GaugeLedger[string]
	ebpfEmitted       state.GaugeLedger[string]
	cachedHeavyDetail []string
}

// NewRuntimeSecurityDriftGuard constructs the P16 runtime-security-drift-guard
// health check backed by probefw.NewManagedCheck.
func NewRuntimeSecurityDriftGuard(d *probefw.Deps) probefw.Check {
	allowNS := slices.Clone(defaultAllowNamespaces)
	for _, ns := range envx.List("NODE_AUTOMATION_SECURITY_DRIFT_ALLOW_NAMESPACES") {
		if ns != "" {
			allowNS = append(allowNS, ns)
		}
	}
	allowPods := parseAllowPodPatterns(envx.List("NODE_AUTOMATION_SECURITY_DRIFT_ALLOW_PODS"))
	allowAdmins := make(map[string]bool, len(defaultAllowClusterAdmins))
	for _, a := range defaultAllowClusterAdmins {
		allowAdmins[a] = true
	}
	for _, a := range envx.List("NODE_AUTOMATION_SECURITY_DRIFT_ALLOW_ADMINS") {
		if a != "" {
			allowAdmins[a] = true
		}
	}

	g := &runtimeSecurityDriftGuard{
		allowNS:     allowNS,
		allowPods:   allowPods,
		allowAdmins: allowAdmins,
		heavy: probefw.HeavyCadence{
			Interval:   securityDriftCadence,
			StaggerKey: CheckNameRuntimeSecurityDriftGuard,
		},
	}

	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameRuntimeSecurityDriftGuard,
		Gauge:         runtimeSecurityPodDriftGauge,
		WhyPrefix:     "runtime security drift: ",
		JoinSep:       ", ",
		EventCooldown: securityDriftEventCool,
		EventMaxSweep: securityDriftMaxEventsRun,
		Run:           g.run,
	})
}

func (g *runtimeSecurityDriftGuard) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	pods, err := sc.Deps.AllPods(ctx)
	if err != nil {
		return sc.CarryInfraFinish("pod list error", fmt.Errorf("list pods: %w", err))
	}

	g.auditPods(ctx, sc, pods)
	g.auditEBPFSecurity(ctx, sc, pods)

	due, _ := g.heavy.DueIn(ctx, sc.Now)
	var rbacRep, imageRep probefw.SweepReport
	if due {
		g.cachedHeavyDetail = nil
		rbacInfra := g.auditClusterAdminRBAC(ctx, sc, &rbacRep)
		g.auditImageDigests(ctx, sc, pods, &imageRep)
		rbacRep.Close(&g.rbacEmitted, rbacAdminDriftGauge.DeleteLabelValues)
		imageRep.Close(&g.imageEmitted, imageDigestDriftGauge.DeleteLabelValues)
		if !rbacInfra {
			g.heavy.Record(sc.Now, probefw.Result{Pass: len(g.cachedHeavyDetail) == 0})
		}
	} else {
		rbacRep.CarryLedger(&g.rbacEmitted, "cached heavy cadence")
		rbacRep.Close(&g.rbacEmitted, rbacAdminDriftGauge.DeleteLabelValues)
		imageRep.CarryLedger(&g.imageEmitted, "cached heavy cadence")
		imageRep.Close(&g.imageEmitted, imageDigestDriftGauge.DeleteLabelValues)
		for _, d := range g.cachedHeavyDetail {
			sc.Report.Find(d)
		}
	}

	return sc.Finish()
}

func (g *runtimeSecurityDriftGuard) namespaceAllowed(ns string) bool {
	for _, pattern := range g.allowNS {
		if strings.HasSuffix(pattern, "*") {
			if strings.HasPrefix(ns, strings.TrimSuffix(pattern, "*")) {
				return true
			}
			continue
		}
		if ns == pattern {
			return true
		}
	}
	return false
}

func isPodExempt(ctx context.Context, pod *corev1.Pod) bool {
	return strings.EqualFold(strings.TrimSpace(kube.EffectiveAnno(ctx, pod, kube.AnnoSecurityAuditExempt)), "true")
}

func (g *runtimeSecurityDriftGuard) auditPods(ctx context.Context, sc *probefw.SweepContext, pods []corev1.Pod) {
	pol := heal.ResolvePolicy(ctx, sc.Deps.Policy)
	for i := range pods {
		p := &pods[i]
		if p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
			continue
		}
		if g.namespaceAllowed(p.Namespace) || g.podAllowed(p) || isPodExempt(ctx, p) {
			continue
		}
		reasons := podSecurityViolations(p)
		if len(reasons) == 0 {
			continue
		}
		joined := strings.Join(reasons, "+")
		key := p.Namespace + "/" + p.Name + "/" + joined
		detail := fmt.Sprintf("pod %s/%s (%s)", p.Namespace, p.Name, joined)
		sc.Emit(key, []string{p.Namespace, p.Name, joined}, detail)

		if sc.Events != nil && !sc.Events.Capped() {
			sc.Events.Emit(ctx, "pod."+p.Namespace+"."+p.Name, k8sevents.WarningEvent{
				Namespace: p.Namespace,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Pod",
					Namespace:  p.Namespace,
					Name:       p.Name,
					UID:        p.UID,
				},
				Reason: "RuntimeSecurityDrift",
				Note:   fmt.Sprintf("Pod %s/%s violates runtime security baseline: %s", p.Namespace, p.Name, joined),
			})
		}

		pol.Escalate(ctx, heal.EscalationEvent{
			SourceModule:      sc.Check.SpecName(),
			Severity:          "warning",
			GuardrailReason:   "runtime_security_pod_drift",
			TargetKind:        "Pod",
			TargetNamespace:   p.Namespace,
			TargetName:        p.Name,
			EvidenceSummary:   fmt.Sprintf("Non-allowlisted Pod %s/%s running with %s", p.Namespace, p.Name, joined),
			ManualRunbookHint: fmt.Sprintf("Inspect Pod %s/%s securityContext/hostPath or annotate %s=true if intentionally authorized", p.Namespace, p.Name, kube.AnnoSecurityAuditExempt),
		})
	}
}

func podSecurityViolations(p *corev1.Pod) []string {
	var reasons []string
	seen := map[string]bool{}
	add := func(r string) {
		if !seen[r] {
			seen[r] = true
			reasons = append(reasons, r)
		}
	}
	if p.Spec.HostPID {
		add("hostPID")
	}
	if p.Spec.HostIPC {
		add("hostIPC")
	}
	allowPrivileged := isAllowedPrivilegedBuildkitPod(p)
	for i := range p.Spec.Containers {
		checkContainerSecurityContext(p.Spec.Containers[i].SecurityContext, allowPrivileged, add)
	}
	for i := range p.Spec.InitContainers {
		checkContainerSecurityContext(p.Spec.InitContainers[i].SecurityContext, false, add)
	}
	for i := range p.Spec.EphemeralContainers {
		checkContainerSecurityContext(p.Spec.EphemeralContainers[i].SecurityContext, false, add)
	}
	for i := range p.Spec.Volumes {
		hp := p.Spec.Volumes[i].HostPath
		if hp == nil || strings.TrimSpace(hp.Path) == "" {
			continue
		}
		if sensitive, cleanPath := isSensitiveHostPath(hp.Path); sensitive {
			if isAllowedPodHostPath(p, cleanPath) {
				continue
			}
			add("hostPath:" + cleanPath)
		}
	}
	slices.Sort(reasons)
	return reasons
}

func checkContainerSecurityContext(sc *corev1.SecurityContext, allowPrivileged bool, add func(string)) {
	if sc == nil {
		return
	}
	if !allowPrivileged && sc.Privileged != nil && *sc.Privileged {
		add("privileged")
	}
	if sc.Capabilities != nil {
		for _, capName := range sc.Capabilities.Add {
			upper := strings.ToUpper(strings.TrimSpace(string(capName)))
			if upper == "SYS_ADMIN" || upper == "CAP_SYS_ADMIN" {
				add("CAP_SYS_ADMIN")
			}
		}
	}
}

func isSensitiveHostPath(raw string) (bool, string) {
	cleaned := path.Clean(strings.TrimSpace(raw))
	if cleaned == "/" {
		return true, "/"
	}
	for _, prefix := range sensitiveHostPathPrefixes {
		if cleaned == prefix || strings.HasPrefix(cleaned, prefix+"/") {
			return true, cleaned
		}
	}
	return false, cleaned
}

func (g *runtimeSecurityDriftGuard) auditClusterAdminRBAC(
	ctx context.Context,
	sc *probefw.SweepContext,
	rbacRep *probefw.SweepReport,
) bool {
	crbs, err := sc.Deps.AllClusterRoleBindings(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			sc.Log.V(1).Info("ClusterRoleBinding list skipped (403) in runtime-security-drift-guard", "error", err)
			// Preserve previously emitted RBAC drift gauges and findings across
			// both this sweep and the 30m heavy-cadence cache so a 403 never
			// leaves gauge=1 while reporting PASS.
			var carried probefw.SweepReport
			rbacRep.CarryLedgerTo(&g.rbacEmitted, "clusterrolebinding list forbidden (403)", &carried, nil)
			for _, d := range carried.Sorted() {
				sc.Report.Find(d)
				g.cachedHeavyDetail = append(g.cachedHeavyDetail, d)
			}
			return false
		}
		if kube.IsCRDAbsent(err) {
			sc.Log.V(1).Info("ClusterRoleBinding list skipped in runtime-security-drift-guard", "error", err)
			return false
		}
		sc.Report.InfraErr(fmt.Errorf("list clusterrolebindings: %w", err))
		rbacRep.CarryLedger(&g.rbacEmitted, "clusterrolebinding list error")
		return true
	}

	pol := heal.ResolvePolicy(ctx, sc.Deps.Policy)
	for i := range crbs {
		crb := &crbs[i]
		if crb.RoleRef.Kind != "ClusterRole" || crb.RoleRef.Name != "cluster-admin" {
			continue
		}
		for _, subj := range crb.Subjects {
			if g.subjectAllowed(subj) {
				continue
			}
			subjLabel := formatRBACSubject(subj)
			key := crb.Name + "/" + subjLabel
			detail := fmt.Sprintf("ClusterRoleBinding/%s grants cluster-admin to %s", crb.Name, subjLabel)
			rbacRep.Emit(rbacAdminDriftGauge, key, []string{crb.Name, subjLabel}, detail)
			sc.Report.Find(detail)
			g.cachedHeavyDetail = append(g.cachedHeavyDetail, detail)

			if sc.Events != nil && !sc.Events.Capped() {
				sc.Events.Emit(ctx, "rbac."+crb.Name+"."+subjLabel, k8sevents.WarningEvent{
					Namespace: "default",
					Regarding: corev1.ObjectReference{
						APIVersion: "rbac.authorization.k8s.io/v1",
						Kind:       "ClusterRoleBinding",
						Name:       crb.Name,
						UID:        crb.UID,
					},
					Reason: "RBACAdminDrift",
					Note:   fmt.Sprintf("ClusterRoleBinding %s binds non-allowlisted subject %s to cluster-admin", crb.Name, subjLabel),
				})
			}

			pol.Escalate(ctx, heal.EscalationEvent{
				SourceModule:      sc.Check.SpecName(),
				Severity:          "critical",
				GuardrailReason:   "rbac_admin_drift",
				TargetKind:        "ClusterRoleBinding",
				TargetName:        crb.Name,
				EvidenceSummary:   detail,
				ManualRunbookHint: fmt.Sprintf("Verify ClusterRoleBinding %s subject %s or add to NODE_AUTOMATION_SECURITY_DRIFT_ALLOW_ADMINS", crb.Name, subjLabel),
			})
		}
	}
	return false
}

func formatRBACSubject(s rbacv1.Subject) string {
	if s.Kind == rbacv1.ServiceAccountKind && s.Namespace != "" {
		return s.Kind + ":" + s.Namespace + "/" + s.Name
	}
	return s.Kind + ":" + s.Name
}

func (g *runtimeSecurityDriftGuard) subjectAllowed(s rbacv1.Subject) bool {
	return g.allowAdmins[formatRBACSubject(s)]
}

type imagePolicyRef struct {
	repo   string
	digest string
}

func (g *runtimeSecurityDriftGuard) auditImageDigests(
	ctx context.Context,
	sc *probefw.SweepContext,
	pods []corev1.Pod,
	imageRep *probefw.SweepReport,
) {
	byKey, byNSRepo := g.loadFluxImagePolicies(ctx, sc)
	pol := heal.ResolvePolicy(ctx, sc.Deps.Policy)

	for i := range pods {
		p := &pods[i]
		if p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
			continue
		}
		if g.namespaceAllowed(p.Namespace) || isPodExempt(ctx, p) {
			continue
		}

		expectedMap := parseExpectedDigestAnno(kube.EffectiveAnno(ctx, p, kube.AnnoExpectedImageDigest))
		policyName := cmp.Or(
			strings.TrimSpace(kube.EffectiveAnno(ctx, p, kube.AnnoImagePolicyRef)),
			strings.TrimSpace(kube.EffectiveAnno(ctx, p, fluxImagePolicyAnno)),
		)
		var explicitPolicy *imagePolicyRef
		if policyName != "" {
			key := policyName
			if !strings.Contains(key, "/") {
				key = p.Namespace + "/" + key
			}
			explicitPolicy = byKey[key]
		}

		checkStatuses := func(statuses []corev1.ContainerStatus, allowBareStar bool) {
			for _, cs := range statuses {
				runningDigest := extractImageDigest(cs.ImageID)
				if runningDigest == "" {
					continue
				}
				expectedDigest, source := resolveExpectedDigest(cs.Name, cs.Image, p.Namespace, allowBareStar, expectedMap, explicitPolicy, byNSRepo)
				if expectedDigest == "" || strings.EqualFold(runningDigest, expectedDigest) {
					continue
				}
				key := p.Namespace + "/" + p.Name + "/" + cs.Name
				detail := fmt.Sprintf("image digest drift %s/%s[%s] (running=%s expected=%s via %s)",
					p.Namespace, p.Name, cs.Name, shortDigest(runningDigest), shortDigest(expectedDigest), source)
				imageRep.Emit(imageDigestDriftGauge, key, []string{p.Namespace, p.Name, cs.Name}, detail)
				sc.Report.Find(detail)
				g.cachedHeavyDetail = append(g.cachedHeavyDetail, detail)

				if sc.Events != nil && !sc.Events.Capped() {
					sc.Events.Emit(ctx, "digest."+p.Namespace+"."+p.Name+"."+cs.Name, k8sevents.WarningEvent{
						Namespace: p.Namespace,
						Regarding: corev1.ObjectReference{
							APIVersion: "v1",
							Kind:       "Pod",
							Namespace:  p.Namespace,
							Name:       p.Name,
							UID:        p.UID,
						},
						Reason: "ImageDigestDrift",
						Note:   detail,
					})
				}

				pol.Escalate(ctx, heal.EscalationEvent{
					SourceModule:      sc.Check.SpecName(),
					Severity:          "warning",
					GuardrailReason:   "image_digest_drift",
					TargetKind:        "Pod",
					TargetNamespace:   p.Namespace,
					TargetName:        p.Name,
					EvidenceSummary:   detail,
					ManualRunbookHint: fmt.Sprintf("Verify container %s image provenance on Pod %s/%s against %s", cs.Name, p.Namespace, p.Name, source),
				})
			}
		}

		allowBareStar := len(p.Spec.Containers) <= 1 && len(p.Status.ContainerStatuses) == 1
		checkStatuses(p.Status.ContainerStatuses, allowBareStar)
		checkStatuses(p.Status.InitContainerStatuses, false)
		checkStatuses(p.Status.EphemeralContainerStatuses, false)
	}
}

func (g *runtimeSecurityDriftGuard) loadFluxImagePolicies(
	ctx context.Context,
	sc *probefw.SweepContext,
) (byKey map[string]*imagePolicyRef, byNSRepo map[string]*imagePolicyRef) {
	byKey = map[string]*imagePolicyRef{}
	byNSRepo = map[string]*imagePolicyRef{}
	if sc.Deps.Dyn == nil {
		return byKey, byNSRepo
	}
	items, _, err := sc.Deps.AllUnstructuredFirst(ctx, k8smeta.FluxImagePolicyGVRs)
	if err != nil {
		if !kube.IsCRDAbsent(err) && !apierrors.IsForbidden(err) {
			sc.Log.V(1).Info("Flux ImagePolicy list failed — continuing with annotation digest checks", "error", err)
		}
		return byKey, byNSRepo
	}
	for i := range items {
		u := &items[i]
		if !isFluxReadyTrue(u) {
			continue
		}
		repo, _ := k8smeta.NestedString(u.Object, "status", "latestRef", "name")
		digest, _ := k8smeta.NestedString(u.Object, "status", "latestRef", "digest")
		if digest == "" {
			if latestImg, ok := k8smeta.NestedString(u.Object, "status", "latestImage"); ok {
				digest = extractImageDigest(latestImg)
				if repo == "" {
					repo = stripImageTagAndDigest(latestImg)
				}
			}
		}
		digest = normalizeDigest(digest)
		if digest == "" {
			continue
		}
		ref := &imagePolicyRef{repo: repo, digest: digest}
		byKey[u.GetNamespace()+"/"+u.GetName()] = ref
		if repo != "" {
			nsRepoKey := u.GetNamespace() + "/" + repo
			if _, exists := byNSRepo[nsRepoKey]; !exists {
				byNSRepo[nsRepoKey] = ref
			} else {
				// Ambiguous multiple policies for the same repo in one namespace — skip implicit match.
				byNSRepo[nsRepoKey] = nil
			}
		}
	}
	return byKey, byNSRepo
}

func isFluxReadyTrue(u *unstructured.Unstructured) bool {
	conds, found, err := unstructured.NestedSlice(u.Object, "status", "conditions")
	if err != nil || !found {
		return false
	}
	for _, raw := range conds {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if t, _ := m["type"].(string); t == "Ready" {
			st, _ := m["status"].(string)
			return st == "True"
		}
	}
	return false
}

func parseExpectedDigestAnno(raw string) map[string]string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	if strings.HasPrefix(raw, "{") {
		var m map[string]string
		if json.Unmarshal([]byte(raw), &m) == nil {
			out := make(map[string]string, len(m))
			for k, v := range m {
				if d := normalizeDigest(v); d != "" {
					out[strings.TrimSpace(k)] = d
				}
			}
			return out
		}
	}
	if strings.Contains(raw, "=") {
		out := map[string]string{}
		for _, part := range strings.Split(raw, ",") {
			name, val, ok := strings.Cut(strings.TrimSpace(part), "=")
			if !ok {
				continue
			}
			if d := normalizeDigest(val); d != "" && strings.TrimSpace(name) != "" {
				out[strings.TrimSpace(name)] = d
			}
		}
		return out
	}
	if d := normalizeDigest(raw); d != "" {
		return map[string]string{"*": d}
	}
	return nil
}

func resolveExpectedDigest(
	containerName, image, namespace string,
	allowBareStar bool,
	expectedMap map[string]string,
	explicitPolicy *imagePolicyRef,
	byNSRepo map[string]*imagePolicyRef,
) (digest, source string) {
	if d := expectedMap[containerName]; d != "" {
		return d, "annotation"
	}
	if allowBareStar {
		if d := expectedMap["*"]; d != "" {
			return d, "annotation"
		}
	}
	repo := stripImageTagAndDigest(image)
	if explicitPolicy != nil && explicitPolicy.digest != "" &&
		(explicitPolicy.repo == "" || repo == explicitPolicy.repo) {
		return explicitPolicy.digest, "ImagePolicy"
	}
	if repo != "" {
		if ref := byNSRepo[namespace+"/"+repo]; ref != nil && ref.digest != "" {
			return ref.digest, "ImagePolicy"
		}
	}
	return "", ""
}

func extractImageDigest(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if idx := strings.LastIndex(raw, "@"); idx >= 0 {
		return normalizeDigest(raw[idx+1:])
	}
	return normalizeDigest(raw)
}

func normalizeDigest(raw string) string {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, "sha256:") || strings.HasPrefix(raw, "sha512:") {
		return strings.ToLower(raw)
	}
	return ""
}

func stripImageTagAndDigest(image string) string {
	image = strings.TrimSpace(image)
	if idx := strings.Index(image, "@"); idx >= 0 {
		image = image[:idx]
	}
	lastSlash := strings.LastIndex(image, "/")
	lastColon := strings.LastIndex(image, ":")
	if lastColon > lastSlash {
		image = image[:lastColon]
	}
	return image
}

func shortDigest(d string) string {
	if len(d) > 19 {
		return d[:19] + "..."
	}
	return d
}
