// edge_differential_probe.go — P09 External Edge-vs-Internal Differential
// Synthetic Prober (check ID: "edge-ingress-differential-probe").
//
// Target list is configured explicitly via NODE_AUTOMATION_EDGE_DIFF_TARGETS
// (JSON array or CSV of name,externalURL,internalSvcNS/Name:Port/Path,deploymentNS/Name).
// If empty, runs in O(1) as a clean Pass.
//
// Opt-in pod bounce remediation via NODE_AUTOMATION_EDGE_DIFF_HEAL_ENABLED
// (default false), strictly gated by:
//   - >=3 consecutive Internal-OK + External-FAIL sweeps
//   - Multi-canary upstream veto: >=2 independent targets on different
//     Deployments failing simultaneously freezes ALL bounces
//   - Backing Deployment ReadyReplicas >= 2 + >= 2 Ready pods
//   - PDB-safe probefw.EvictPodHeal of oldest 1 replica (1h cooldown,
//     TargetBreaker, heal.Gate / dry-run / self-heal)
//   - Strict HTTPS-only + private-IP SSRF rejection via httpx.ValidateHTTPURL
package gateway

import (
	"cmp"
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/poolx"
)

const (
	// CheckNameEdgeDifferentialProbe is the registry check ID for P09.
	CheckNameEdgeDifferentialProbe = "edge-ingress-differential-probe"

	envEdgeDiffTargets     = "NODE_AUTOMATION_EDGE_DIFF_TARGETS"
	envEdgeDiffHealEnabled = "NODE_AUTOMATION_EDGE_DIFF_HEAL_ENABLED"

	edgeDiffWorkers      = 4
	edgeDiffHTTPTimeout  = 5 * time.Second
	edgeDiffMaxBodyBytes = 4 * 1024
	edgeDiffMinStreak    = 3
	edgeDiffHealCooldown = time.Hour
)

var edgeDifferentialOutageGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_edge_differential_outage",
	Help: "1 while an external HTTPS edge target fails (502/530/522/526/TLS) for >=3 consecutive sweeps while its internal Service remains healthy.",
}, []string{"target"})

func init() {
	ctrlmetrics.Registry.MustRegister(edgeDifferentialOutageGauge)
}

type edgeDiffTarget struct {
	name           string
	externalURL    *url.URL
	internalURL    string
	deploymentNS   string
	deploymentName string
}

type edgeDiffProbeSide struct {
	ok         bool
	statusCode int
	cfRay      string
	headers    string
	body       string
	errText    string
}

type edgeDiffProbeTask struct {
	targetIdx int
	external  bool
	rawURL    string
	parsedURL *url.URL
}

type edgeDiffState struct {
	rawTargets     string
	healEnabled    bool
	streak         state.StreakLedger
	ssrfMu         sync.Mutex
	ssrfTransports map[*http.Transport]*http.Transport
}

// NewEdgeDifferentialProbe constructs the P09 edge-ingress-differential-probe
// check backed by probefw.NewManagedCheck.
func NewEdgeDifferentialProbe(d *probefw.Deps) probefw.Check {
	st := &edgeDiffState{
		rawTargets:  envx.LookupString(envEdgeDiffTargets, ""),
		healEnabled: envx.Gate(envEdgeDiffHealEnabled, false),
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:      CheckNameEdgeDifferentialProbe,
		Gauge:     edgeDifferentialOutageGauge,
		WhyPrefix: "edge ingress differential outage: ",
		JoinSep:   ", ",
		Run: func(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
			return st.run(ctx, sc)
		},
	})
}

func (st *edgeDiffState) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	targets, invalidMsgs := parseEdgeDiffTargets(st.rawTargets)
	for _, msg := range invalidMsgs {
		sc.Log.Info("WARN: edge differential target rejected", "reason", msg)
	}
	if len(targets) == 0 {
		st.streak.Clear()
		return sc.Finish()
	}

	now := sc.Now
	ctx = heal.WithModuleIfUnset(ctx, sc.Check.SpecName())

	tasks := make([]edgeDiffProbeTask, 0, len(targets)*2)
	for i := range targets {
		tasks = append(tasks,
			edgeDiffProbeTask{
				targetIdx: i,
				external:  false,
				rawURL:    targets[i].internalURL,
			},
			edgeDiffProbeTask{
				targetIdx: i,
				external:  true,
				rawURL:    targets[i].externalURL.String(),
				parsedURL: targets[i].externalURL,
			},
		)
	}

	internalRes := make([]edgeDiffProbeSide, len(targets))
	externalRes := make([]edgeDiffProbeSide, len(targets))

	_ = poolx.RunBounded(ctx, edgeDiffWorkers, tasks, func(tctx context.Context, task edgeDiffProbeTask) error {
		side := st.probeEdgeDiffEndpoint(tctx, sc.Deps.HTTPClient, task)
		if task.external {
			externalRes[task.targetIdx] = side
		} else {
			internalRes[task.targetIdx] = side
		}
		return nil
	})

	liveTargets := make(map[string]bool, len(targets))
	failingDiffTargets := make([]int, 0)
	failingDeployKeys := make(map[string]bool)
	sustainedOutageTargets := make([]int, 0)

	for i := range targets {
		tgt := &targets[i]
		liveTargets[tgt.name] = true
		in := internalRes[i]
		ex := externalRes[i]

		switch {
		case in.ok && ex.ok:
			st.streak.Reset(tgt.name)
			if tgt.deploymentName != "" {
				sc.Deps.RecordTargetHealthy(ctx, sc.Check.SpecName(), tgt.deploymentNS+"/"+tgt.deploymentName)
			}
		case !in.ok && !ex.ok:
			// Both internal Service and external URL failed -> backend app outage;
			// never bounce tunnel/ingress pods during an app-side failure.
			st.streak.Reset(tgt.name)
			sc.Log.Info("INFO: edge differential target backend_down (internal and external failed) — skipping edge heal",
				"target", tgt.name, "internalStatus", in.statusCode, "externalStatus", ex.statusCode)
		case !in.ok && ex.ok:
			st.streak.Reset(tgt.name)
			sc.Log.Info("INFO: edge differential internal probe failed while external succeeded",
				"target", tgt.name, "internalErr", in.errText, "internalStatus", in.statusCode)
		default:
			// Internal OK + External FAIL -> potential edge desync.
			failingDiffTargets = append(failingDiffTargets, i)
			failingDeployKeys[tgt.distinctDeploymentKey()] = true

			streak := st.streak.Hit(tgt.name)
			if streak < edgeDiffMinStreak {
				continue
			}
			sustainedOutageTargets = append(sustainedOutageTargets, i)
			detail := formatEdgeOutageDetail(tgt.name, in, ex, streak)
			sc.Emit(tgt.name, []string{tgt.name}, detail)

			bundle := buildEdgeForensicBundle(tgt, in, ex, streak, now)
			heal.ResolvePolicy(ctx, sc.Deps.Policy).Escalate(ctx, heal.EscalationEvent{
				SourceModule:      sc.Check.SpecName(),
				Severity:          "critical",
				GuardrailReason:   "edge_differential_outage",
				TargetKind:        "Deployment",
				TargetNamespace:   tgt.deploymentNS,
				TargetName:        tgt.deploymentName,
				EvidenceSummary:   detail,
				ManualRunbookHint: fmt.Sprintf("Inspect external edge/tunnel (%s) vs internal Service (%s); CF-Ray=%s", tgt.externalURL.Host, tgt.internalURL, cmp.Or(ex.cfRay, "none")),
				Forensics:         bundle,
			})
		}
	}

	st.streak.Prune(func(k string) bool { return liveTargets[k] })

	// Multi-canary upstream veto: >=2 independent external targets on different
	// Deployments failing simultaneously -> upstream Cloudflare/ISP outage, freeze ALL bounces.
	upstreamVeto := len(failingDiffTargets) >= 2 && len(failingDeployKeys) >= 2
	if upstreamVeto && len(sustainedOutageTargets) > 0 {
		sc.Log.Info("VETO: multi-canary upstream outage detected — freezing all edge connector bounces",
			"failingTargets", len(failingDiffTargets), "distinctDeployments", len(failingDeployKeys))
	}

	if st.healEnabled && !upstreamVeto && len(sustainedOutageTargets) >= 1 && len(failingDeployKeys) == 1 {
		tgt := &targets[sustainedOutageTargets[0]]
		if tgt.deploymentNS != "" && tgt.deploymentName != "" {
			st.maybeBounceDeploymentPod(ctx, sc, tgt, now)
		}
	}

	return sc.Finish()
}

func (t *edgeDiffTarget) distinctDeploymentKey() string {
	if t.deploymentNS != "" && t.deploymentName != "" {
		return t.deploymentNS + "/" + t.deploymentName
	}
	return "target:" + t.name
}

func (st *edgeDiffState) maybeBounceDeploymentPod(
	ctx context.Context,
	sc *probefw.SweepContext,
	tgt *edgeDiffTarget,
	now time.Time,
) {
	if sc.Deps.CS == nil {
		return
	}
	deps, err := sc.Deps.AllDeployments(ctx)
	if err != nil {
		sc.Log.Info("WARN: list deployments failed — edge bounce deferred", "error", err)
		return
	}
	var dep *appsv1.Deployment
	for i := range deps {
		if deps[i].Namespace == tgt.deploymentNS && deps[i].Name == tgt.deploymentName {
			dep = &deps[i]
			break
		}
	}
	if dep == nil || dep.DeletionTimestamp != nil || dep.Status.ReadyReplicas < 2 {
		return
	}

	pods, err := sc.Deps.AllPods(ctx)
	if err != nil {
		sc.Log.Info("WARN: list pods failed — edge bounce deferred", "error", err)
		return
	}
	ownedRS := map[types.UID]bool{}
	if rss, rerr := sc.Deps.AllReplicaSets(ctx); rerr == nil {
		for i := range rss {
			rs := &rss[i]
			if rs.Namespace != dep.Namespace {
				continue
			}
			if ctrl := metav1.GetControllerOf(rs); ctrl != nil && ctrl.Kind == "Deployment" && ctrl.Name == dep.Name {
				ownedRS[rs.UID] = true
			}
		}
	}

	var depSel labels.Selector
	if dep.Spec.Selector != nil {
		depSel, _ = metav1.LabelSelectorAsSelector(dep.Spec.Selector)
	}

	var readyPods []*corev1.Pod
	for i := range pods {
		p := &pods[i]
		if p.Namespace != dep.Namespace || p.DeletionTimestamp != nil || !probefw.PodRunningReady(p) {
			continue
		}
		if podOwnedByDeployment(p, dep, ownedRS, depSel) {
			readyPods = append(readyPods, p)
		}
	}
	if len(readyPods) < 2 {
		return
	}

	slices.SortFunc(readyPods, func(a, b *corev1.Pod) int {
		if !a.CreationTimestamp.Time.Equal(b.CreationTimestamp.Time) {
			if a.CreationTimestamp.Before(&b.CreationTimestamp) {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.Name, b.Name)
	})
	oldest := readyPods[0]
	deployKey := tgt.deploymentNS + "/" + tgt.deploymentName

	outcome := sc.Deps.EvictPodHeal(ctx, sc.Log, probefw.PodEvictOpts{
		Check:            sc.Check.SpecName(),
		HealKey:          probefw.SelfHealKey(sc.Check.SpecName(), deployKey),
		TargetKey:        deployKey,
		Pod:              oldest,
		Cooldown:         edgeDiffHealCooldown,
		Now:              now,
		Scope:            heal.ScopeAny,
		UseTargetBreaker: true,
	})
	if outcome == probefw.EvictApplied {
		sc.Log.Info("ACTION: evicted oldest edge connector pod after differential outage",
			"target", tgt.name, "deployment", deployKey, "pod", oldest.Namespace+"/"+oldest.Name)
	}
}

func podOwnedByDeployment(
	pod *corev1.Pod,
	dep *appsv1.Deployment,
	ownedRS map[types.UID]bool,
	depSel labels.Selector,
) bool {
	ctrl := metav1.GetControllerOf(pod)
	if ctrl == nil {
		return false
	}
	if len(ownedRS) > 0 && ctrl.Kind == "ReplicaSet" {
		return ownedRS[ctrl.UID]
	}
	if depSel != nil && depSel.Matches(labels.Set(pod.Labels)) {
		if ctrl.Kind == "Deployment" && ctrl.Name == dep.Name {
			return true
		}
		if ctrl.Kind == "ReplicaSet" && strings.HasPrefix(ctrl.Name, dep.Name+"-") {
			return true
		}
	}
	return false
}

var (
	edgeSharedSSRFTransport     = newEdgeSSRFTransport(nil)
	edgeSharedInternalTransport = httpx.PooledTransport(4, nil)
)

func newEdgeSSRFTransport(base *http.Transport) *http.Transport {
	var tr *http.Transport
	if base != nil {
		tr = base.Clone()
	} else {
		tr = httpx.PooledTransport(4, nil)
	}
	tr.DialContext = httpx.NewSSRFSafeDialContext(&net.Dialer{
		Timeout:   edgeDiffHTTPTimeout,
		KeepAlive: 30 * time.Second,
	}, nil)
	return tr
}

func (st *edgeDiffState) ssrfTransportFor(base *http.Transport) *http.Transport {
	if st == nil {
		return newEdgeSSRFTransport(base)
	}
	st.ssrfMu.Lock()
	defer st.ssrfMu.Unlock()
	if st.ssrfTransports == nil {
		st.ssrfTransports = make(map[*http.Transport]*http.Transport)
	}
	if tr, ok := st.ssrfTransports[base]; ok {
		return tr
	}
	tr := newEdgeSSRFTransport(base)
	st.ssrfTransports[base] = tr
	return tr
}

func (st *edgeDiffState) probeEdgeDiffEndpoint(ctx context.Context, baseClient *http.Client, task edgeDiffProbeTask) edgeDiffProbeSide {
	var client *http.Client
	if task.external && task.parsedURL != nil {
		client = st.edgeExternalHTTPClient(baseClient, task.parsedURL)
	} else {
		client = edgeInternalHTTPClient(baseClient)
	}

	var side edgeDiffProbeSide
	res, err := httpx.Get(ctx, client, task.rawURL, edgeDiffHTTPTimeout, func(resp *http.Response) (edgeDiffProbeSide, error) {
		body, trunc, rerr := httpx.ReadBounded(resp.Body, edgeDiffMaxBodyBytes)
		s := edgeDiffProbeSide{
			statusCode: resp.StatusCode,
			ok:         resp.StatusCode >= 200 && resp.StatusCode < 400,
			cfRay:      resp.Header.Get("CF-Ray"),
			headers:    formatSafeEdgeHeaders(resp.Header),
		}
		if len(body) > 0 {
			s.body = string(body)
			if trunc {
				s.body += "...(truncated)"
			}
		}
		if rerr != nil {
			s.errText = rerr.Error()
			s.ok = false
		}
		return s, nil
	})
	if err != nil {
		side.ok = false
		side.errText = httpx.StripURLError(err).Error()
		return side
	}
	return res
}

func edgeInternalHTTPClient(base *http.Client) *http.Client {
	var cloned http.Client
	if base != nil {
		cloned = *base
	} else {
		cloned = http.Client{
			Timeout:   edgeDiffHTTPTimeout,
			Transport: edgeSharedInternalTransport,
		}
	}
	if cloned.Timeout <= 0 {
		cloned.Timeout = edgeDiffHTTPTimeout
	}
	if cloned.Transport == nil {
		cloned.Transport = edgeSharedInternalTransport
	}
	// Never follow external redirects (e.g. HTTP->HTTPS 301/302) on internal
	// Service probes: a redirect to the failing edge would misclassify the
	// internal Service as down.
	cloned.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &cloned
}

func (st *edgeDiffState) edgeExternalHTTPClient(base *http.Client, parsed *url.URL) *http.Client {
	if base == nil {
		return &http.Client{
			Timeout:       edgeDiffHTTPTimeout,
			Transport:     edgeSharedSSRFTransport,
			CheckRedirect: httpx.SameOriginRedirectPolicy(parsed),
		}
	}
	cloned := *base
	if cloned.Timeout <= 0 {
		cloned.Timeout = edgeDiffHTTPTimeout
	}
	if cloned.Transport == nil {
		cloned.Transport = edgeSharedSSRFTransport
	} else if tr, ok := cloned.Transport.(*http.Transport); ok {
		cloned.Transport = st.ssrfTransportFor(tr)
	}
	if cloned.CheckRedirect == nil {
		cloned.CheckRedirect = httpx.SameOriginRedirectPolicy(parsed)
	}
	return &cloned
}

func formatSafeEdgeHeaders(h http.Header) string {
	safeNames := []string{"CF-Ray", "CF-Cache-Status", "Server", "Content-Type", "Retry-After"}
	var parts []string
	for _, name := range safeNames {
		if v := strings.TrimSpace(h.Get(name)); v != "" {
			parts = append(parts, name+"="+v)
		}
	}
	return strings.Join(parts, "; ")
}

func formatEdgeOutageDetail(name string, in, ex edgeDiffProbeSide, streak int) string {
	exDesc := fmt.Sprintf("status=%d", ex.statusCode)
	if ex.errText != "" {
		exDesc = "err=" + ex.errText
	}
	if ex.cfRay != "" {
		exDesc += " cf_ray=" + ex.cfRay
	}
	return fmt.Sprintf("%s(internal=%d,external=%s,streak=%d)", name, in.statusCode, exDesc, streak)
}

func buildEdgeForensicBundle(
	tgt *edgeDiffTarget,
	in, ex edgeDiffProbeSide,
	streak int,
	now time.Time,
) *httpx.ForensicBundle {
	b := httpx.NewForensicBundle("edge-differential", tgt.name, "", now)
	b.AddSnippet("differential_verdict", fmt.Sprintf(
		"target=%s streak=%d internal_status=%d external_status=%d external_err=%s",
		tgt.name, streak, in.statusCode, ex.statusCode, cmp.Or(ex.errText, "none"),
	))
	if ex.cfRay != "" {
		b.AddSnippet("cf_ray", ex.cfRay)
	}
	if ex.headers != "" {
		b.AddSnippet("external_headers", ex.headers)
	}
	if ex.body != "" {
		b.AddSnippet("external_body", heal.RedactSensitiveText(ex.body))
	}
	return b
}

// ---------------------------------------------------------------------------
// Target specification parsing (JSON array or CSV)
// ---------------------------------------------------------------------------

type rawEdgeDiffTargetJSON struct {
	Name        string `json:"name"`
	ExternalURL string `json:"externalURL"`
	Internal    string `json:"internal"`
	InternalSvc string `json:"internalSvc"`
	InternalAlt string `json:"internalService"`
	Deployment  string `json:"deployment"`
	Controller  string `json:"controllerRef"`
}

func parseEdgeDiffTargets(raw string) ([]edgeDiffTarget, []string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}

	var parsed []edgeDiffTarget
	var errs []string

	if strings.HasPrefix(trimmed, "[") {
		var rows []rawEdgeDiffTargetJSON
		if err := json.Unmarshal([]byte(trimmed), &rows); err != nil {
			return nil, []string{fmt.Sprintf("invalid JSON in %s: %v", envEdgeDiffTargets, err)}
		}
		for idx, r := range rows {
			internal := cmp.Or(r.Internal, cmp.Or(r.InternalSvc, r.InternalAlt))
			dep := cmp.Or(r.Deployment, r.Controller)
			t, err := buildEdgeDiffTarget(r.Name, r.ExternalURL, internal, dep)
			if err != nil {
				errs = append(errs, fmt.Sprintf("target[%d](%q): %v", idx, r.Name, err))
				continue
			}
			parsed = append(parsed, t)
		}
		return parsed, errs
	}

	// CSV format: records separated by ';' or '\n', fields separated by ','
	// name,externalURL,internalSvcNS/Name:Port/Path,deploymentNS/Name
	records := strings.FieldsFunc(trimmed, func(r rune) bool {
		return r == ';' || r == '\n' || r == '\r'
	})
	for idx, rec := range records {
		rec = strings.TrimSpace(rec)
		if rec == "" {
			continue
		}
		cols := strings.Split(rec, ",")
		if len(cols) < 3 || len(cols) > 4 {
			errs = append(errs, fmt.Sprintf("csv[%d]: expected 3 or 4 comma-separated fields, got %d", idx, len(cols)))
			continue
		}
		dep := ""
		if len(cols) == 4 {
			dep = cols[3]
		}
		t, err := buildEdgeDiffTarget(cols[0], cols[1], cols[2], dep)
		if err != nil {
			errs = append(errs, fmt.Sprintf("csv[%d](%q): %v", idx, strings.TrimSpace(cols[0]), err))
			continue
		}
		parsed = append(parsed, t)
	}
	return parsed, errs
}

func buildEdgeDiffTarget(name, extURL, internalSpec, deployRef string) (edgeDiffTarget, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return edgeDiffTarget{}, errors.New("empty target name")
	}
	u, err := httpx.ValidateHTTPURL(extURL, httpx.WithHTTPSOnly(), httpx.WithRejectPrivateIPs())
	if err != nil {
		return edgeDiffTarget{}, fmt.Errorf("externalURL rejected: %w", err)
	}
	internalURL, err := parseInternalSvcTarget(internalSpec)
	if err != nil {
		return edgeDiffTarget{}, fmt.Errorf("internal service rejected: %w", err)
	}
	var depNS, depName string
	if d := strings.TrimSpace(deployRef); d != "" {
		ns, n, ok := strings.Cut(d, "/")
		ns, n = strings.TrimSpace(ns), strings.TrimSpace(n)
		if !ok || ns == "" || n == "" {
			return edgeDiffTarget{}, fmt.Errorf("invalid deployment ref %q (want ns/name)", deployRef)
		}
		depNS, depName = ns, n
	}
	return edgeDiffTarget{
		name:           name,
		externalURL:    u,
		internalURL:    internalURL,
		deploymentNS:   depNS,
		deploymentName: depName,
	}, nil
}

func parseInternalSvcTarget(spec string) (string, error) {
	s := strings.TrimSpace(spec)
	if s == "" {
		return "", errors.New("empty internal service spec")
	}
	ns, rest, ok := strings.Cut(s, "/")
	ns = strings.TrimSpace(ns)
	if !ok || ns == "" || rest == "" {
		return "", fmt.Errorf("expected ns/name[:port][/path], got %q", spec)
	}
	if errs := validation.IsDNS1123Label(ns); len(errs) > 0 {
		return "", fmt.Errorf("invalid namespace %q in %q: %s", ns, spec, strings.Join(errs, "; "))
	}
	svcPort := rest
	path := "/"
	if slash := strings.IndexByte(rest, '/'); slash >= 0 {
		svcPort = rest[:slash]
		path = rest[slash:]
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
	}
	svcName, portStr, hasPort := strings.Cut(svcPort, ":")
	svcName = strings.TrimSpace(svcName)
	if svcName == "" {
		return "", fmt.Errorf("empty service name in %q", spec)
	}
	if errs := validation.IsDNS1123Label(svcName); len(errs) > 0 {
		return "", fmt.Errorf("invalid service name %q in %q: %s", svcName, spec, strings.Join(errs, "; "))
	}
	port := "80"
	if hasPort {
		portStr = strings.TrimSpace(portStr)
		p, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil || p == 0 {
			return "", fmt.Errorf("invalid port %q in %q", portStr, spec)
		}
		port = portStr
	}
	scheme := "http"
	if port == "443" {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s.%s.svc.cluster.local:%s%s", scheme, svcName, ns, port, path), nil
}
