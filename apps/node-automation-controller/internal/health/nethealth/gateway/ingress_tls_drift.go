// ingress_tls_drift.go — P2-3 live Ingress/Gateway controller TLS serving-cert
// drift audit and strictly opt-in reload-healthy controller pod eviction
// (NODE_AUTOMATION_INGRESS_TLS_DRIFT_HEAL_ENABLED=false by default):
//  1. 15m HeavyCadence, bounded poolx concurrency, max 20 hosts/sweep, 2s dial
//     timeout, injectable tlsDialFn seam for unit tests.
//  2. SSRF guardrail: NEVER dials external/public IPs, loopback, link-local,
//     or hostnames — dials ONLY internal ClusterIP / PodIP resolved from the
//     IngressClass/Gateway controller Service, setting TLS ServerName (SNI)
//     to spec.tls[].hosts[0] (or Gateway listener hostname).
//  3. Compares served leaf X.509 cert SerialNumber / NotAfter / CommonName
//     against the Kubernetes TLS Secret: detects fake_certificate and
//     serving_cert_stale (>=2 consecutive sweeps) -> emits
//     node_automation_ingress_tls_serving_drift{namespace,ingress,host,reason}
//     + IngressTLSServingDrift Warning Event.
//  4. Opt-in heal ONLY when PromQL confirms controller config reload is healthy
//     (nginx_ingress_controller_config_last_reload_successful == 1) and drift
//     persisted >=2 sweeps -> PDB-safe EvictPodV of 1 controller pod (1h
//     cooldown, max 1/sweep, dry-run & maintenance mutex respected).
package gateway

import (
	"cmp"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/poolx"
)

const (
	ingressTLSDriftInterval     = 15 * time.Minute
	ingressTLSProbeTimeout      = 2 * time.Second
	ingressTLSProbeWorkers      = 4
	ingressTLSProbeMaxHosts     = 20
	ingressTLSDriftConfirmScans = 2
	ingressTLSDriftHealCooldown = time.Hour

	ingressTLSReasonFakeCert         = "fake_certificate"
	ingressTLSReasonServingCertStale = "serving_cert_stale"
	ingressEventTLSServingDrift      = "IngressTLSServingDrift"

	ingressNginxReloadSuccessQuery = `nginx_ingress_controller_config_last_reload_successful`
)

type ingressTLSDialFunc func(ctx context.Context, addr, serverName string) (*x509.Certificate, error)

type ingressTLSProbeTarget struct {
	kind           string
	ns             string
	name           string
	uid            types.UID
	apiVersion     string
	host           string
	dialAddr       string
	secretNS       string
	secretName     string
	secretCert     *x509.Certificate
	className      string
	controllerName string
	controllerPods []*corev1.Pod
	servedCert     *x509.Certificate
	probeErr       error
}

type ingressTLSDriftFinding struct {
	kind       string
	ns         string
	name       string
	uid        types.UID
	apiVersion string
	host       string
	reason     string
	note       string
}

func (f ingressTLSDriftFinding) key() string {
	return f.ns + "/" + f.name + "/" + f.host + "/" + f.reason
}

func (p *ingressHealthGuardCheck) listOptionalGateways(
	ctx context.Context,
	log logr.Logger,
	tlsDriftRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
	ingCount int,
) (items []unstructured.Unstructured, available, blocked bool) {
	if p.Dyn == nil {
		return nil, false, false
	}
	gwKeys := p.gatewayFindingKeys()
	return p.ListOptionalCRD(ctx, log, k8smeta.GVRGateway, probefw.OptionalCRDOpts{
		Kind:       "Gateway",
		Rep:        tlsDriftRep,
		SummaryRep: summaryRep,
		Ledger:     &p.tlsDriftEmitted,
		CarryPred: func(key string, _ []string) bool {
			if len(p.lastTLSDriftFindings) > 0 {
				return gwKeys[key]
			}
			return ingCount == 0
		},
	})
}

func (p *ingressHealthGuardCheck) gatewayFindingKeys() map[string]bool {
	var keys map[string]bool
	for _, f := range p.lastTLSDriftFindings {
		if f.kind != "Gateway" {
			continue
		}
		if keys == nil {
			keys = map[string]bool{}
		}
		keys[f.key()] = true
	}
	return keys
}

func (p *ingressHealthGuardCheck) pruneIngressTLSDriftState() {
	p.tlsDriftStreak.Prune(func(k string) bool {
		return strings.HasPrefix(k, "Gateway/")
	})
	var kept []ingressTLSDriftFinding
	for _, f := range p.lastTLSDriftFindings {
		if f.kind == "Gateway" {
			kept = append(kept, f)
		}
	}
	p.lastTLSDriftFindings = kept
}

func (p *ingressHealthGuardCheck) settleTLSDriftState(
	now time.Time,
	gwBlocked, gwHadErr bool,
	findings []ingressTLSDriftFinding,
	seenStreaks map[string]bool,
) {
	hasPreservedGW := false
	if gwBlocked {
		for _, f := range p.lastTLSDriftFindings {
			if f.kind == "Gateway" {
				findings = append(findings, f)
				hasPreservedGW = true
			}
		}
	}
	p.tlsDriftStreak.Prune(func(k string) bool {
		if seenStreaks[k] {
			return true
		}
		if gwBlocked && strings.HasPrefix(k, "Gateway/") {
			hasPreservedGW = true
			return true
		}
		return false
	})
	p.lastTLSDriftFindings = findings
	if !gwBlocked || (!p.sawGateways && !gwHadErr && !hasPreservedGW) {
		p.tlsDriftCadence.Record(now, probefw.Result{Pass: len(findings) == 0})
	}
}

func (p *ingressHealthGuardCheck) auditLiveTLSServingDrift(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	ings []networkingv1.Ingress,
	gws []unstructured.Unstructured,
	gwAvail bool,
	gwBlocked bool,
	gwHadErr bool,
	svcs []corev1.Service,
	svcErr error,
	seenSecrets map[types.NamespacedName]bool,
	secretVerdicts map[types.NamespacedName]ingressSecretVerdict,
	tlsDriftRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
	em *k8sevents.EventEmitter,
) {
	due, _ := p.tlsDriftCadence.DueIn(ctx, now)
	if !due {
		for _, f := range p.lastTLSDriftFindings {
			tlsDriftRep.Emit(ingressTLSServingDriftGauge, f.key(),
				[]string{f.ns, f.name, f.host, f.reason},
				fmt.Sprintf("%s/%s host=%s (%s)", f.ns, f.name, f.host, f.reason))
			summaryRep.Find(fmt.Sprintf("%s/%s host=%s (%s)", f.ns, f.name, f.host, f.reason))
		}
		return
	}

	if svcErr != nil {
		if apierrors.IsForbidden(svcErr) {
			tlsDriftRep.CarryLedgerTo(&p.tlsDriftEmitted, "service list forbidden (403)", summaryRep, nil)
		} else {
			tlsDriftRep.CarryLedgerTo(&p.tlsDriftEmitted, "service list error", summaryRep, nil)
		}
		return
	}

	pods, podsErr := p.AllPods(ctx)
	if podsErr != nil {
		if apierrors.IsForbidden(podsErr) {
			log.V(1).Info("pod list skipped for live TLS drift audit (403)", "error", podsErr)
			pods = nil
		} else {
			summaryRep.InfraErr(fmt.Errorf("list pods for ingress tls drift: %w", podsErr))
			tlsDriftRep.CarryLedgerTo(&p.tlsDriftEmitted, "pod list error", summaryRep, nil)
			return
		}
	}

	var targets []ingressTLSProbeTarget
	if len(ings) > 0 {
		targets = append(targets, p.buildIngressTLSProbeTargets(ctx, log, now, ings, svcs, pods, seenSecrets, secretVerdicts)...)
	}
	if gwAvail && len(gws) > 0 {
		gwSeen := map[types.NamespacedName]bool{}
		targets = append(targets, p.buildGatewayTLSProbeTargets(ctx, log, now, gws, svcs, pods, gwSeen, secretVerdicts)...)
		for nn := range gwSeen {
			seenSecrets[nn] = true
		}
		p.lastGWSecrets = gwSeen
	} else if !gwBlocked {
		p.lastGWSecrets = nil
	}

	slices.SortFunc(targets, func(a, b ingressTLSProbeTarget) int {
		if d := cmp.Compare(a.kind, b.kind); d != 0 {
			return d
		}
		if d := cmp.Compare(a.ns, b.ns); d != 0 {
			return d
		}
		if d := cmp.Compare(a.name, b.name); d != 0 {
			return d
		}
		return cmp.Compare(a.host, b.host)
	})
	if len(targets) > ingressTLSProbeMaxHosts {
		targets = targets[:ingressTLSProbeMaxHosts]
	}

	if len(targets) == 0 {
		p.settleTLSDriftState(now, gwBlocked, gwHadErr, nil, nil)
		return
	}

	dialFn := p.tlsDialFn
	if dialFn == nil {
		dialFn = defaultIngressTLSDial
	}
	ptrs := make([]*ingressTLSProbeTarget, len(targets))
	for i := range targets {
		ptrs[i] = &targets[i]
	}
	outcomes := poolx.RunBounded(ctx, ingressTLSProbeWorkers, ptrs, func(wctx context.Context, t *ingressTLSProbeTarget) error {
		t.servedCert, t.probeErr = dialFn(wctx, t.dialAddr, t.host)
		return nil
	})
	for i, perr := range outcomes {
		var pe *poolx.PanicError
		if errors.As(perr, &pe) {
			t := &targets[i]
			t.probeErr = fmt.Errorf("ingress tls probe panic: %v", pe.Value)
			log.Error(t.probeErr, "ingress live TLS probe panicked", "ingress", t.ns+"/"+t.name, "host", t.host)
		}
	}
	if ctx.Err() != nil {
		tlsDriftRep.CarryLedgerTo(&p.tlsDriftEmitted, "ingress TLS probe canceled", summaryRep, nil)
		return
	}

	var findings []ingressTLSDriftFinding
	var healTargets []*ingressTLSProbeTarget
	seenStreaks := map[string]bool{}
	for i := range targets {
		t := &targets[i]
		if t.probeErr != nil || t.servedCert == nil || t.secretCert == nil {
			continue
		}
		reason := classifyServedCertDrift(t.servedCert, t.secretCert, t.host, now)
		if reason == "" {
			continue
		}
		streakKey := t.kind + "/" + t.ns + "/" + t.name + "/" + t.host + "/" + reason
		var streak int
		if !seenStreaks[streakKey] {
			seenStreaks[streakKey] = true
			streak = p.tlsDriftStreak.Hit(streakKey)
		} else {
			streak = p.tlsDriftStreak.Count(streakKey)
		}
		if reason == ingressTLSReasonServingCertStale && streak < ingressTLSDriftConfirmScans {
			continue
		}
		if streak >= ingressTLSDriftConfirmScans {
			healTargets = append(healTargets, t)
		}

		servedSerial := "none"
		if t.servedCert.SerialNumber != nil {
			servedSerial = t.servedCert.SerialNumber.Text(16)
		}
		secretSerial := "none"
		if t.secretCert.SerialNumber != nil {
			secretSerial = t.secretCert.SerialNumber.Text(16)
		}
		note := fmt.Sprintf(
			"%s %s/%s host %q serves TLS cert CN=%q serial=%s (expires %s) while Secret %s/%s holds serial=%s (expires %s) [%s]",
			t.kind, t.ns, t.name, t.host, t.servedCert.Subject.CommonName, servedSerial,
			t.servedCert.NotAfter.UTC().Format(time.RFC3339),
			t.secretNS, t.secretName, secretSerial, t.secretCert.NotAfter.UTC().Format(time.RFC3339), reason)

		f := ingressTLSDriftFinding{
			kind:       t.kind,
			ns:         t.ns,
			name:       t.name,
			uid:        t.uid,
			apiVersion: t.apiVersion,
			host:       t.host,
			reason:     reason,
			note:       note,
		}
		findings = append(findings, f)
		tlsDriftRep.Emit(ingressTLSServingDriftGauge, f.key(),
			[]string{f.ns, f.name, f.host, f.reason},
			fmt.Sprintf("%s/%s host=%s (%s)", f.ns, f.name, f.host, f.reason))
		summaryRep.Find(fmt.Sprintf("%s/%s host=%s (%s)", f.ns, f.name, f.host, f.reason))
		em.Emit(ctx, "ingress-tls-drift/"+f.key(), k8sevents.WarningEvent{
			Name:      k8sevents.TruncatedEventName("ingress-tls-drift."+f.name+"."+f.host, f.key(), now),
			Namespace: f.ns,
			Regarding: corev1.ObjectReference{
				APIVersion: f.apiVersion,
				Kind:       f.kind,
				Namespace:  f.ns,
				Name:       f.name,
				UID:        f.uid,
			},
			Reason:            ingressEventTLSServingDrift,
			Note:              note,
			ReportingInstance: cmp.Or(p.Name, CheckNameIngressHealthGuard),
			Now:               now,
		})
	}

	p.settleTLSDriftState(now, gwBlocked, gwHadErr, findings, seenStreaks)

	if p.tlsDriftHealEnabled && len(healTargets) > 0 {
		p.maybeHealIngressTLSDrift(ctx, log, now, pods, healTargets)
	}
}

func classifyServedCertDrift(served, secret *x509.Certificate, host string, now time.Time) string {
	if served == nil || secret == nil {
		return ""
	}
	if served.SerialNumber != nil && secret.SerialNumber != nil &&
		served.SerialNumber.Cmp(secret.SerialNumber) == 0 &&
		served.NotAfter.Equal(secret.NotAfter) {
		return ""
	}
	cnLower := strings.ToLower(strings.TrimSpace(served.Subject.CommonName))
	if strings.Contains(cnLower, "fake certificate") {
		return ingressTLSReasonFakeCert
	}
	if served.Issuer.String() == served.Subject.String() &&
		host != "" && served.VerifyHostname(host) != nil && secret.VerifyHostname(host) == nil {
		return ingressTLSReasonFakeCert
	}
	if !now.Before(served.NotAfter) ||
		secret.NotAfter.After(served.NotAfter) ||
		(secret.NotBefore.After(served.NotBefore) &&
			(served.SerialNumber == nil || secret.SerialNumber == nil || served.SerialNumber.Cmp(secret.SerialNumber) != 0)) {
		return ingressTLSReasonServingCertStale
	}
	return ""
}
