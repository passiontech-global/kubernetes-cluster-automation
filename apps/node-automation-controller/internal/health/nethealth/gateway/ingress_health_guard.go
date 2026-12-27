// ingress_health_guard.go — detect-only, presence-gated health check
// "ingress-health-guard" (P1-5): audits networking.k8s.io/v1 Ingress
// resources (clean Pass no-op when 0 Ingresses exist):
//  1. spec.tls[].secretName exists with non-empty valid tls.crt / tls.key
//     X.509 PEM (not expired and not expiring <14d), memoized per Secret
//     (UID, ResourceVersion) -> tls_invalid / IngressTLSInvalid.
//  2. Every backend.service.name exists and has >0 Ready endpoints (honoring
//     go-kube-downscaler sleep annotations / intentional replicas=0)
//     -> backend_unhealthy / IngressBackendUnhealthy.
//  3. Optional PromQL nginx_ingress_controller_config_last_reload_successful == 0
//     sustained >=5m -> config_reload_failed / IngressConfigReloadFailed.
//
// Emits GaugeLedger-managed node_automation_ingress_unhealthy{namespace,ingress,reason}
// and cooldown-deduped Warning Events. Strictly zero mutation.
package gateway

import (
	"cmp"
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameIngressHealthGuard is the registry check name for ingress-health-guard.
	CheckNameIngressHealthGuard = "ingress-health-guard"

	// EnvIngressTLSDriftHealEnabled gates opt-in controller pod eviction when
	// live TLS serving certs drift from Secrets while reload is healthy.
	EnvIngressTLSDriftHealEnabled = "NODE_AUTOMATION_INGRESS_TLS_DRIFT_HEAL_ENABLED"

	ingressTLSCertExpiringWindow    = 14 * 24 * time.Hour
	ingressTLSCertMinExpiringWindow = time.Hour
	ingressTLSCertLifetimeFraction  = 0.30
	ingressConfigReloadMinAge       = 5 * time.Minute
	ingressEventCooldown            = 30 * time.Minute
	ingressMaxEventsSweep           = 20

	ingressReasonTLSInvalid         = "tls_invalid"
	ingressReasonOCSPPostureRisk    = "ocsp_posture_risk"
	ingressReasonBackendUnhealthy   = "backend_unhealthy"
	ingressReasonConfigReloadFailed = "config_reload_failed"

	ingressEventTLSInvalid         = "IngressTLSInvalid"
	ingressEventOCSPPostureRisk    = "IngressOCSPPostureRisk"
	ingressEventBackendUnhealthy   = "IngressBackendUnhealthy"
	ingressEventConfigReloadFailed = "IngressConfigReloadFailed"

	ingressNginxReloadFailQuery = `nginx_ingress_controller_config_last_reload_successful == 0`
)

var ingressOIDTLSFeature = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 24}

var (
	ingressUnhealthyGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_ingress_unhealthy",
		Help: "1 while a networking.k8s.io/v1 Ingress has invalid/expiring TLS, zero-endpoint backend Service, or sustained nginx config reload failure.",
	}, []string{"namespace", "ingress", "reason"})

	ingressTLSServingDriftGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_ingress_tls_serving_drift",
		Help: "1 while an Ingress or Gateway live TLS listener serves a fake default certificate or a stale certificate older than its Kubernetes TLS Secret.",
	}, []string{"namespace", "ingress", "host", "reason"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(ingressUnhealthyGauge, ingressTLSServingDriftGauge)
}

type ingressSecretVerdict struct {
	valid     bool
	hasExpiry bool
	notAfter  time.Time
	leafCert  *x509.Certificate
	detail    string
}

type ingressWorkload struct {
	annotations    map[string]string
	templateLabels map[string]string
	replicas       *int32
}

type ingressHealthGuardCheck struct {
	*probefw.Deps

	tlsDriftHealEnabled bool
	tlsDialFn           ingressTLSDialFunc

	tlsDriftEmitted      state.GaugeLedger[string]
	reloadSince          state.FirstSeenLedger
	tlsDriftStreak       state.StreakLedger
	eventCooldown        state.CooldownSet
	tlsHealCooldown      state.CooldownSet
	x509Cache            probefw.X509Cache
	lastGWSecrets        map[types.NamespacedName]bool
	tlsDriftCadence      probefw.HeavyCadence
	lastTLSDriftFindings []ingressTLSDriftFinding
	sawGateways          bool
}

func loadIngressTLSDriftHealEnabled() bool {
	return envx.Gate(EnvIngressTLSDriftHealEnabled, false)
}

// NewIngressHealthGuardCheck builds the presence-gated ingress-health-guard check
// backed by probefw.NewManagedCheck, resolving
// NODE_AUTOMATION_INGRESS_TLS_DRIFT_HEAL_ENABLED (default false) once at construction.
func NewIngressHealthGuardCheck(d *probefw.Deps) probefw.Check {
	c := &ingressHealthGuardCheck{
		Deps:                d,
		tlsDriftHealEnabled: loadIngressTLSDriftHealEnabled(),
		tlsDriftCadence: probefw.HeavyCadence{
			Interval:   ingressTLSDriftInterval,
			StaggerKey: CheckNameIngressHealthGuard + "-tls-drift",
		},
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:      CheckNameIngressHealthGuard,
		Gauge:     ingressUnhealthyGauge,
		WhyPrefix: "ingress unhealthy: ",
		Run:       c.run,
	})
}

func (p *ingressHealthGuardCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	p.Deps = sc.Deps
	log := logf.FromContext(ctx)
	now := p.Now()
	p.eventCooldown.PruneExpired(now, ingressEventCooldown)
	p.tlsHealCooldown.PruneExpired(now, ingressTLSDriftHealCooldown)

	var tlsDriftRep probefw.SweepReport
	ings, err := p.AllIngresses(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) || kube.IsCRDAbsent(err) {
			tlsDriftRep.CarryLedgerTo(&p.tlsDriftEmitted, "ingress list skipped", &sc.Report, nil)
			tlsDriftRep.Close(&p.tlsDriftEmitted, ingressTLSServingDriftGauge.DeleteLabelValues)
			return sc.CarryFinish("ingress list skipped")
		}
		tlsDriftRep.CarryLedgerTo(&p.tlsDriftEmitted, "ingress list error", &sc.Report, nil)
		tlsDriftRep.Close(&p.tlsDriftEmitted, ingressTLSServingDriftGauge.DeleteLabelValues)
		return sc.CarryInfraFinish("ingress list error", fmt.Errorf("list ingresses: %w", err))
	}

	hadErrBeforeGW := sc.Report.Err() != nil
	gws, gwAvail, gwBlocked := p.listOptionalGateways(ctx, log, &tlsDriftRep, &sc.Report, len(ings))
	gwHadErr := gwBlocked && !hadErrBeforeGW && sc.Report.Err() != nil
	if !gwBlocked {
		p.sawGateways = gwAvail && len(gws) > 0
	}
	if len(ings) == 0 && (!gwAvail || len(gws) == 0) {
		p.reloadSince.Prune(func(string) bool { return false })
		if !gwBlocked {
			p.tlsDriftStreak.Prune(func(string) bool { return false })
			p.lastTLSDriftFindings = nil
			p.lastGWSecrets = nil
			p.x509Cache.Prune(func(string) bool { return false })
		} else {
			p.pruneIngressTLSDriftState()
		}
		tlsDriftRep.Close(&p.tlsDriftEmitted, ingressTLSServingDriftGauge.DeleteLabelValues)
		return sc.Finish()
	}

	em := k8sevents.NewEventEmitter(p.CS, log, &p.eventCooldown, ingressEventCooldown,
		ingressMaxEventsSweep, cmp.Or(p.Name, CheckNameIngressHealthGuard), now)

	svcs, svcErr := p.AllServices(ctx)
	if svcErr != nil {
		if !apierrors.IsForbidden(svcErr) {
			sc.Report.InfraErr(fmt.Errorf("list services: %w", svcErr))
		}
	}
	svcByKey := make(map[string]*corev1.Service, len(svcs))
	if svcErr == nil {
		for i := range svcs {
			svcByKey[svcs[i].Namespace+"/"+svcs[i].Name] = &svcs[i]
		}
	}

	slicesList, esErr := p.AllEndpointSlices(ctx)
	if esErr != nil && !apierrors.IsForbidden(esErr) {
		sc.Report.InfraErr(fmt.Errorf("list endpointslices: %w", esErr))
	}
	var readyBySvc map[string]bool
	if esErr == nil {
		readyBySvc = make(map[string]bool)
		for key, eps := range kube.ReadyEndpointsByService(slicesList) {
			if len(eps) > 0 {
				readyBySvc[key] = true
			}
		}
	}

	workloadsByNS := map[string][]ingressWorkload{}
	workloadsLoaded := map[string]bool{}
	seenSecrets := map[types.NamespacedName]bool{}

	sortedIngs := slices.Clone(ings)
	slices.SortFunc(sortedIngs, func(a, b networkingv1.Ingress) int {
		if d := cmp.Compare(a.Namespace, b.Namespace); d != 0 {
			return d
		}
		return cmp.Compare(a.Name, b.Name)
	})

	lastEmitted := sc.Last()
	secretVerdicts := map[types.NamespacedName]ingressSecretVerdict{}
	for i := range sortedIngs {
		ing := &sortedIngs[i]
		if ing.DeletionTimestamp != nil {
			continue
		}
		p.auditIngressTLS(ctx, now, ing, seenSecrets, secretVerdicts, lastEmitted, &sc.Report, em)
		p.auditIngressBackends(ctx, log, ing, svcByKey, svcErr, readyBySvc, esErr, workloadsByNS, workloadsLoaded, lastEmitted, &sc.Report, em)
	}

	p.auditLiveTLSServingDrift(ctx, log, now, sortedIngs, gws, gwAvail, gwBlocked, gwHadErr, svcs, svcErr, seenSecrets, secretVerdicts, &tlsDriftRep, &sc.Report, em)

	if !gwBlocked {
		if !gwAvail || len(gws) == 0 {
			p.lastGWSecrets = nil
		}
		p.x509Cache.Prune(func(k string) bool {
			ns, name, ok := strings.Cut(k, "/")
			if !ok {
				return false
			}
			nn := types.NamespacedName{Namespace: ns, Name: name}
			return seenSecrets[nn] || p.lastGWSecrets[nn]
		})
	}

	if len(ings) > 0 {
		p.auditNginxConfigReload(ctx, log, now, lastEmitted, &sc.Report, em)
	}

	tlsDriftRep.Close(&p.tlsDriftEmitted, ingressTLSServingDriftGauge.DeleteLabelValues)
	return sc.Finish()
}

func (p *ingressHealthGuardCheck) auditIngressTLS(
	ctx context.Context,
	now time.Time,
	ing *networkingv1.Ingress,
	seenSecrets map[types.NamespacedName]bool,
	secretVerdicts map[types.NamespacedName]ingressSecretVerdict,
	lastEmitted map[string][]string,
	rep *probefw.SweepReport,
	em *k8sevents.EventEmitter,
) {
	ns, name := ing.Namespace, ing.Name
	tlsKey := ns + "/" + name + "/" + ingressReasonTLSInvalid

	var tlsIssues []string
	var ocspIssues []string
	var hadForbidden, hadTransientErr bool
	var lastErr error
	hasLetsEncryptCert := false

	for _, tls := range ing.Spec.TLS {
		secretName := strings.TrimSpace(tls.SecretName)
		if secretName == "" {
			continue
		}
		secNN := types.NamespacedName{Namespace: ns, Name: secretName}
		seenSecrets[secNN] = true

		sec, err := p.GetSecret(ctx, ns, secretName)
		if err != nil {
			switch {
			case apierrors.IsNotFound(err):
				p.x509Cache.Prune(func(k string) bool { return k != secNN.String() })
				tlsIssues = append(tlsIssues, fmt.Sprintf("TLS secret %s/%s not found", ns, secretName))
			case apierrors.IsForbidden(err):
				hadForbidden = true
			default:
				hadTransientErr = true
				lastErr = err
			}
			continue
		}
		if sec == nil {
			tlsIssues = append(tlsIssues, fmt.Sprintf("TLS secret %s/%s not found", ns, secretName))
			continue
		}
		verdict := p.evalIngressTLSSecret(secNN, sec)
		if secretVerdicts != nil {
			secretVerdicts[secNN] = verdict
		}
		if !verdict.valid {
			tlsIssues = append(tlsIssues, fmt.Sprintf("TLS secret %s/%s invalid: %s", ns, secretName, verdict.detail))
			continue
		}
		if ingressCertHasMustStaple(verdict.leafCert) {
			ocspIssues = append(ocspIssues, fmt.Sprintf("TLS secret %s/%s carries X.509 must-staple (OID 1.3.6.1.5.5.7.1.24)", ns, secretName))
		}
		if ingressCertIssuedByLetsEncrypt(verdict.leafCert) {
			hasLetsEncryptCert = true
		}
		if verdict.hasExpiry {
			thresh := ingressTLSCertWarnThreshold(verdict.leafCert)
			if !now.Before(verdict.notAfter) {
				tlsIssues = append(tlsIssues, fmt.Sprintf("TLS secret %s/%s expired at %s",
					ns, secretName, verdict.notAfter.UTC().Format(time.RFC3339)))
			} else if verdict.notAfter.Sub(now) < thresh {
				tlsIssues = append(tlsIssues, fmt.Sprintf("TLS secret %s/%s expires at %s (<%s)",
					ns, secretName, verdict.notAfter.UTC().Format(time.RFC3339), thresh.Truncate(time.Minute)))
			}
		}
	}

	if ingressHasOCSPAnnotation(ing) && (hasLetsEncryptCert || ingressTargetsACME(ing)) {
		ocspIssues = append(ocspIssues, "Ingress enables ssl-stapling/ocsp annotations while targeting an ACME/Let's Encrypt issuer")
	}
	if len(ocspIssues) > 0 {
		ocspKey := ns + "/" + name + "/" + ingressReasonOCSPPostureRisk
		detail := strings.Join(ocspIssues, "; ")
		rep.Emit(ingressUnhealthyGauge, ocspKey, []string{ns, name, ingressReasonOCSPPostureRisk},
			fmt.Sprintf("%s/%s (%s: %s)", ns, name, ingressReasonOCSPPostureRisk, detail))
		em.Emit(ctx, "ingress-ocsp/"+ns+"/"+name, k8sevents.WarningEvent{
			Name:      k8sevents.TruncatedEventName("ingress-ocsp."+name, ocspKey, now),
			Namespace: ns,
			Regarding: corev1.ObjectReference{
				APIVersion: "networking.k8s.io/v1",
				Kind:       "Ingress",
				Namespace:  ns,
				Name:       name,
				UID:        ing.UID,
			},
			Reason:            ingressEventOCSPPostureRisk,
			Note:              fmt.Sprintf("Ingress %s/%s OCSP/must-staple posture risk: %s", ns, name, detail),
			ReportingInstance: cmp.Or(p.Name, CheckNameIngressHealthGuard),
			Now:               now,
		})
	}

	if len(tlsIssues) > 0 {
		detail := strings.Join(tlsIssues, "; ")
		rep.Emit(ingressUnhealthyGauge, tlsKey, []string{ns, name, ingressReasonTLSInvalid},
			fmt.Sprintf("%s/%s (%s: %s)", ns, name, ingressReasonTLSInvalid, detail))
		em.Emit(ctx, "ingress-tls/"+ns+"/"+name, k8sevents.WarningEvent{
			Name:      k8sevents.TruncatedEventName("ingress-tls."+name, tlsKey, now),
			Namespace: ns,
			Regarding: corev1.ObjectReference{
				APIVersion: "networking.k8s.io/v1",
				Kind:       "Ingress",
				Namespace:  ns,
				Name:       name,
				UID:        ing.UID,
			},
			Reason:            ingressEventTLSInvalid,
			Note:              fmt.Sprintf("Ingress %s/%s TLS check failed: %s", ns, name, detail),
			ReportingInstance: cmp.Or(p.Name, CheckNameIngressHealthGuard),
			Now:               now,
		})
		return
	}
	if hadTransientErr || hadForbidden {
		if hadTransientErr {
			rep.InfraErr(fmt.Errorf("get TLS secret for ingress %s/%s: %w", ns, name, lastErr))
		}
		if lv, ok := lastEmitted[tlsKey]; ok {
			rep.Carry(tlsKey, lv)
			rep.Find(fmt.Sprintf("%s/%s (%s)", ns, name, ingressReasonTLSInvalid))
		}
	}
}

func (p *ingressHealthGuardCheck) evalIngressTLSSecret(
	key types.NamespacedName,
	sec *corev1.Secret,
) ingressSecretVerdict {
	var out ingressSecretVerdict
	crtBytes := sec.Data["tls.crt"]
	keyBytes := sec.Data["tls.key"]
	if len(crtBytes) == 0 {
		out.detail = "missing or empty tls.crt"
		return out
	}
	if len(keyBytes) == 0 {
		out.detail = "missing or empty tls.key"
		return out
	}
	keyBlock, _ := pem.Decode(keyBytes)
	if keyBlock == nil {
		out.detail = "tls.key is not valid PEM"
		return out
	}

	info := p.x509Cache.GetOrParse(key.String(), sec, crtBytes)
	if len(info.ParseErrors) > 0 {
		out.detail = fmt.Sprintf("invalid X.509 certificate in tls.crt: %v", info.ParseErrors[0])
		return out
	}
	if !info.HasCert {
		out.detail = "tls.crt contains no CERTIFICATE PEM block"
		return out
	}
	out.valid = true
	out.hasExpiry = true
	out.notAfter = info.EarliestNotAfter
	out.leafCert = info.Leaf
	return out
}

func (p *ingressHealthGuardCheck) auditIngressBackends(
	ctx context.Context,
	log logr.Logger,
	ing *networkingv1.Ingress,
	svcByKey map[string]*corev1.Service,
	svcErr error,
	readyBySvc map[string]bool,
	esErr error,
	workloadsByNS map[string][]ingressWorkload,
	workloadsLoaded map[string]bool,
	lastEmitted map[string][]string,
	rep *probefw.SweepReport,
	em *k8sevents.EventEmitter,
) {
	ns, name := ing.Namespace, ing.Name
	backendKey := ns + "/" + name + "/" + ingressReasonBackendUnhealthy
	if svcErr != nil || esErr != nil {
		if lv, ok := lastEmitted[backendKey]; ok {
			rep.Carry(backendKey, lv)
			rep.Find(fmt.Sprintf("%s/%s (%s)", ns, name, ingressReasonBackendUnhealthy))
		}
		return
	}

	svcNames := collectIngressServiceNames(ing)
	if len(svcNames) == 0 {
		return
	}

	var badBackends []string
	for _, svcName := range svcNames {
		fullSvcKey := ns + "/" + svcName
		svc := svcByKey[fullSvcKey]
		if svc == nil {
			badBackends = append(badBackends, fmt.Sprintf("Service %s missing", fullSvcKey))
			continue
		}
		if svc.Spec.Type == corev1.ServiceTypeExternalName {
			continue
		}
		if readyBySvc[fullSvcKey] {
			continue
		}
		if p.ingressBackendDownscaled(ctx, log, ing, svc, workloadsByNS, workloadsLoaded, rep) {
			continue
		}
		badBackends = append(badBackends, fmt.Sprintf("Service %s has 0 Ready endpoints", fullSvcKey))
	}

	if len(badBackends) == 0 {
		return
	}
	detail := strings.Join(badBackends, "; ")
	rep.Emit(ingressUnhealthyGauge, backendKey, []string{ns, name, ingressReasonBackendUnhealthy},
		fmt.Sprintf("%s/%s (%s: %s)", ns, name, ingressReasonBackendUnhealthy, detail))
	em.Emit(ctx, "ingress-backend/"+ns+"/"+name, k8sevents.WarningEvent{
		Name:      k8sevents.TruncatedEventName("ingress-backend."+name, backendKey, em.Now),
		Namespace: ns,
		Regarding: corev1.ObjectReference{
			APIVersion: "networking.k8s.io/v1",
			Kind:       "Ingress",
			Namespace:  ns,
			Name:       name,
			UID:        ing.UID,
		},
		Reason:            ingressEventBackendUnhealthy,
		Note:              fmt.Sprintf("Ingress %s/%s unhealthy backend(s): %s", ns, name, detail),
		ReportingInstance: cmp.Or(p.Name, CheckNameIngressHealthGuard),
		Now:               em.Now,
	})
}

func collectIngressServiceNames(ing *networkingv1.Ingress) []string {
	seen := map[string]bool{}
	var out []string
	add := func(b *networkingv1.IngressBackend) {
		if b == nil || b.Service == nil {
			return
		}
		n := strings.TrimSpace(b.Service.Name)
		if n == "" || seen[n] {
			return
		}
		seen[n] = true
		out = append(out, n)
	}
	add(ing.Spec.DefaultBackend)
	for i := range ing.Spec.Rules {
		r := &ing.Spec.Rules[i]
		if r.HTTP == nil {
			continue
		}
		for j := range r.HTTP.Paths {
			add(&r.HTTP.Paths[j].Backend)
		}
	}
	slices.Sort(out)
	return out
}

func (p *ingressHealthGuardCheck) ingressBackendDownscaled(
	ctx context.Context,
	log logr.Logger,
	ing *networkingv1.Ingress,
	svc *corev1.Service,
	workloadsByNS map[string][]ingressWorkload,
	workloadsLoaded map[string]bool,
	rep *probefw.SweepReport,
) bool {
	var zero int32
	if kube.IsIntentionallyDownscaled(kube.EffectiveAnnos(ctx, ing), &zero) ||
		kube.IsIntentionallyDownscaled(kube.EffectiveAnnos(ctx, svc), &zero) {
		return true
	}
	if len(svc.Spec.Selector) == 0 {
		return false
	}
	p.loadIngressNamespaceWorkloads(ctx, log, svc.Namespace, workloadsByNS, workloadsLoaded, rep)
	sel := labels.SelectorFromSet(svc.Spec.Selector)
	matched := false
	for _, w := range workloadsByNS[svc.Namespace] {
		if !sel.Matches(labels.Set(w.templateLabels)) {
			continue
		}
		matched = true
		if kube.IsIntentionallyDownscaled(w.annotations, w.replicas) {
			continue
		}
		if w.replicas == nil || *w.replicas != 0 {
			return false
		}
	}
	return matched
}

func (p *ingressHealthGuardCheck) loadIngressNamespaceWorkloads(
	ctx context.Context,
	log logr.Logger,
	ns string,
	workloadsByNS map[string][]ingressWorkload,
	workloadsLoaded map[string]bool,
	rep *probefw.SweepReport,
) {
	if workloadsLoaded[ns] || workloadsLoaded["*"] {
		return
	}
	workloadsLoaded["*"] = true

	if deps, err := p.AllDeployments(ctx); err != nil {
		log.Info("WARN: ingress-health-guard deployment list failed", "error", err)
	} else {
		for i := range deps {
			d := &deps[i]
			if workloadsLoaded[d.Namespace] {
				continue
			}
			workloadsByNS[d.Namespace] = append(workloadsByNS[d.Namespace], ingressWorkload{
				annotations:    kube.EffectiveAnnos(ctx, d),
				templateLabels: d.Spec.Template.Labels,
				replicas:       d.Spec.Replicas,
			})
		}
	}

	if stss, err := p.AllStatefulSets(ctx); err != nil {
		log.Info("WARN: ingress-health-guard statefulset list failed", "error", err)
	} else {
		for i := range stss {
			s := &stss[i]
			if workloadsLoaded[s.Namespace] {
				continue
			}
			workloadsByNS[s.Namespace] = append(workloadsByNS[s.Namespace], ingressWorkload{
				annotations:    kube.EffectiveAnnos(ctx, s),
				templateLabels: s.Spec.Template.Labels,
				replicas:       s.Spec.Replicas,
			})
		}
	}

	if p.Dyn == nil {
		return
	}
	if ros, roAvail, roBlocked := p.ListOptionalCRD(ctx, log, k8smeta.GVRArgoRollout, probefw.OptionalCRDOpts{
		Kind:       "Rollout",
		SummaryRep: rep,
	}); roAvail && !roBlocked {
		for i := range ros {
			r := &ros[i]
			rns := r.GetNamespace()
			if workloadsLoaded[rns] {
				continue
			}
			tl, _ := k8smeta.NestedStringMap(r.Object, "spec", "template", "metadata", "labels")
			var replicas *int32
			if reps, found := k8smeta.NestedInt64(r.Object, "spec", "replicas"); found {
				v := int32(reps)
				replicas = &v
			}
			workloadsByNS[rns] = append(workloadsByNS[rns], ingressWorkload{
				annotations:    kube.EffectiveAnnos(ctx, r),
				templateLabels: tl,
				replicas:       replicas,
			})
		}
	}
}

func (p *ingressHealthGuardCheck) auditNginxConfigReload(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	lastEmitted map[string][]string,
	rep *probefw.SweepReport,
	em *k8sevents.EventEmitter,
) {
	sw := probefw.PromSweep(ctx, p.Deps, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{{
			Name:     "nginx_config_reload",
			Query:    ingressNginxReloadFailQuery,
			Optional: true,
		}},
		Limit: 1,
	})
	carryReload := func() {
		for k, lv := range lastEmitted {
			if len(lv) == 3 && lv[2] == ingressReasonConfigReloadFailed {
				rep.Carry(k, lv)
				rep.Find(k)
			}
		}
	}
	if sw.Skipped() {
		if sw.CircuitOpen && sw.Err != nil {
			rep.InfraErr(sw.Err)
		}
		carryReload()
		return
	}
	q := sw.At(0)
	if q.Err != nil {
		carryReload()
		return
	}

	liveReload := map[string]bool{}
	for _, s := range q.Samples {
		ns := cmp.Or(s.Namespace(), s.Metric["exported_namespace"], "ingress-nginx")
		ingName := cmp.Or(s.Metric["ingress"], s.Pod(), s.Metric["controller_class"], "nginx-ingress-controller")
		fsKey := "reload/" + ns + "/" + ingName
		liveReload[fsKey] = true
		if !probefw.Persisted(&p.reloadSince, fsKey, now, ingressConfigReloadMinAge, log) {
			continue
		}
		gaugeKey := ns + "/" + ingName + "/" + ingressReasonConfigReloadFailed
		rep.Emit(ingressUnhealthyGauge, gaugeKey, []string{ns, ingName, ingressReasonConfigReloadFailed},
			fmt.Sprintf("%s/%s (%s >=%s)", ns, ingName, ingressReasonConfigReloadFailed, ingressConfigReloadMinAge))
		em.Emit(ctx, "ingress-reload/"+ns+"/"+ingName, k8sevents.WarningEvent{
			Name:      k8sevents.TruncatedEventName("ingress-reload."+ingName, gaugeKey, now),
			Namespace: ns,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Pod",
				Namespace:  ns,
				Name:       ingName,
			},
			Reason: ingressEventConfigReloadFailed,
			Note: fmt.Sprintf("ingress-nginx controller %s/%s config reload failed (nginx_ingress_controller_config_last_reload_successful==0 >=%s)",
				ns, ingName, ingressConfigReloadMinAge),
			ReportingInstance: cmp.Or(p.Name, CheckNameIngressHealthGuard),
			Now:               now,
		})
	}
	p.reloadSince.Prune(func(k string) bool { return liveReload[k] })
}

// ingressTLSCertWarnThreshold returns min(14d, max(1h, 0.30 * (NotAfter - NotBefore)))
// when leaf carries valid validity bounds, falling back to 14d otherwise.
func ingressTLSCertWarnThreshold(leaf *x509.Certificate) time.Duration {
	if leaf == nil || leaf.NotBefore.IsZero() || !leaf.NotAfter.After(leaf.NotBefore) {
		return ingressTLSCertExpiringWindow
	}
	lifetime := leaf.NotAfter.Sub(leaf.NotBefore)
	thresh := time.Duration(float64(lifetime) * ingressTLSCertLifetimeFraction)
	if thresh < ingressTLSCertMinExpiringWindow {
		return ingressTLSCertMinExpiringWindow
	}
	if thresh > ingressTLSCertExpiringWindow {
		return ingressTLSCertExpiringWindow
	}
	return thresh
}

func ingressCertHasMustStaple(leaf *x509.Certificate) bool {
	if leaf == nil {
		return false
	}
	for _, ext := range leaf.Extensions {
		if !ext.Id.Equal(ingressOIDTLSFeature) {
			continue
		}
		var features []int
		if _, err := asn1.Unmarshal(ext.Value, &features); err != nil {
			return true
		}
		for _, f := range features {
			if f == 5 || f == 17 {
				return true
			}
		}
	}
	return false
}

func ingressCertIssuedByLetsEncrypt(leaf *x509.Certificate) bool {
	if leaf == nil {
		return false
	}
	if strings.Contains(strings.ToLower(leaf.Issuer.CommonName), "let's encrypt") {
		return true
	}
	for _, org := range leaf.Issuer.Organization {
		if strings.Contains(strings.ToLower(org), "let's encrypt") {
			return true
		}
	}
	return false
}

func ingressHasOCSPAnnotation(ing *networkingv1.Ingress) bool {
	for k, v := range ing.Annotations {
		lk := strings.ToLower(k)
		lv := strings.ToLower(strings.TrimSpace(v))
		isStapling := strings.Contains(lk, "ssl-stapling") ||
			strings.Contains(lk, "ssl_stapling") ||
			strings.Contains(lk, "ocsp-stapling") ||
			strings.Contains(lk, "ocsp_stapling") ||
			strings.Contains(lk, "must-staple") ||
			strings.Contains(lk, "must_staple") ||
			strings.Contains(lk, "ocsp-verify") ||
			strings.Contains(lk, "ocsp_verify")
		if isStapling {
			switch lv {
			case "", "false", "0", "off", "no", "disabled":
			default:
				return true
			}
		}
		if strings.Contains(lk, "snippet") &&
			(strings.Contains(lv, "ssl_stapling on") || strings.Contains(lv, "ssl_stapling_verify on")) {
			return true
		}
	}
	return false
}

func ingressTargetsACME(ing *networkingv1.Ingress) bool {
	if strings.EqualFold(strings.TrimSpace(ing.Annotations["kubernetes.io/tls-acme"]), "true") {
		return true
	}
	for _, k := range []string{"cert-manager.io/cluster-issuer", "cert-manager.io/issuer"} {
		l := strings.ToLower(strings.TrimSpace(ing.Annotations[k]))
		if strings.Contains(l, "letsencrypt") || strings.Contains(l, "lets-encrypt") || strings.Contains(l, "acme") {
			return true
		}
	}
	return false
}
