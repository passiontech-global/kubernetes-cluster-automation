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

	ingressTLSCertExpiringWindow = 14 * 24 * time.Hour
	ingressConfigReloadMinAge    = 5 * time.Minute
	ingressEventCooldown         = 30 * time.Minute
	ingressMaxEventsSweep        = 20

	ingressReasonTLSInvalid         = "tls_invalid"
	ingressReasonBackendUnhealthy   = "backend_unhealthy"
	ingressReasonConfigReloadFailed = "config_reload_failed"

	ingressEventTLSInvalid         = "IngressTLSInvalid"
	ingressEventBackendUnhealthy   = "IngressBackendUnhealthy"
	ingressEventConfigReloadFailed = "IngressConfigReloadFailed"

	ingressNginxReloadFailQuery = `nginx_ingress_controller_config_last_reload_successful == 0`
)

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
	uid             types.UID
	resourceVersion string
	valid           bool
	hasExpiry       bool
	notAfter        time.Time
	leafCert        *x509.Certificate
	detail          string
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

	emitted              state.GaugeLedger[string]
	tlsDriftEmitted      state.GaugeLedger[string]
	reloadSince          state.FirstSeenLedger
	tlsDriftStreak       state.StreakLedger
	eventCooldown        state.CooldownSet
	tlsHealCooldown      state.CooldownSet
	secretCache          map[types.NamespacedName]ingressSecretVerdict
	tlsDriftCadence      probefw.HeavyCadence
	lastTLSDriftFindings []ingressTLSDriftFinding
	sawGateways          bool
}

// NewIngressHealthGuardCheck builds the presence-gated ingress-health-guard check,
// resolving NODE_AUTOMATION_INGRESS_TLS_DRIFT_HEAL_ENABLED (default false) once
// at construction.
func NewIngressHealthGuardCheck(d *probefw.Deps) probefw.Check {
	return &ingressHealthGuardCheck{
		Deps:                d,
		tlsDriftHealEnabled: envx.Gate(EnvIngressTLSDriftHealEnabled, false),
		tlsDriftCadence: probefw.HeavyCadence{
			Interval:   ingressTLSDriftInterval,
			StaggerKey: CheckNameIngressHealthGuard + "-tls-drift",
		},
	}
}

func (p *ingressHealthGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := p.Now()
	p.eventCooldown.PruneExpired(now, ingressEventCooldown)
	p.tlsHealCooldown.PruneExpired(now, ingressTLSDriftHealCooldown)

	var rep, tlsDriftRep probefw.SweepReport
	ings, err := p.AllIngresses(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) || kube.IsCRDAbsent(err) {
			rep.CarryLedger(&p.emitted, "ingress list skipped")
			tlsDriftRep.CarryLedgerTo(&p.tlsDriftEmitted, "ingress list skipped", &rep, nil)
			tlsDriftRep.Close(&p.tlsDriftEmitted, ingressTLSServingDriftGauge.DeleteLabelValues)
			return rep.Result(&p.emitted, ingressUnhealthyGauge.DeleteLabelValues,
				"ingress unhealthy: ", ", ")
		}
		rep.CarryLedger(&p.emitted, "ingress list error")
		tlsDriftRep.CarryLedgerTo(&p.tlsDriftEmitted, "ingress list error", &rep, nil)
		tlsDriftRep.Close(&p.tlsDriftEmitted, ingressTLSServingDriftGauge.DeleteLabelValues)
		rep.InfraErr(fmt.Errorf("list ingresses: %w", err))
		return rep.Result(&p.emitted, ingressUnhealthyGauge.DeleteLabelValues,
			"ingress unhealthy: ", ", ")
	}

	hadErrBeforeGW := rep.Err() != nil
	gws, gwAvail, gwBlocked := p.listOptionalGateways(ctx, log, &tlsDriftRep, &rep, len(ings))
	gwHadErr := gwBlocked && !hadErrBeforeGW && rep.Err() != nil
	if !gwBlocked {
		p.sawGateways = gwAvail && len(gws) > 0
	}
	if len(ings) == 0 && (!gwAvail || len(gws) == 0) {
		p.reloadSince.Prune(func(string) bool { return false })
		if !gwBlocked {
			p.tlsDriftStreak.Prune(func(string) bool { return false })
			p.lastTLSDriftFindings = nil
			clear(p.secretCache)
		} else {
			p.pruneIngressTLSDriftState()
		}
		tlsDriftRep.Close(&p.tlsDriftEmitted, ingressTLSServingDriftGauge.DeleteLabelValues)
		return rep.Result(&p.emitted, ingressUnhealthyGauge.DeleteLabelValues,
			"ingress unhealthy: ", ", ")
	}

	em := k8sevents.NewEventEmitter(p.CS, log, &p.eventCooldown, ingressEventCooldown,
		ingressMaxEventsSweep, cmp.Or(p.Name, CheckNameIngressHealthGuard), now)

	svcs, svcErr := p.AllServices(ctx)
	if svcErr != nil {
		if !apierrors.IsForbidden(svcErr) {
			rep.InfraErr(fmt.Errorf("list services: %w", svcErr))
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
		rep.InfraErr(fmt.Errorf("list endpointslices: %w", esErr))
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

	secretVerdicts := map[types.NamespacedName]ingressSecretVerdict{}
	for i := range sortedIngs {
		ing := &sortedIngs[i]
		if ing.DeletionTimestamp != nil {
			continue
		}
		p.auditIngressTLS(ctx, now, ing, seenSecrets, secretVerdicts, &rep, em)
		p.auditIngressBackends(ctx, log, ing, svcByKey, svcErr, readyBySvc, esErr, workloadsByNS, workloadsLoaded, &rep, em)
	}

	p.auditLiveTLSServingDrift(ctx, log, now, sortedIngs, gws, gwAvail, gwBlocked, gwHadErr, svcs, svcErr, seenSecrets, secretVerdicts, &tlsDriftRep, &rep, em)

	if !gwBlocked {
		for k := range p.secretCache {
			if !seenSecrets[k] {
				delete(p.secretCache, k)
			}
		}
	}

	if len(ings) > 0 {
		p.auditNginxConfigReload(ctx, log, now, &rep, em)
	}

	tlsDriftRep.Close(&p.tlsDriftEmitted, ingressTLSServingDriftGauge.DeleteLabelValues)
	return rep.Result(&p.emitted, ingressUnhealthyGauge.DeleteLabelValues,
		"ingress unhealthy: ", ", ")
}

func (p *ingressHealthGuardCheck) auditIngressTLS(
	ctx context.Context,
	now time.Time,
	ing *networkingv1.Ingress,
	seenSecrets map[types.NamespacedName]bool,
	secretVerdicts map[types.NamespacedName]ingressSecretVerdict,
	rep *probefw.SweepReport,
	em *k8sevents.EventEmitter,
) {
	ns, name := ing.Namespace, ing.Name
	tlsKey := ns + "/" + name + "/" + ingressReasonTLSInvalid

	var tlsIssues []string
	var hadForbidden, hadTransientErr bool
	var lastErr error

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
				delete(p.secretCache, secNN)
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
		if verdict.hasExpiry {
			if !now.Before(verdict.notAfter) {
				tlsIssues = append(tlsIssues, fmt.Sprintf("TLS secret %s/%s expired at %s",
					ns, secretName, verdict.notAfter.UTC().Format(time.RFC3339)))
			} else if verdict.notAfter.Sub(now) < ingressTLSCertExpiringWindow {
				tlsIssues = append(tlsIssues, fmt.Sprintf("TLS secret %s/%s expires at %s (<14d)",
					ns, secretName, verdict.notAfter.UTC().Format(time.RFC3339)))
			}
		}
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
		if lv, ok := p.emitted.Last()[tlsKey]; ok {
			rep.Carry(tlsKey, lv)
			rep.Find(fmt.Sprintf("%s/%s (%s)", ns, name, ingressReasonTLSInvalid))
		}
	}
}

func (p *ingressHealthGuardCheck) evalIngressTLSSecret(
	key types.NamespacedName,
	sec *corev1.Secret,
) ingressSecretVerdict {
	if p.secretCache == nil {
		p.secretCache = make(map[types.NamespacedName]ingressSecretVerdict)
	}
	if sec.UID != "" && sec.ResourceVersion != "" {
		if cached, ok := p.secretCache[key]; ok &&
			cached.uid == sec.UID && cached.resourceVersion == sec.ResourceVersion {
			return cached
		}
	}

	verdict := validateTLSSecretPEM(sec)
	if sec.UID != "" && sec.ResourceVersion != "" {
		p.secretCache[key] = verdict
	}
	return verdict
}

func validateTLSSecretPEM(sec *corev1.Secret) ingressSecretVerdict {
	out := ingressSecretVerdict{
		uid:             sec.UID,
		resourceVersion: sec.ResourceVersion,
	}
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

	var earliest time.Time
	var leafCert *x509.Certificate
	hasCert := false
	rest := crtBytes
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			out.detail = fmt.Sprintf("invalid X.509 certificate in tls.crt: %v", err)
			return out
		}
		if leafCert == nil {
			leafCert = cert
		}
		if !hasCert || cert.NotAfter.Before(earliest) {
			earliest = cert.NotAfter
			hasCert = true
		}
	}
	if !hasCert {
		out.detail = "tls.crt contains no CERTIFICATE PEM block"
		return out
	}
	out.valid = true
	out.hasExpiry = true
	out.notAfter = earliest
	out.leafCert = leafCert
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
	rep *probefw.SweepReport,
	em *k8sevents.EventEmitter,
) {
	ns, name := ing.Namespace, ing.Name
	backendKey := ns + "/" + name + "/" + ingressReasonBackendUnhealthy
	if svcErr != nil || esErr != nil {
		if lv, ok := p.emitted.Last()[backendKey]; ok {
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
		for k, lv := range p.emitted.Last() {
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
