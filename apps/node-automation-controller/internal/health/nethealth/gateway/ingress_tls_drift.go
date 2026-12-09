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
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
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

var cgnatIPRange = netip.MustParsePrefix("100.64.0.0/10")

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

// isInternalDialIP enforces the SSRF guardrail: permits only RFC1918/RFC4193
// private IPs and RFC6598 CGNAT Pod/ClusterIP ranges while rejecting public
// internet IPs, loopback, link-local/IMDS (169.254.0.0/16), multicast, and
// unspecified addresses.
func isInternalDialIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.IsLoopback() || ip.IsMulticast() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return false
	}
	return ip.IsPrivate() || cgnatIPRange.Contains(ip)
}

func defaultIngressTLSDial(ctx context.Context, addr, serverName string) (*x509.Certificate, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid dial address %q: %w", addr, err)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !isInternalDialIP(ip) {
		return nil, fmt.Errorf("ssrf guardrail: refusing non-internal dial address %q", addr)
	}
	pctx, cancel := context.WithTimeout(ctx, ingressTLSProbeTimeout)
	defer cancel()
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: ingressTLSProbeTimeout},
		Config: &tls.Config{
			ServerName:         serverName,
			InsecureSkipVerify: true, // internal ClusterIP/PodIP serial check with explicit SNI
		},
	}
	conn, err := d.DialContext(pctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	tc, ok := conn.(*tls.Conn)
	if !ok {
		return nil, errors.New("non-tls connection")
	}
	cs := tc.ConnectionState()
	if len(cs.PeerCertificates) == 0 {
		return nil, errors.New("no peer certificates presented")
	}
	return cs.PeerCertificates[0], nil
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
		targets = append(targets, p.buildGatewayTLSProbeTargets(ctx, log, now, gws, svcs, pods, seenSecrets, secretVerdicts)...)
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

func (p *ingressHealthGuardCheck) buildIngressTLSProbeTargets(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	ings []networkingv1.Ingress,
	svcs []corev1.Service,
	pods []corev1.Pod,
	seenSecrets map[types.NamespacedName]bool,
	secretVerdicts map[types.NamespacedName]ingressSecretVerdict,
) []ingressTLSProbeTarget {
	classControllers := map[string]string{}
	defaultClass := ""
	ics, icErr := p.AllIngressClasses(ctx)
	if icErr != nil {
		if !apierrors.IsForbidden(icErr) && !kube.IsCRDAbsent(icErr) {
			log.V(1).Info("IngressClass list failed during TLS drift audit", "error", icErr)
		}
	} else {
		for i := range ics {
			ic := &ics[i]
			if ic.DeletionTimestamp != nil {
				continue
			}
			classControllers[ic.Name] = ic.Spec.Controller
			if ic.Annotations[networkingv1.AnnotationIsDefaultIngressClass] == "true" && defaultClass == "" {
				defaultClass = ic.Name
			}
		}
	}

	var targets []ingressTLSProbeTarget
	for i := range ings {
		ing := &ings[i]
		if ing.DeletionTimestamp != nil || len(ing.Spec.TLS) == 0 {
			continue
		}
		className := ""
		if ing.Spec.IngressClassName != nil {
			className = strings.TrimSpace(*ing.Spec.IngressClassName)
		}
		if className == "" {
			className = strings.TrimSpace(ing.Annotations["kubernetes.io/ingress.class"])
		}
		if className == "" {
			className = defaultClass
		}
		controllerName := classControllers[className]

		ctrlPods := matchIngressControllerPods(pods, className, controllerName)
		dialAddr := resolveControllerDialAddr(svcs, ctrlPods, 443)
		if dialAddr == "" {
			continue
		}

		for _, tlsSpec := range ing.Spec.TLS {
			secretName := strings.TrimSpace(tlsSpec.SecretName)
			if secretName == "" || len(tlsSpec.Hosts) == 0 {
				continue
			}
			host := strings.TrimSpace(tlsSpec.Hosts[0])
			if host == "" {
				continue
			}
			secNN := types.NamespacedName{Namespace: ing.Namespace, Name: secretName}
			seenSecrets[secNN] = true
			verdict, ok := secretVerdicts[secNN]
			if !ok || !verdict.valid || verdict.leafCert == nil || !now.Before(verdict.notAfter) {
				continue
			}
			targets = append(targets, ingressTLSProbeTarget{
				kind:           "Ingress",
				ns:             ing.Namespace,
				name:           ing.Name,
				uid:            ing.UID,
				apiVersion:     "networking.k8s.io/v1",
				host:           host,
				dialAddr:       dialAddr,
				secretNS:       ing.Namespace,
				secretName:     secretName,
				secretCert:     verdict.leafCert,
				className:      className,
				controllerName: controllerName,
				controllerPods: ctrlPods,
			})
		}
	}
	return targets
}

func (p *ingressHealthGuardCheck) buildGatewayTLSProbeTargets(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	gws []unstructured.Unstructured,
	svcs []corev1.Service,
	pods []corev1.Pod,
	seenSecrets map[types.NamespacedName]bool,
	secretVerdicts map[types.NamespacedName]ingressSecretVerdict,
) []ingressTLSProbeTarget {
	gcControllers := map[string]string{}
	if p.Dyn != nil {
		if gcs, err := p.SafeAllUnstructured(ctx, k8smeta.GVRGatewayClass); err == nil {
			for i := range gcs {
				ctrlName, _ := k8smeta.NestedString(gcs[i].Object, "spec", "controllerName")
				gcControllers[gcs[i].GetName()] = ctrlName
			}
		}
	}

	var targets []ingressTLSProbeTarget
	for i := range gws {
		gw := &gws[i]
		if gw.GetDeletionTimestamp() != nil {
			continue
		}
		ns, name := gw.GetNamespace(), gw.GetName()
		className, _ := k8smeta.NestedString(gw.Object, "spec", "gatewayClassName")
		controllerName := gcControllers[className]
		ctrlPods := matchGatewayControllerPods(pods, ns, name, controllerName, className)

		listeners, _, _ := unstructured.NestedSlice(gw.Object, "spec", "listeners")
		for _, rawL := range listeners {
			lm, ok := rawL.(map[string]any)
			if !ok {
				continue
			}
			proto, _ := lm["protocol"].(string)
			if !strings.EqualFold(proto, "HTTPS") && !strings.EqualFold(proto, "TLS") {
				continue
			}
			host, _ := lm["hostname"].(string)
			host = strings.TrimSpace(host)
			if host == "" {
				continue
			}
			preferredPort := int32(443)
			if pVal, ok := lm["port"].(int64); ok && pVal > 0 && pVal <= 65535 {
				preferredPort = int32(pVal)
			}
			tlsMap, _ := lm["tls"].(map[string]any)
			if tlsMap == nil {
				continue
			}
			certRefs, _ := tlsMap["certificateRefs"].([]any)
			for _, rawRef := range certRefs {
				rm, ok := rawRef.(map[string]any)
				if !ok {
					continue
				}
				kindStr, _ := rm["kind"].(string)
				if kindStr != "" && kindStr != "Secret" {
					continue
				}
				secName, _ := rm["name"].(string)
				secName = strings.TrimSpace(secName)
				if secName == "" {
					continue
				}
				secNS, _ := rm["namespace"].(string)
				secNS = strings.TrimSpace(secNS)
				if secNS == "" {
					secNS = ns
				}
				dialAddr := resolveGatewayDialAddr(svcs, ns, name, ctrlPods, preferredPort)
				if dialAddr == "" {
					continue
				}
				secNN := types.NamespacedName{Namespace: secNS, Name: secName}
				seenSecrets[secNN] = true
				verdict, ok := secretVerdicts[secNN]
				if !ok {
					sec, err := p.GetSecret(ctx, secNS, secName)
					if err != nil {
						if !apierrors.IsNotFound(err) && !apierrors.IsForbidden(err) {
							log.V(1).Info("gateway TLS secret get failed", "secret", secNN.String(), "error", err)
						}
						continue
					}
					if sec == nil {
						continue
					}
					verdict = p.evalIngressTLSSecret(secNN, sec)
					secretVerdicts[secNN] = verdict
				}
				if !verdict.valid || verdict.leafCert == nil || !now.Before(verdict.notAfter) {
					continue
				}
				targets = append(targets, ingressTLSProbeTarget{
					kind:           "Gateway",
					ns:             ns,
					name:           name,
					uid:            gw.GetUID(),
					apiVersion:     "gateway.networking.k8s.io/v1",
					host:           host,
					dialAddr:       dialAddr,
					secretNS:       secNS,
					secretName:     secName,
					secretCert:     verdict.leafCert,
					className:      className,
					controllerName: controllerName,
					controllerPods: ctrlPods,
				})
			}
		}
	}
	return targets
}

func isRunningReadyPod(pod *corev1.Pod) bool {
	return pod.DeletionTimestamp == nil && pod.Status.Phase == corev1.PodRunning && kube.PodReadyCond(pod)
}

func matchIngressControllerPods(pods []corev1.Pod, className, controllerName string) []*corev1.Pod {
	ctrlLower := strings.ToLower(controllerName)
	classLower := strings.ToLower(className)
	var out []*corev1.Pod
	for i := range pods {
		pod := &pods[i]
		if !isRunningReadyPod(pod) {
			continue
		}
		if matchesIngressControllerPod(pod, classLower, ctrlLower) {
			out = append(out, pod)
		}
	}
	return out
}

func matchesIngressControllerPod(pod *corev1.Pod, classLower, ctrlLower string) bool {
	appName := strings.ToLower(pod.Labels["app.kubernetes.io/name"])
	app := strings.ToLower(pod.Labels["app"])
	comp := strings.ToLower(pod.Labels["app.kubernetes.io/component"])

	switch {
	case strings.Contains(ctrlLower, "ingress-nginx") || classLower == "nginx":
		if (appName == "ingress-nginx" || app == "ingress-nginx") && (comp == "" || comp == "controller") {
			return true
		}
		for i := range pod.Spec.Containers {
			img := strings.ToLower(pod.Spec.Containers[i].Image)
			if strings.Contains(img, "ingress-nginx/controller") || strings.Contains(img, "nginx-ingress-controller") {
				return true
			}
		}
	case strings.Contains(ctrlLower, "traefik") || classLower == "traefik":
		return appName == "traefik" || app == "traefik"
	case strings.Contains(ctrlLower, "haproxy"):
		return strings.Contains(appName, "haproxy") || strings.Contains(app, "haproxy")
	case strings.Contains(ctrlLower, "cilium"):
		return pod.Labels["io.cilium/app"] == "operator" || pod.Labels["k8s-app"] == "cilium-envoy"
	case strings.Contains(ctrlLower, "envoy"):
		return appName == "envoy-gateway" || pod.Labels["control-plane"] == "envoy-gateway"
	case strings.Contains(ctrlLower, "nginx.org"):
		return strings.Contains(appName, "nginx-ingress")
	}
	if classLower != "" && (appName == classLower || app == classLower || strings.ToLower(pod.Labels["app.kubernetes.io/instance"]) == classLower) {
		return comp == "" || comp == "controller"
	}
	return false
}

func matchGatewayControllerPods(pods []corev1.Pod, gwNS, gwName, controllerName, className string) []*corev1.Pod {
	var out []*corev1.Pod
	for i := range pods {
		pod := &pods[i]
		if !isRunningReadyPod(pod) {
			continue
		}
		if pod.Namespace == gwNS && pod.Labels["gateway.networking.k8s.io/gateway-name"] == gwName {
			out = append(out, pod)
		}
	}
	if len(out) > 0 {
		return out
	}
	for i := range pods {
		pod := &pods[i]
		if !isRunningReadyPod(pod) {
			continue
		}
		switch {
		case controllerName == "io.cilium/gateway-controller":
			if pod.Namespace == "kube-system" && pod.Labels["io.cilium/app"] == "operator" {
				out = append(out, pod)
			}
		case className == "cloudflare-tunnel" || strings.Contains(controllerName, "cloudflare"):
			if pod.Namespace == "cloudflare-tunnel-system" && pod.Labels["app.kubernetes.io/name"] == "cloudflare-tunnel-gateway-controller" {
				out = append(out, pod)
			}
		case controllerName == "gateway.envoyproxy.io/gatewayclass-controller":
			if pod.Namespace == "envoy-gateway-system" && (pod.Labels["control-plane"] == "envoy-gateway" || pod.Labels["app.kubernetes.io/name"] == "envoy-gateway") {
				out = append(out, pod)
			}
		case controllerName == "gateway.nginx.org/nginx-gateway-controller":
			if pod.Namespace == "nginx-gateway" && pod.Labels["app.kubernetes.io/name"] == "nginx-gateway-fabric" {
				out = append(out, pod)
			}
		case controllerName == "istio.io/gateway-controller":
			if pod.Namespace == "istio-system" && pod.Labels["app"] == "istiod" {
				out = append(out, pod)
			}
		}
	}
	return out
}

func resolveGatewayDialAddr(svcs []corev1.Service, gwNS, gwName string, ctrlPods []*corev1.Pod, preferredPort int32) string {
	for i := range svcs {
		svc := &svcs[i]
		if svc.Namespace != gwNS || svc.Labels["gateway.networking.k8s.io/gateway-name"] != gwName {
			continue
		}
		if addr := internalServiceDialAddr(svc, preferredPort); addr != "" {
			return addr
		}
	}
	return resolveControllerDialAddr(svcs, ctrlPods, preferredPort)
}

func resolveControllerDialAddr(svcs []corev1.Service, ctrlPods []*corev1.Pod, preferredPort int32) string {
	for i := range svcs {
		svc := &svcs[i]
		if len(svc.Spec.Selector) == 0 {
			continue
		}
		sel := labels.SelectorFromSet(svc.Spec.Selector)
		for _, pod := range ctrlPods {
			if pod.Namespace == svc.Namespace && sel.Matches(labels.Set(pod.Labels)) {
				if addr := internalServiceDialAddr(svc, preferredPort); addr != "" {
					return addr
				}
			}
		}
	}
	for _, pod := range ctrlPods {
		ip, err := netip.ParseAddr(strings.TrimSpace(pod.Status.PodIP))
		if err != nil || !isInternalDialIP(ip) {
			continue
		}
		port := podTLSPort(pod, preferredPort)
		return net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
	}
	return ""
}

func internalServiceDialAddr(svc *corev1.Service, preferredPort int32) string {
	if svc.Spec.Type == corev1.ServiceTypeExternalName {
		return ""
	}
	clusterIP := strings.TrimSpace(svc.Spec.ClusterIP)
	if clusterIP == "" || clusterIP == corev1.ClusterIPNone {
		return ""
	}
	ip, err := netip.ParseAddr(clusterIP)
	if err != nil || !isInternalDialIP(ip) {
		return ""
	}
	port := serviceTLSPort(svc, preferredPort)
	if port <= 0 {
		return ""
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
}

func serviceTLSPort(svc *corev1.Service, preferredPort int32) int32 {
	if len(svc.Spec.Ports) == 0 {
		return preferredPort
	}
	for _, p := range svc.Spec.Ports {
		if p.Port == preferredPort && (p.Protocol == "" || p.Protocol == corev1.ProtocolTCP) {
			return p.Port
		}
	}
	for _, p := range svc.Spec.Ports {
		if (p.Port == 443 || p.Port == 8443 || strings.EqualFold(p.Name, "https") || strings.EqualFold(p.Name, "tls")) &&
			(p.Protocol == "" || p.Protocol == corev1.ProtocolTCP) {
			return p.Port
		}
	}
	return 0
}

func podTLSPort(pod *corev1.Pod, preferredPort int32) int32 {
	for i := range pod.Spec.Containers {
		for _, cp := range pod.Spec.Containers[i].Ports {
			if cp.ContainerPort == preferredPort {
				return cp.ContainerPort
			}
		}
	}
	for i := range pod.Spec.Containers {
		for _, cp := range pod.Spec.Containers[i].Ports {
			if cp.ContainerPort == 443 || cp.ContainerPort == 8443 || strings.EqualFold(cp.Name, "https") {
				return cp.ContainerPort
			}
		}
	}
	return preferredPort
}

func (p *ingressHealthGuardCheck) confirmControllerReloadHealthy(ctx context.Context, log logr.Logger) bool {
	sw := probefw.PromSweep(ctx, p.Deps, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{{
			Name:  "nginx_reload_healthy",
			Query: ingressNginxReloadSuccessQuery,
		}},
		Limit: 1,
	})
	if sw.Skipped() {
		log.V(1).Info("skip ingress TLS drift heal: Prometheus unconfigured (cannot confirm reload health)")
		return false
	}
	q := sw.At(0)
	if q.Err != nil || len(q.Samples) == 0 {
		log.V(1).Info("skip ingress TLS drift heal: controller reload health metric unavailable", "err", q.Err, "samples", len(q.Samples))
		return false
	}
	for _, s := range q.Samples {
		if s.Value != 1 {
			log.Info("DEFER: ingress TLS drift heal suppressed — controller config reload unhealthy", "value", s.Value)
			return false
		}
	}
	return true
}

func isKnownNonNginxIngressController(ctrlLower, classLower string) bool {
	for _, token := range []string{
		"traefik", "haproxy", "cilium", "envoy", "nginx.org",
		"kong", "contour", "istio", "aws.amazon.com", "cloud.google.com", "gce", "cloudflare",
	} {
		if strings.Contains(ctrlLower, token) || classLower == token {
			return true
		}
	}
	return false
}

func isNginxIngressControllerTarget(t *ingressTLSProbeTarget) bool {
	if t == nil {
		return false
	}
	if t.kind == "Ingress" {
		ctrlLower := strings.ToLower(t.controllerName)
		classLower := strings.ToLower(t.className)
		if strings.Contains(ctrlLower, "ingress-nginx") {
			return true
		}
		if isKnownNonNginxIngressController(ctrlLower, classLower) {
			return false
		}
		if len(t.controllerPods) == 0 {
			return t.controllerName == "" && classLower == "nginx"
		}
	}
	for _, pod := range t.controllerPods {
		if pod == nil {
			continue
		}
		appName := strings.ToLower(pod.Labels["app.kubernetes.io/name"])
		app := strings.ToLower(pod.Labels["app"])
		if appName == "ingress-nginx" || app == "ingress-nginx" {
			return true
		}
		for i := range pod.Spec.Containers {
			img := strings.ToLower(pod.Spec.Containers[i].Image)
			if strings.Contains(img, "ingress-nginx/controller") || strings.Contains(img, "nginx-ingress-controller") {
				return true
			}
		}
	}
	return false
}

func (p *ingressHealthGuardCheck) maybeHealIngressTLSDrift(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	pods []corev1.Pod,
	healTargets []*ingressTLSProbeTarget,
) {
	readyByOwner := probefw.ReadyByOwner(pods)
	nginxChecked := false
	nginxHealthy := false

	for _, t := range healTargets {
		// Scope nginx_ingress_controller_config_last_reload_successful strictly
		// to nginx-ingress targets; non-nginx controllers (Envoy/Traefik/Cilium/
		// HAProxy) lack a controller-specific reload health gate here and must
		// not be unlocked or suppressed by nginx's metric.
		if !isNginxIngressControllerTarget(t) {
			log.V(1).Info("DEFER: skip ingress TLS drift eviction — no controller-specific reload health gate for non-nginx target",
				"target", t.kind+"/"+t.ns+"/"+t.name, "controller", t.controllerName, "class", t.className)
			continue
		}
		if !nginxChecked {
			nginxChecked = true
			nginxHealthy = p.confirmControllerReloadHealthy(ctx, log)
		}
		if !nginxHealthy {
			continue
		}
		if len(t.controllerPods) < 2 {
			log.V(1).Info("DEFER: skip ingress TLS drift eviction — singleton controller (<2 Running+Ready pods)",
				"target", t.kind+"/"+t.ns+"/"+t.name, "readyPods", len(t.controllerPods))
			continue
		}
		pod := pickOldestOwnedControllerPod(t.controllerPods, readyByOwner)
		if pod == nil {
			continue
		}
		targetKey := kube.PodControllerKey(pod)
		ck := probefw.SelfHealKey(CheckNameIngressHealthGuard, "tls-drift/"+targetKey)
		outcome := p.EvictPodHeal(ctx, log, probefw.PodEvictOpts{
			Check:            CheckNameIngressHealthGuard,
			HealKey:          ck,
			TargetKey:        targetKey,
			Pod:              pod,
			Heals:            &p.tlsHealCooldown,
			Cooldown:         ingressTLSDriftHealCooldown,
			Now:              now,
			Scope:            probefw.ScopeForPodOwner(pod),
			UseTargetBreaker: true,
		})
		switch outcome {
		case probefw.EvictApplied:
			log.Info("EVICT: bounced controller pod for sustained live TLS serving-cert drift",
				"target", t.kind+"/"+t.ns+"/"+t.name, "host", t.host, "pod", pod.Namespace+"/"+pod.Name)
			return // max 1 controller pod eviction per sweep
		case probefw.EvictUnverifiable:
			return
		case probefw.EvictDeferred:
			log.Info("DEFER: ingress/gateway controller pod eviction deferred (PDB/quorum/L1 hold)", "pod", pod.Namespace+"/"+pod.Name)
		}
	}
}

func pickOldestOwnedControllerPod(pods []*corev1.Pod, readyByOwner map[types.UID]int) *corev1.Pod {
	var oldest *corev1.Pod
	for _, pod := range pods {
		if pod == nil || !isRunningReadyPod(pod) || len(pod.OwnerReferences) == 0 {
			continue
		}
		if probefw.ReadySiblings(readyByOwner, pod) < 1 {
			continue
		}
		if oldest == nil || pod.CreationTimestamp.Before(&oldest.CreationTimestamp) ||
			(pod.CreationTimestamp.Equal(&oldest.CreationTimestamp) &&
				pod.Namespace+"/"+pod.Name < oldest.Namespace+"/"+oldest.Name) {
			oldest = pod
		}
	}
	return oldest
}
