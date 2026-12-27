// eso_hardening.go — P12d ESO controller heal & posture hardening:
//  1. Guarded external-secrets controller single-pod bounce on multi-store
//     ExpiredTokenException (>=2 distinct stores, 30m cooldown, default-ON,
//     heal.Gate + TargetBreaker).
//  2. node_automation_eso_store_deletion_policy_risk gauge + Warning Event when
//     ExternalSecret spec.target.deletionPolicy=="Delete" references a
//     degraded/unready SecretStore or ClusterSecretStore.
//  3. node_automation_externalsecret_stale_refresh gauge + Warning Event when
//     status.refreshTime lags behind > 3*spec.refreshInterval (silent staleness).
package externalsecretnudge

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

const (
	esoNamespace               = "external-secrets"
	esoControllerHealKey       = "external-secrets-controller"
	esoControllerHealCooldown  = 30 * time.Minute
	esoControllerMinTokenStore = 2
	esoHardeningEventCooldown  = time.Hour
)

var (
	// ESOStoreDeletionPolicyRisk marks (1) ExternalSecrets using deletionPolicy=Delete
	// against a degraded/unready SecretStore or ClusterSecretStore.
	ESOStoreDeletionPolicyRisk = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_eso_store_deletion_policy_risk",
		Help: "1 while an ExternalSecret with spec.target.deletionPolicy=Delete references a degraded SecretStore/ClusterSecretStore.",
	}, []string{"namespace", "name", "store_kind", "store"})

	esoStaleRefreshGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_externalsecret_stale_refresh",
		Help: "1 while an ExternalSecret status.refreshTime exceeds 3*spec.refreshInterval (silent staleness).",
	}, []string{"namespace", "name"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(ESOStoreDeletionPolicyRisk, esoStaleRefreshGauge)
}

type esoDeletionRiskKey struct {
	ns, name, storeKind, store string
}

func isExpiredTokenMessage(msg string) bool {
	low := strings.ToLower(msg)
	return strings.Contains(low, "expiredtokenexception") ||
		strings.Contains(low, "expiredtoken") ||
		strings.Contains(low, "expired token") ||
		strings.Contains(low, "token expired") ||
		strings.Contains(low, "token has expired")
}

func storeConditionExpiredToken(u *unstructured.Unstructured) bool {
	conds, ok := k8smeta.NestedSlice(u.Object, "status", "conditions")
	if !ok {
		return false
	}
	for _, item := range conds {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if status, _ := m["status"].(string); status == "True" {
			continue
		}
		reason, _ := m["reason"].(string)
		msg, _ := m["message"].(string)
		if isExpiredTokenMessage(reason + " " + msg) {
			return true
		}
	}
	return false
}

func (n *externalSecretNudge) auditESOHardening(
	ctx context.Context,
	list *unstructured.UnstructuredList,
	rateLimitedStores map[string]bool,
	now time.Time,
) {
	log := logf.FromContext(ctx)
	n.deletionRiskEmitted.Begin()
	n.staleRefreshEmitted.Begin()
	n.hardeningEvents.PruneExpired(now, 2*esoHardeningEventCooldown)

	expiredTokenStores := map[string]bool{}
	for sk, info := range n.passStores {
		if info.expiredToken {
			expiredTokenStores[sk] = true
		}
	}

	if list != nil {
		for i := range list.Items {
			es := &list.Items[i]
			n.checkESExpiredToken(&list.Items[i], expiredTokenStores)
			n.checkESStaleRefresh(ctx, log, es, now)
		}
		for i := range list.Items {
			n.checkESDeletionPolicyRisk(ctx, log, &list.Items[i], rateLimitedStores, expiredTokenStores, now)
		}
	}

	n.deletionRiskEmitted.Prune(ESOStoreDeletionPolicyRisk.DeleteLabelValues)
	n.staleRefreshEmitted.Prune(esoStaleRefreshGauge.DeleteLabelValues)

	if !n.controllerHealDisabled && len(expiredTokenStores) >= esoControllerMinTokenStore {
		n.maybeHealESOControllerPod(ctx, log, len(expiredTokenStores), now)
	} else if len(expiredTokenStores) == 0 {
		heal.ResolvePolicy(ctx, nil).RecordTargetHealthy(n.queue, esoControllerHealKey)
	}
}

func (n *externalSecretNudge) checkESExpiredToken(es *unstructured.Unstructured, expiredStores map[string]bool) {
	c, ok := k8smeta.ConditionOf(es.Object, "Ready")
	if !ok || c.Status != "False" {
		return
	}
	if !isExpiredTokenMessage(c.Reason + " " + c.Message) {
		return
	}
	for _, sk := range esDistinctStoreKeys(es) {
		expiredStores[sk] = true
	}
}

func (n *externalSecretNudge) checkESDeletionPolicyRisk(
	ctx context.Context,
	log logr.Logger,
	es *unstructured.Unstructured,
	rateLimitedStores map[string]bool,
	expiredTokenStores map[string]bool,
	now time.Time,
) {
	delPolicy, _ := k8smeta.NestedString(es.Object, "spec", "target", "deletionPolicy")
	if !strings.EqualFold(strings.TrimSpace(delPolicy), "Delete") {
		return
	}
	ns, name := es.GetNamespace(), es.GetName()
	for _, sk := range esDistinctStoreKeys(es) {
		ready, tracked := n.storeReady[sk]
		degraded := !tracked || !ready || rateLimitedStores[sk] || expiredTokenStores[sk]
		if !degraded {
			continue
		}
		info, ok := n.passStores[sk]
		if !ok {
			kind, sns, sname := parseStoreKey(sk)
			info = esoStoreInfo{kind: kind, namespace: sns, name: sname}
		}
		storeLabel := info.labelStore()
		dk := esoDeletionRiskKey{ns: ns, name: name, storeKind: info.kind, store: storeLabel}
		n.deletionRiskEmitted.Set(ESOStoreDeletionPolicyRisk, 1, dk, ns, name, info.kind, storeLabel)
		log.Info("WARN: ExternalSecret deletionPolicy=Delete coupled with degraded store",
			"es", ns+"/"+name, "storeKind", info.kind, "store", storeLabel)
		n.emitHardeningEvent(ctx, log, "delpolicy/"+ns+"/"+name+"/"+sk, es, "ExternalSecretDeletionPolicyRisk",
			fmt.Sprintf("ExternalSecret %s/%s sets spec.target.deletionPolicy=Delete while referenced %s %s is degraded",
				ns, name, info.kind, storeLabel), now)
	}
}

func (n *externalSecretNudge) checkESStaleRefresh(
	ctx context.Context,
	log logr.Logger,
	es *unstructured.Unstructured,
	now time.Time,
) {
	rawRI, ok := k8smeta.NestedString(es.Object, "spec", "refreshInterval")
	if !ok || strings.TrimSpace(rawRI) == "" {
		return
	}
	ri, err := time.ParseDuration(strings.TrimSpace(rawRI))
	if err != nil || ri <= 0 {
		return
	}
	rawRT, ok := k8smeta.NestedString(es.Object, "status", "refreshTime")
	if !ok || strings.TrimSpace(rawRT) == "" {
		return
	}
	rt, err := time.Parse(time.RFC3339, strings.TrimSpace(rawRT))
	if err != nil || rt.IsZero() {
		return
	}
	lag := now.Sub(rt)
	if lag <= 3*ri {
		return
	}
	ns, name := es.GetNamespace(), es.GetName()
	key := ns + "/" + name
	n.staleRefreshEmitted.Set(esoStaleRefreshGauge, 1, key, ns, name)
	log.Info("WARN: ExternalSecret silent refresh staleness (refreshTime > 3*refreshInterval)",
		"es", key, "lag", lag.Truncate(time.Minute), "refreshInterval", ri.String())
	n.emitHardeningEvent(ctx, log, "stalerefresh/"+key, es, "ExternalSecretStaleRefresh",
		fmt.Sprintf("ExternalSecret %s/%s status.refreshTime lags %s (> 3x refreshInterval %s)",
			ns, name, lag.Truncate(time.Minute), ri), now)
}

func (n *externalSecretNudge) emitHardeningEvent(
	ctx context.Context,
	log logr.Logger,
	cdKey string,
	es *unstructured.Unstructured,
	reason, note string,
	now time.Time,
) {
	if n.cs == nil || n.hardeningEvents.CooledDown(cdKey, esoHardeningEventCooldown, now) {
		return
	}
	ns, name := es.GetNamespace(), es.GetName()
	if err := k8sevents.EmitWarningEvent(ctx, n.cs, k8sevents.WarningEvent{
		Name:      k8sevents.TruncatedEventName("es-hardening."+name, cdKey, now),
		Namespace: ns,
		Regarding: corev1.ObjectReference{
			APIVersion: cmp.Or(es.GetAPIVersion(), "external-secrets.io/v1"),
			Kind:       "ExternalSecret",
			Namespace:  ns,
			Name:       name,
			UID:        es.GetUID(),
		},
		Reason:            reason,
		Note:              note,
		ReportingInstance: n.queue,
		Now:               now,
	}); err != nil {
		log.V(1).Info("hardening Warning Event emit failed", "es", ns+"/"+name, "reason", reason, "error", err)
		return
	}
	n.hardeningEvents.Stamp(cdKey, now)
}

func (n *externalSecretNudge) maybeHealESOControllerPod(
	ctx context.Context,
	log logr.Logger,
	expiredCount int,
	now time.Time,
) {
	if n.cs == nil {
		return
	}
	if n.controllerHeals.CooledDown(esoControllerHealKey, esoControllerHealCooldown, now) {
		log.Info("DEFER: external-secrets controller pod bounce inside 30m cooldown",
			"expiredTokenStores", expiredCount)
		return
	}

	pods, err := kube.ListAll(ctx, metav1.ListOptions{Limit: kube.DefaultListPageSize}, kube.Pods(n.cs, esoNamespace))
	if err != nil {
		if ctx.Err() == nil && !errors.Is(err, context.Canceled) {
			metrics.IncError(n.queue)
		}
		log.Error(err, "list external-secrets controller pods failed")
		return
	}
	var candidates []*corev1.Pod
	readyCount := 0
	for i := range pods {
		p := &pods[i]
		if isESOControllerPod(p) {
			candidates = append(candidates, p)
			if kube.PodReadyCond(p) {
				readyCount++
			}
		}
	}
	if len(candidates) == 0 {
		return
	}
	slices.SortFunc(candidates, func(a, b *corev1.Pod) int {
		if !a.CreationTimestamp.Equal(&b.CreationTimestamp) {
			if a.CreationTimestamp.Before(&b.CreationTimestamp) {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.Name, b.Name)
	})
	pod := candidates[0]
	readySiblings := readyCount
	if kube.PodReadyCond(pod) {
		readySiblings--
	}
	if readySiblings < 1 {
		log.Info("DEFER: external-secrets controller pod bounce skipped — fewer than 1 ready sibling",
			"pod", pod.Namespace+"/"+pod.Name, "readySiblings", readySiblings)
		return
	}

	ctx = heal.WithModuleIfUnset(ctx, n.queue)
	proceed, unverifiable := heal.Allowed(ctx, log, heal.GateOpts{
		Verdict:  n.verdict,
		CS:       n.cs,
		Dyn:      n.dyn,
		Heals:    &n.controllerHeals,
		Key:      esoControllerHealKey,
		Cooldown: esoControllerHealCooldown,
		Now:      now,
	})
	if unverifiable {
		metrics.IncError(n.queue)
		return
	}
	if !proceed {
		return
	}
	pol := heal.ResolvePolicy(ctx, nil)
	if allowed, reason := pol.TryAcquireTarget(n.queue, esoControllerHealKey, now); !allowed {
		pol.RefundGrantForAction(ctx, "evict-eso-controller-pod", now)
		log.Info("DEFER: external-secrets controller bounce target circuit open", "reason", reason)
		return
	}

	evicted, refused, eerr := heal.EvictPod(ctx, n.cs, &n.controllerHeals, esoControllerHealKey, pod, now)
	if eerr != nil {
		if ctx.Err() == nil && !errors.Is(eerr, context.Canceled) {
			metrics.IncError(n.queue)
		}
		log.Error(eerr, "external-secrets controller pod eviction failed", "pod", pod.Namespace+"/"+pod.Name)
		return
	}
	if refused || !evicted {
		pol.RefundGrantForAction(ctx, "evict-eso-controller-pod", now)
		pol.RefundTarget(n.queue, esoControllerHealKey, now)
		return
	}
	metrics.ControlPlanePodHealsTotal.WithLabelValues(n.queue).Inc()
	log.Info("ACTION: evicted external-secrets controller pod on multi-store ExpiredTokenException",
		"pod", pod.Namespace+"/"+pod.Name, "expiredTokenStores", expiredCount)
}

func isESOControllerPod(pod *corev1.Pod) bool {
	if pod == nil || pod.DeletionTimestamp != nil || pod.Status.Phase != corev1.PodRunning {
		return false
	}
	if metav1.GetControllerOf(pod) == nil {
		return false
	}
	lowName := strings.ToLower(pod.Name)
	if strings.Contains(lowName, "webhook") || strings.Contains(lowName, "cert-controller") {
		return false
	}
	comp := strings.ToLower(pod.Labels["app.kubernetes.io/component"])
	if strings.Contains(comp, "webhook") || strings.Contains(comp, "cert-controller") {
		return false
	}
	appName := strings.ToLower(pod.Labels["app.kubernetes.io/name"])
	if appName != "" {
		return appName == "external-secrets"
	}
	instance := strings.ToLower(pod.Labels["app.kubernetes.io/instance"])
	return strings.HasPrefix(lowName, "external-secrets-") ||
		(comp == "controller" && instance == "external-secrets")
}
