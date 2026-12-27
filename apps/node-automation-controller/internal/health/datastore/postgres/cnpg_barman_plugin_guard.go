// cnpg_barman_plugin_guard.go — W20-1 observe-only guard for CNPG-I
// plugin-barman-cloud, barmancloud.cnpg.io/v1 ObjectStore credential/reference
// integrity, plugin Deployment/EndpointSlice readiness, mTLS certificate
// expiry, and spec.postgresql.synchronous quorum-stall risk.
//
// Strictly observe-only: never mutates clusters, ObjectStores, Secrets, or
// plugin Deployments; emits node_automation_cnpg_barman_plugin_issue,
// Kubernetes Warning Events, and non-blocking heal.Escalate alerts.
// Presence-gated and 403-graceful throughout; Secret values are never read
// into logs or events.
package postgres

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	cnpgBarmanPluginName = "barman-cloud.cloudnative-pg.io"

	cnpgBarmanTLSExpiryWarnWindow = 14 * 24 * time.Hour

	cnpgBarmanReasonObjectStoreRefEmpty     = "objectstore_ref_empty"
	cnpgBarmanReasonObjectStoreMissing      = "objectstore_missing"
	cnpgBarmanReasonSecretMissing           = "objectstore_secret_missing"
	cnpgBarmanReasonSecretKeyMissing        = "objectstore_secret_key_missing"
	cnpgBarmanReasonPluginDeploymentMissing = "plugin_deployment_missing"
	cnpgBarmanReasonPluginNotReady          = "plugin_deployment_not_ready"
	cnpgBarmanReasonPluginEndpointsNotReady = "plugin_endpoints_not_ready"
	cnpgBarmanReasonTLSCertExpired          = "tls_cert_expired"
	cnpgBarmanReasonTLSCertExpiring         = "tls_cert_expiring"
	cnpgBarmanReasonTLSCertInvalid          = "tls_cert_invalid"
	cnpgBarmanReasonSyncStandbyQuorumStall  = "sync_standby_quorum_stall"
)

var cnpgBarmanPluginTLSSecrets = []string{
	"barman-cloud-server-tls",
	"barman-cloud-client-tls",
}

type cnpgBarmanSecretKeyRef struct {
	field string
	name  string
	key   string
}

type cnpgSecretLookup struct {
	secret    *corev1.Secret
	notFound  bool
	forbidden bool
	failed    bool
}

// checkCNPGBarmanPluginAndSyncStandby runs the W20-1 observe-only checks for
// CNPG-I plugin-barman-cloud archiving/mTLS health and synchronous standby
// quorum-stall risk. Stale gauge series are pruned cleanly via GaugeLedger.
func (p *postgresWALArchiveGuardCheck) checkCNPGBarmanPluginAndSyncStandby(
	ctx context.Context,
	sc *probefw.SweepContext,
	clusters []*unstructured.Unstructured,
) {
	var barmanRep probefw.SweepReport
	defer barmanRep.Close(&p.emittedCNPGBarman, metrics.CNPGBarmanPluginIssue.DeleteLabelValues)

	log, rep, now := sc.Log, &sc.Report, sc.Now
	emittedKeys := make(map[string]bool)
	emit := func(ns, cluster, reason, eventReason, severity, detail, hint string, ref corev1.ObjectReference) {
		if ns == "" {
			ns = "-"
		}
		if cluster == "" {
			cluster = "-"
		}
		key := ns + "/" + cluster + "/" + reason
		emittedKeys[key] = true
		barmanRep.Flag(metrics.CNPGBarmanPluginIssue, key, []string{ns, cluster, reason})
		rep.Find(detail)
		if sc.Events != nil && ref.Namespace != "" && ref.Name != "" {
			sc.Events.Emit(ctx,
				probefw.SelfHealKey(CheckNamePostgresWALArchiveGuard, "cnpg-barman/"+key),
				k8sevents.WarningEvent{
					Name:      k8sevents.TruncatedEventName("cnpg-barman-"+cluster, key, now),
					Namespace: ref.Namespace,
					Reason:    eventReason,
					Note:      detail,
					Regarding: ref,
				})
		}
		heal.ResolvePolicy(ctx, p.Policy).Escalate(ctx, heal.EscalationEvent{
			SourceModule:      CheckNamePostgresWALArchiveGuard,
			Severity:          severity,
			GuardrailReason:   "cnpg_barman_" + reason,
			TargetKind:        ref.Kind,
			TargetNamespace:   ns,
			TargetName:        cluster,
			EvidenceSummary:   detail,
			ManualRunbookHint: hint,
		})
	}

	carryReasons := func(ns, cluster, why string, reasons ...string) {
		if ns == "" {
			ns = "-"
		}
		if cluster == "" {
			cluster = "-"
		}
		prefix := ns + "/" + cluster + "/"
		barmanRep.CarryLedgerTo(&p.emittedCNPGBarman, why, &sc.Report, func(k string, lv []string) bool {
			if emittedKeys[k] || len(lv) < 3 || !strings.HasPrefix(k, prefix) {
				return false
			}
			return slices.Contains(reasons, lv[2])
		})
	}

	// (1) Synchronous standby quorum-stall audit runs for every non-deleting
	// CNPG Cluster declaring spec.postgresql.synchronous.
	var pluginUsers []*unstructured.Unstructured
	pluginUserRefs := make(map[string]string) // ns/cluster -> barmanObjectName
	for _, cr := range clusters {
		if cr == nil || cr.GetDeletionTimestamp() != nil {
			continue
		}
		p.checkCNPGSyncStandbyQuorum(cr, emit)
		if objName, uses := cnpgBarmanPluginObjectName(cr); uses {
			pluginUsers = append(pluginUsers, cr)
			pluginUserRefs[cr.GetNamespace()+"/"+cr.GetName()] = objName
		}
	}

	// (2) Discover plugin-barman-cloud Deployments (from memoized AllDeployments).
	pluginDeps, depErr := p.findBarmanPluginDeployments(ctx)
	if depErr != nil {
		carryWhy := "deployment list error"
		if apierrors.IsForbidden(depErr) {
			log.V(1).Info("cnpg barman deployments list skipped (403) — carrying runtime gauges", "error", depErr)
			carryWhy = "deployment list forbidden (403)"
		} else {
			log.Info("WARN: cnpg barman deployments list failed — carrying runtime gauges", "error", depErr)
		}
		barmanRep.CarryLedgerTo(&p.emittedCNPGBarman, carryWhy, &sc.Report, func(k string, lv []string) bool {
			return !emittedKeys[k] && isCNPGBarmanRuntimeReason(k, lv)
		})
	}

	// Presence gate: if no CNPG cluster uses the Barman Cloud plugin and no
	// plugin-barman-cloud Deployment was discovered, stay dormant.
	if len(pluginUsers) == 0 && len(pluginDeps) == 0 {
		return
	}

	secretCache := make(map[string]cnpgSecretLookup)
	lookupSecret := func(ns, name string) cnpgSecretLookup {
		k := ns + "/" + name
		if cached, ok := secretCache[k]; ok {
			return cached
		}
		if p.CS == nil {
			res := cnpgSecretLookup{failed: true}
			secretCache[k] = res
			return res
		}
		sec, err := p.CS.CoreV1().Secrets(ns).Get(ctx, name, metav1.GetOptions{})
		var res cnpgSecretLookup
		switch {
		case err == nil:
			res.secret = sec
		case apierrors.IsNotFound(err):
			res.notFound = true
		case apierrors.IsForbidden(err):
			log.V(1).Info("cnpg barman secret get skipped (403)", "secret", k, "error", err)
			res.forbidden = true
		default:
			log.V(1).Info("cnpg barman secret get failed — skipping", "secret", k, "error", err)
			res.failed = true
		}
		secretCache[k] = res
		return res
	}

	// (3) ObjectStore resolution + S3/R2 credential Secret & key existence
	// check (presence-gated & 403-graceful; never inspects Secret values).
	if len(pluginUsers) > 0 {
		p.auditCNPGBarmanObjectStores(ctx, sc, &barmanRep, pluginUsers, pluginUserRefs, lookupSecret, emit, carryReasons)
	}

	// (4) plugin-barman-cloud Deployment & EndpointSlice readiness + mTLS cert expiry.
	// Skip when Deployment discovery failed so we never emit plugin_deployment_missing
	// or clear prior runtime findings without a successful census.
	if depErr == nil {
		p.auditCNPGBarmanPluginRuntime(ctx, sc, pluginUsers, pluginDeps, lookupSecret, emit, carryReasons)
	}
}

type cnpgBarmanEmitFn func(ns, cluster, reason, eventReason, severity, detail, hint string, ref corev1.ObjectReference)
type cnpgBarmanCarryFn func(ns, cluster, why string, reasons ...string)

func (p *postgresWALArchiveGuardCheck) checkCNPGSyncStandbyQuorum(
	cr *unstructured.Unstructured,
	emit cnpgBarmanEmitFn,
) {
	syncMap, ok := k8smeta.NestedMap(cr.Object, "spec", "postgresql", "synchronous")
	if !ok || len(syncMap) == 0 {
		return
	}
	durability, _ := k8smeta.NestedString(syncMap, "dataDurability")
	durTrim := strings.TrimSpace(durability)
	if strings.EqualFold(durTrim, "preferred") {
		return
	}
	number, _ := k8smeta.NestedNumber(syncMap, "number")
	required := durTrim == "" || strings.EqualFold(durTrim, "required")
	if !required || number <= 0 {
		return
	}
	reqStandbys := number

	// External synchronous standbys (standbyNamesPre/Post) cannot be validated
	// from local readyInstances alone — skip count-based stall inference.
	if pre, _ := k8smeta.NestedStringSlice(syncMap, "standbyNamesPre"); hasNonEmptyString(pre) {
		return
	}
	if post, _ := k8smeta.NestedStringSlice(syncMap, "standbyNamesPost"); hasNonEmptyString(post) {
		return
	}

	ready, rok := k8smeta.NestedNumber(cr.Object, "status", "readyInstances")
	if !rok {
		instances, iok := k8smeta.NestedNumber(cr.Object, "status", "instances")
		if !iok || instances <= 0 {
			return
		}
		ready = 0
	}
	// Primary accounts for 1 ready instance; CNPG also caps in-cluster standby
	// candidates at maxStandbyNamesFromCluster when set (>= 0).
	eligible := max(ready-1, 0)
	maxFromCluster, hasMax := k8smeta.NestedNumber(syncMap, "maxStandbyNamesFromCluster")
	if hasMax && maxFromCluster >= 0 {
		eligible = min(eligible, maxFromCluster)
	}
	if eligible < reqStandbys {
		ns, name := cr.GetNamespace(), cr.GetName()
		capNote := ""
		if hasMax && maxFromCluster >= 0 {
			capNote = fmt.Sprintf(", maxStandbyNamesFromCluster=%d", maxFromCluster)
		}
		detail := fmt.Sprintf(
			"%s/%s cnpg synchronous standby quorum stall risk (readyInstances=%d, eligibleStandbys=%d, requiredStandbys=%d%s, dataDurability=%q; writes may freeze)",
			ns, name, ready, eligible, reqStandbys, capNote, durability)
		emit(ns, name,
			cnpgBarmanReasonSyncStandbyQuorumStall,
			"CNPGSyncStandbyQuorumStall",
			"critical",
			detail,
			"Restore standby readiness, raise maxStandbyNamesFromCluster if capped below number, or temporarily switch spec.postgresql.synchronous.dataDurability from required to preferred if writes are frozen.",
			cnpgClusterObjRef(cr))
	}
}

func hasNonEmptyString(vals []string) bool {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return true
		}
	}
	return false
}

func isCNPGBarmanRuntimeReason(_ string, lv []string) bool {
	if len(lv) < 3 {
		return false
	}
	switch lv[2] {
	case cnpgBarmanReasonPluginDeploymentMissing,
		cnpgBarmanReasonPluginNotReady,
		cnpgBarmanReasonPluginEndpointsNotReady,
		cnpgBarmanReasonTLSCertExpired,
		cnpgBarmanReasonTLSCertExpiring,
		cnpgBarmanReasonTLSCertInvalid:
		return true
	default:
		return false
	}
}

func isCNPGBarmanObjectStoreReason(_ string, lv []string) bool {
	if len(lv) < 3 {
		return false
	}
	switch lv[2] {
	case cnpgBarmanReasonObjectStoreMissing,
		cnpgBarmanReasonSecretMissing,
		cnpgBarmanReasonSecretKeyMissing:
		return true
	default:
		return false
	}
}

func (p *postgresWALArchiveGuardCheck) auditCNPGBarmanObjectStores(
	ctx context.Context,
	sc *probefw.SweepContext,
	barmanRep *probefw.SweepReport,
	pluginUsers []*unstructured.Unstructured,
	pluginUserRefs map[string]string,
	lookupSecret func(ns, name string) cnpgSecretLookup,
	emit cnpgBarmanEmitFn,
	carryReasons cnpgBarmanCarryFn,
) {
	stores, err := p.SafeAllUnstructured(ctx, k8smeta.GVRBarmanObjectStore)
	objectStoreSkip := false
	switch {
	case kube.IsCRDAbsent(err):
		sc.Log.V(1).Info("barmancloud.cnpg.io/v1 ObjectStore CRD absent — skipping ObjectStore audit")
		objectStoreSkip = true
	case apierrors.IsForbidden(err):
		sc.Log.V(1).Info("barmancloud.cnpg.io/v1 ObjectStore list skipped (403)", "error", err)
		barmanRep.CarryLedgerTo(&p.emittedCNPGBarman, "objectstore list forbidden (403)", &sc.Report, isCNPGBarmanObjectStoreReason)
		objectStoreSkip = true
	case err != nil:
		sc.Log.Info("WARN: barmancloud.cnpg.io/v1 ObjectStore list failed — carrying ObjectStore gauges", "error", err)
		barmanRep.CarryLedgerTo(&p.emittedCNPGBarman, "objectstore list error", &sc.Report, isCNPGBarmanObjectStoreReason)
		objectStoreSkip = true
	}

	storesByKey := make(map[string]*unstructured.Unstructured, len(stores))
	for i := range stores {
		st := &stores[i]
		if st.GetDeletionTimestamp() != nil {
			continue
		}
		storesByKey[st.GetNamespace()+"/"+st.GetName()] = st
	}

	for _, cr := range pluginUsers {
		ns, name := cr.GetNamespace(), cr.GetName()
		objName := pluginUserRefs[ns+"/"+name]
		ref := cnpgClusterObjRef(cr)
		if objName == "" {
			emit(ns, name,
				cnpgBarmanReasonObjectStoreRefEmpty,
				"CNPGBarmanObjectStoreRefEmpty",
				"warning",
				fmt.Sprintf("%s/%s cnpg barman-cloud plugin missing parameters.barmanObjectName", ns, name),
				"Set spec.plugins[name=barman-cloud.cloudnative-pg.io].parameters.barmanObjectName to a valid ObjectStore in the cluster namespace.",
				ref)
			continue
		}
		if objectStoreSkip {
			continue
		}
		store := storesByKey[ns+"/"+objName]
		if store == nil {
			emit(ns, name,
				cnpgBarmanReasonObjectStoreMissing,
				"CNPGBarmanObjectStoreMissing",
				"critical",
				fmt.Sprintf("%s/%s cnpg barman-cloud plugin references missing ObjectStore %s/%s", ns, name, ns, objName),
				"Create or restore the referenced barmancloud.cnpg.io/v1 ObjectStore before WAL archiving backs up pg_wal.",
				ref)
			continue
		}

		// Verify referenced credential Secret names & key names exist (never inspect values).
		secretReadWhy := ""
		for _, sref := range extractBarmanObjectStoreSecretRefs(store.Object) {
			res := lookupSecret(ns, sref.name)
			switch {
			case res.forbidden:
				if secretReadWhy == "" {
					secretReadWhy = "secret get forbidden (403)"
				}
				continue
			case res.failed:
				secretReadWhy = "secret get error"
				continue
			case res.notFound:
				emit(ns, name,
					cnpgBarmanReasonSecretMissing,
					"CNPGBarmanSecretMissing",
					"critical",
					fmt.Sprintf("%s/%s ObjectStore %q (%s) references missing Secret %s/%s",
						ns, name, objName, sref.field, ns, sref.name),
					"Restore the S3/R2 credential Secret referenced by the barmancloud.cnpg.io/v1 ObjectStore.",
					ref)
			case res.secret != nil && sref.key != "":
				if !secretHasKey(res.secret, sref.key) {
					emit(ns, name,
						cnpgBarmanReasonSecretKeyMissing,
						"CNPGBarmanSecretKeyMissing",
						"critical",
						fmt.Sprintf("%s/%s ObjectStore %q (%s) Secret %s/%s missing required key %q",
							ns, name, objName, sref.field, ns, sref.name, sref.key),
						"Ensure the credential Secret contains all expected key names referenced by the ObjectStore spec.",
						ref)
				}
			}
		}
		if secretReadWhy != "" {
			carryReasons(ns, name, secretReadWhy, cnpgBarmanReasonSecretMissing, cnpgBarmanReasonSecretKeyMissing)
		}
	}
}

func (p *postgresWALArchiveGuardCheck) auditCNPGBarmanPluginRuntime(
	ctx context.Context,
	sc *probefw.SweepContext,
	pluginUsers []*unstructured.Unstructured,
	pluginDeps []appsv1.Deployment,
	lookupSecret func(ns, name string) cnpgSecretLookup,
	emit cnpgBarmanEmitFn,
	carryReasons cnpgBarmanCarryFn,
) {
	if len(pluginDeps) == 0 {
		for _, cr := range pluginUsers {
			ns, name := cr.GetNamespace(), cr.GetName()
			emit(ns, name,
				cnpgBarmanReasonPluginDeploymentMissing,
				"CNPGBarmanPluginMissing",
				"critical",
				fmt.Sprintf("%s/%s cnpg uses %s plugin but no plugin-barman-cloud Deployment was found",
					ns, name, cnpgBarmanPluginName),
				"Verify the plugin-barman-cloud Deployment is installed and running in cnpg-system.",
				cnpgClusterObjRef(cr))
		}
		return
	}

	slicesList, sliceErr := p.AllEndpointSlices(ctx)
	if sliceErr != nil {
		sc.Log.V(1).Info("cnpg barman endpointslices list failed — skipping endpoint readiness check", "error", sliceErr)
	}
	servicesList, svcErr := p.AllServices(ctx)
	if svcErr != nil {
		sc.Log.V(1).Info("cnpg barman services list failed — skipping service readiness check", "error", svcErr)
	}

	checkedTLSSecrets := make(map[string]bool)
	for i := range pluginDeps {
		dep := &pluginDeps[i]
		depRef := corev1.ObjectReference{
			APIVersion: "apps/v1",
			Kind:       "Deployment",
			Namespace:  dep.Namespace,
			Name:       dep.Name,
			UID:        dep.UID,
		}
		desired := int32(1)
		if dep.Spec.Replicas != nil {
			desired = *dep.Spec.Replicas
		}
		if desired > 0 && dep.Status.ReadyReplicas < desired {
			emit(dep.Namespace, dep.Name,
				cnpgBarmanReasonPluginNotReady,
				"CNPGBarmanPluginNotReady",
				"critical",
				fmt.Sprintf("%s/%s plugin-barman-cloud Deployment readyReplicas=%d < desired=%d",
					dep.Namespace, dep.Name, dep.Status.ReadyReplicas, desired),
				"Inspect plugin-barman-cloud pod logs, events, and mTLS secret mounts; WAL archiving stalls while the plugin is down.",
				depRef)
		}

		if desired > 0 {
			switch {
			case sliceErr != nil:
				why := "endpointslices list error"
				if apierrors.IsForbidden(sliceErr) {
					why = "endpointslices list forbidden (403)"
				}
				carryReasons(dep.Namespace, dep.Name, why, cnpgBarmanReasonPluginEndpointsNotReady)
			case barmanPluginEndpointsUnready(dep.Namespace, servicesList, slicesList, svcErr == nil):
				emit(dep.Namespace, dep.Name,
					cnpgBarmanReasonPluginEndpointsNotReady,
					"CNPGBarmanPluginEndpointsNotReady",
					"critical",
					fmt.Sprintf("%s/%s plugin-barman-cloud Service has 0 Ready EndpointSlice addresses",
						dep.Namespace, dep.Name),
					"Verify plugin-barman-cloud pod readiness probes and Service selector matching.",
					depRef)
			case svcErr != nil:
				why := "services list error"
				if apierrors.IsForbidden(svcErr) {
					why = "services list forbidden (403)"
				}
				carryReasons(dep.Namespace, dep.Name, why, cnpgBarmanReasonPluginEndpointsNotReady)
			}
		}

		for _, secName := range cnpgBarmanPluginTLSSecrets {
			p.auditBarmanTLSSecret(dep.Namespace, secName, sc.Now, checkedTLSSecrets, lookupSecret, emit, carryReasons)
		}
	}

	// Also inspect barman-cloud-client-tls in each plugin-using cluster's namespace
	// if it lives alongside the CNPG cluster rather than only in pluginNS.
	for _, cr := range pluginUsers {
		p.auditBarmanTLSSecret(cr.GetNamespace(), "barman-cloud-client-tls", sc.Now, checkedTLSSecrets, lookupSecret, emit, carryReasons)
	}
}

func (p *postgresWALArchiveGuardCheck) auditBarmanTLSSecret(
	ns, secretName string,
	now time.Time,
	checked map[string]bool,
	lookupSecret func(ns, name string) cnpgSecretLookup,
	emit cnpgBarmanEmitFn,
	carryReasons cnpgBarmanCarryFn,
) {
	k := ns + "/" + secretName
	if checked[k] {
		return
	}
	checked[k] = true

	res := lookupSecret(ns, secretName)
	if res.forbidden || res.failed {
		why := "tls secret get error"
		if res.forbidden {
			why = "tls secret get forbidden (403)"
		}
		carryReasons(ns, secretName, why,
			cnpgBarmanReasonTLSCertExpired,
			cnpgBarmanReasonTLSCertExpiring,
			cnpgBarmanReasonTLSCertInvalid)
		return
	}
	if res.notFound || res.secret == nil {
		return
	}
	crtBytes := res.secret.Data["tls.crt"]
	if len(crtBytes) == 0 {
		return
	}
	notAfter, err := earliestCertNotAfter(crtBytes)
	secRef := corev1.ObjectReference{
		APIVersion: "v1",
		Kind:       "Secret",
		Namespace:  ns,
		Name:       secretName,
		UID:        res.secret.UID,
	}
	if err != nil {
		emit(ns, secretName,
			cnpgBarmanReasonTLSCertInvalid,
			"CNPGBarmanTLSCertInvalid",
			"critical",
			fmt.Sprintf("%s/%s plugin-barman-cloud TLS Secret has unparseable tls.crt (%v)", ns, secretName, err),
			"Inspect cert-manager Certificate and reissue the plugin-barman-cloud mTLS Secret.",
			secRef)
		return
	}
	if now.After(notAfter) {
		emit(ns, secretName,
			cnpgBarmanReasonTLSCertExpired,
			"CNPGBarmanTLSCertExpired",
			"critical",
			fmt.Sprintf("%s/%s plugin-barman-cloud mTLS cert EXPIRED at %s (gRPC WAL archiving broken)",
				ns, secretName, notAfter.UTC().Format(time.RFC3339)),
			"Trigger cert-manager renewal for the plugin-barman-cloud mTLS Certificate and verify plugin/CNPG reload.",
			secRef)
		return
	}
	remaining := notAfter.Sub(now)
	if remaining < cnpgBarmanTLSExpiryWarnWindow {
		emit(ns, secretName,
			cnpgBarmanReasonTLSCertExpiring,
			"CNPGBarmanTLSCertExpiring",
			"warning",
			fmt.Sprintf("%s/%s plugin-barman-cloud mTLS cert expires in %.1fd (%s)",
				ns, secretName, remaining.Hours()/24.0, notAfter.UTC().Format(time.RFC3339)),
			"Verify cert-manager auto-renewal for the plugin-barman-cloud mTLS Certificate before expiry stalls WAL archiving.",
			secRef)
	}
}

func (p *postgresWALArchiveGuardCheck) findBarmanPluginDeployments(ctx context.Context) ([]appsv1.Deployment, error) {
	deps, err := p.AllDeployments(ctx)
	if err != nil {
		return nil, err
	}
	var out []appsv1.Deployment
	for i := range deps {
		d := &deps[i]
		if d.DeletionTimestamp != nil {
			continue
		}
		if isBarmanPluginDeployment(d) {
			out = append(out, *d)
		}
	}
	slices.SortFunc(out, func(a, b appsv1.Deployment) int {
		if a.Namespace != b.Namespace {
			return strings.Compare(a.Namespace, b.Namespace)
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out, nil
}

func isBarmanPluginDeployment(d *appsv1.Deployment) bool {
	if strings.Contains(strings.ToLower(d.Name), "barman-cloud") {
		return true
	}
	for _, key := range []string{"app.kubernetes.io/name", "app"} {
		v := strings.ToLower(d.Labels[key])
		if v == "plugin-barman-cloud" || v == "barman-cloud" {
			return true
		}
	}
	return false
}

func barmanPluginEndpointsUnready(
	ns string,
	services []corev1.Service,
	epsList []discoveryv1.EndpointSlice,
	haveServices bool,
) bool {
	barmanServices := map[string]bool{}
	if haveServices {
		for i := range services {
			svc := &services[i]
			if svc.Namespace == ns && strings.Contains(strings.ToLower(svc.Name), "barman-cloud") {
				barmanServices[svc.Name] = true
			}
		}
	}
	readyBySvc := map[string]int{}
	seenSliceForSvc := map[string]bool{}
	for i := range epsList {
		es := &epsList[i]
		if es.Namespace != ns {
			continue
		}
		svcName := es.Labels[discoveryv1.LabelServiceName]
		if svcName == "" {
			continue
		}
		if !barmanServices[svcName] && !strings.Contains(strings.ToLower(svcName), "barman-cloud") {
			continue
		}
		seenSliceForSvc[svcName] = true
		for _, ep := range es.Endpoints {
			if ep.Conditions.Ready == nil || *ep.Conditions.Ready {
				if len(ep.Addresses) > 0 {
					readyBySvc[svcName] += len(ep.Addresses)
				}
			}
		}
	}
	if len(barmanServices) == 0 && len(seenSliceForSvc) == 0 {
		return false
	}
	for svcName := range barmanServices {
		if readyBySvc[svcName] == 0 {
			return true
		}
	}
	for svcName := range seenSliceForSvc {
		if readyBySvc[svcName] == 0 {
			return true
		}
	}
	return false
}

func cnpgBarmanPluginObjectName(cr *unstructured.Unstructured) (string, bool) {
	plugins, ok := k8smeta.NestedSlice(cr.Object, "spec", "plugins")
	if !ok {
		return "", false
	}
	for _, raw := range plugins {
		pm, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		name, _ := k8smeta.NestedString(pm, "name")
		if name != cnpgBarmanPluginName {
			continue
		}
		if enabled, hasEnabled := k8smeta.NestedBool(pm, "enabled"); hasEnabled && !enabled {
			continue
		}
		objName, _ := k8smeta.NestedString(pm, "parameters", "barmanObjectName")
		return strings.TrimSpace(objName), true
	}
	return "", false
}

func extractBarmanObjectStoreSecretRefs(obj map[string]any) []cnpgBarmanSecretKeyRef {
	cfg, ok := k8smeta.NestedMap(obj, "spec", "configuration")
	if !ok {
		return nil
	}
	var refs []cnpgBarmanSecretKeyRef
	addRef := func(field string, path ...string) {
		m, ok := k8smeta.NestedMap(cfg, path...)
		if !ok {
			return
		}
		name, _ := k8smeta.NestedString(m, "name")
		key, _ := k8smeta.NestedString(m, "key")
		name = strings.TrimSpace(name)
		key = strings.TrimSpace(key)
		if name != "" {
			refs = append(refs, cnpgBarmanSecretKeyRef{field: field, name: name, key: key})
		}
	}
	// S3 / R2 credentials.
	addRef("s3Credentials.accessKeyId", "s3Credentials", "accessKeyId")
	addRef("s3Credentials.secretAccessKey", "s3Credentials", "secretAccessKey")
	addRef("s3Credentials.sessionToken", "s3Credentials", "sessionToken")
	addRef("s3Credentials.region", "s3Credentials", "region")
	// Azure credentials.
	addRef("azureCredentials.connectionString", "azureCredentials", "connectionString")
	addRef("azureCredentials.storageAccount", "azureCredentials", "storageAccount")
	addRef("azureCredentials.storageKey", "azureCredentials", "storageKey")
	addRef("azureCredentials.storageSasToken", "azureCredentials", "storageSasToken")
	// Google credentials & custom endpoint CA.
	addRef("googleCredentials.applicationCredentials", "googleCredentials", "applicationCredentials")
	addRef("endpointCA", "endpointCA")
	return refs
}

func secretHasKey(sec *corev1.Secret, key string) bool {
	if sec == nil {
		return false
	}
	if _, ok := sec.Data[key]; ok {
		return true
	}
	if _, ok := sec.StringData[key]; ok {
		return true
	}
	return false
}

func earliestCertNotAfter(pemBytes []byte) (time.Time, error) {
	var earliest time.Time
	parsed := 0
	rest := pemBytes
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return time.Time{}, fmt.Errorf("parse x509 cert: %w", err)
		}
		parsed++
		if earliest.IsZero() || cert.NotAfter.Before(earliest) {
			earliest = cert.NotAfter
		}
	}
	if parsed == 0 {
		return time.Time{}, errors.New("no CERTIFICATE PEM blocks found")
	}
	return earliest, nil
}

func cnpgClusterObjRef(cr *unstructured.Unstructured) corev1.ObjectReference {
	return corev1.ObjectReference{
		APIVersion: "postgresql.cnpg.io/v1",
		Kind:       "Cluster",
		Namespace:  cr.GetNamespace(),
		Name:       cr.GetName(),
		UID:        cr.GetUID(),
	}
}
