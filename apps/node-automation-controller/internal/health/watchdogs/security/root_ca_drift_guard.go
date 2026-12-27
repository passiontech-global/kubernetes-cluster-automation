// root_ca_drift_guard.go — health check "root-ca-drift-guard" (+ P0-4
// front-proxy/aggregation CA expiry guard & opt-in kube-root-ca.crt self-heal).
//
// Capabilities:
//  1. Active namespace kube-root-ca.crt drift detection: verifies every Active
//     (non-Terminating) namespace carries a kube-root-ca.crt ConfigMap whose
//     trimmed data["ca.crt"] SHA-256 matches kube-system/kube-root-ca.crt.
//  2. Front-proxy / aggregation CA trust-chain guard: parses
//     kube-system/extension-apiserver-authentication keys
//     requestheader-client-ca-file and client-ca-file as X.509 PEM bundles,
//     emitting node_automation_front_proxy_ca_drift{reason} when unparseable or
//     when earliest NotAfter is < 30d (warning) / < 7d (critical).
//  3. Opt-in kube-root-ca.crt self-heal (NODE_AUTOMATION_ROOT_CA_HEAL_ENABLED,
//     default false): for Active namespaces drifted >= 5m, verifies dual-source
//     proof (kube-system/kube-root-ca.crt parses as valid non-expired CA AND
//     cryptographically matches /var/run/secrets/kubernetes.io/serviceaccount/ca.crt)
//     before heal.CreateObject/heal.PatchObject, capped at 10 namespaces/sweep,
//     1h per-namespace cooldown, respecting dry-run & maintenance mutex.
package security

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	json "encoding/json/v2"
	"encoding/pem"
	"errors"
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

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameRootCADriftGuard is the registry check name for root-ca-drift-guard.
	CheckNameRootCADriftGuard = "root-ca-drift-guard"

	// EnvRootCAHealEnabled opts into dual-source-verified kube-root-ca.crt self-healing.
	EnvRootCAHealEnabled = "NODE_AUTOMATION_ROOT_CA_HEAL_ENABLED"

	rootCAConfigMapName        = "kube-root-ca.crt"
	rootCAReferenceNS          = "kube-system"
	rootCAMissingMinAge        = 2 * time.Minute
	rootCAHealMinAge           = 5 * time.Minute
	rootCAHealCooldown         = time.Hour
	rootCAHealMaxPerSweep      = 10
	rootCAMountedCAPath        = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	rootCAEventReason          = "RootCADrift"
	frontProxyAuthConfigMap    = "extension-apiserver-authentication"
	frontProxyEventReason      = "FrontProxyCADrift"
	frontProxyWarnHorizon      = 30 * 24 * time.Hour
	frontProxyCriticalHorizon  = 7 * 24 * time.Hour
	rootCAEventCooldown        = time.Hour
	rootCAMaxEventsSweep       = 10
	rootCAReasonMissing        = "missing"
	rootCAReasonEmpty          = "empty"
	rootCAReasonMismatch       = "hash_mismatch"
	frontProxyKeyRequestHeader = "requestheader-client-ca-file"
	frontProxyKeyClientCA      = "client-ca-file"
)

var (
	rootCADriftGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_root_ca_drift",
		Help: "1 while an active namespace has a missing, empty, or SHA-256-mismatched kube-root-ca.crt ConfigMap.",
	}, []string{"namespace", "reason"})

	frontProxyCADriftGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_front_proxy_ca_drift",
		Help: "1 while kube-system/extension-apiserver-authentication CA bundles are unparseable or within 30d/7d of NotAfter expiry.",
	}, []string{"reason"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(rootCADriftGauge)
	ctrlmetrics.Registry.MustRegister(frontProxyCADriftGauge)
}

type rootCADriftGuardCheck struct {
	healEnabled       bool
	frontProxyEmitted state.GaugeLedger[string]
}

// NewRootCADriftGuardCheck constructs the root-ca-drift-guard check,
// resolving NODE_AUTOMATION_ROOT_CA_HEAL_ENABLED once at construction.
func NewRootCADriftGuardCheck(d *probefw.Deps) probefw.Check {
	return newRootCADriftGuardCheck(d, envx.Gate(EnvRootCAHealEnabled, false), &probefw.HeavyCadence{
		Interval:   probefw.HeavyScanInterval,
		StaggerKey: CheckNameRootCADriftGuard,
	})
}

func newRootCADriftGuardCheck(d *probefw.Deps, healEnabled bool, cadence *probefw.HeavyCadence) probefw.Check {
	c := &rootCADriftGuardCheck{
		healEnabled: healEnabled,
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:            CheckNameRootCADriftGuard,
		Gauge:           rootCADriftGauge,
		WhyPrefix:       "kube-root-ca.crt drift: ",
		EventCooldown:   rootCAEventCooldown,
		EventMaxSweep:   rootCAMaxEventsSweep,
		FirstSeenMinAge: rootCAMissingMinAge,
		HeavyCadence:    cadence,
		Run:             c.run,
	})
}

type rootCAHealCandidate struct {
	ns     *corev1.Namespace
	cm     *corev1.ConfigMap
	reason string
}

func (c *rootCADriftGuardCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameRootCADriftGuard)

	// Run extension-apiserver-authentication validation independently of kube-root-ca.crt.
	fpBlocked, fpCarryReason, fpInfraErr := c.checkFrontProxyCA(ctx, sc)

	refCM, err := sc.Deps.GetConfigMap(ctx, rootCAReferenceNS, rootCAConfigMapName)
	if err != nil {
		if apierrors.IsNotFound(err) {
			sc.Log.V(1).Info("kube-system/kube-root-ca.crt absent — root CA drift check skipped")
			if fpInfraErr != nil {
				return sc.CarryInfraFinish(fpCarryReason, fpInfraErr)
			}
			if fpBlocked {
				return sc.CarryFinish(fpCarryReason)
			}
			return sc.Finish()
		}
		if apierrors.IsForbidden(err) {
			sc.Log.V(1).Info("kube-system/kube-root-ca.crt unreadable (403) — carrying held state", "error", err)
			if fpInfraErr != nil {
				return sc.CarryInfraFinish(fpCarryReason, fpInfraErr)
			}
			return sc.CarryFinish("kube-root-ca.crt unreadable (403)")
		}
		return sc.CarryInfraFinish("root-ca check error", fmt.Errorf("get %s/%s: %w", rootCAReferenceNS, rootCAConfigMapName, err))
	}

	refRaw := refCM.Data["ca.crt"]
	refTrimmed := strings.TrimSpace(refRaw)
	if refTrimmed == "" {
		sc.Log.V(1).Info("kube-system/kube-root-ca.crt ca.crt empty — root CA drift check skipped")
		if fpInfraErr != nil {
			return sc.CarryInfraFinish(fpCarryReason, fpInfraErr)
		}
		if fpBlocked {
			return sc.CarryFinish(fpCarryReason)
		}
		return sc.Finish()
	}
	expectedHash := rootCAHashSHA256(refTrimmed)

	cms, err := kube.ListAll(ctx,
		metav1.ListOptions{
			FieldSelector:   "metadata.name=" + rootCAConfigMapName,
			Limit:           kube.DefaultListPageSize,
			ResourceVersion: "0",
		},
		kube.ConfigMaps(sc.Deps.CS, metav1.NamespaceAll))
	if err != nil {
		if apierrors.IsForbidden(err) {
			sc.Log.V(1).Info("cluster-wide kube-root-ca.crt list skipped (403)", "error", err)
			if fpInfraErr != nil {
				return sc.CarryInfraFinish(fpCarryReason, fpInfraErr)
			}
			return sc.CarryFinish("configmaps list forbidden (403)")
		}
		return sc.CarryInfraFinish("root-ca check error", fmt.Errorf("list %s configmaps: %w", rootCAConfigMapName, err))
	}

	cmByNS := make(map[string]*corev1.ConfigMap, len(cms))
	for i := range cms {
		cm := &cms[i]
		// Re-filter in code because fake clientsets ignore FieldSelector.
		if cm.Name != rootCAConfigMapName || cm.DeletionTimestamp != nil {
			continue
		}
		cmByNS[cm.Namespace] = cm
	}

	namespaces, err := sc.Deps.AllNamespaces(ctx)
	if err != nil {
		return sc.CarryInfraFinish("root-ca check error", fmt.Errorf("list namespaces: %w", err))
	}
	// Clone the shared snapshot slice before sorting so concurrent
	// sweep checks reading AllNamespaces never race on it.
	nsList := slices.Clone(namespaces)
	slices.SortFunc(nsList, func(a, b corev1.Namespace) int {
		return cmp.Compare(a.Name, b.Name)
	})

	var healCandidates []rootCAHealCandidate

	for i := range nsList {
		ns := &nsList[i]
		if ns.DeletionTimestamp != nil || ns.Status.Phase == corev1.NamespaceTerminating {
			continue
		}
		if ns.Name == rootCAReferenceNS {
			continue
		}

		cm, ok := cmByNS[ns.Name]
		var reason, detail string
		switch {
		case !ok:
			if c.healEnabled {
				sc.PersistedSilent("heal/"+ns.Name, rootCAHealMinAge)
			}
			if !k8sevents.AgeAtLeast(ns.CreationTimestamp.Time, sc.Now, rootCAMissingMinAge) {
				continue
			}
			reason = rootCAReasonMissing
			detail = ns.Name + " (missing)"
		default:
			trimmed := strings.TrimSpace(cm.Data["ca.crt"])
			if trimmed == "" {
				reason = rootCAReasonEmpty
				detail = ns.Name + " (empty ca.crt)"
			} else if actualHash := rootCAHashSHA256(trimmed); actualHash != expectedHash {
				reason = rootCAReasonMismatch
				detail = fmt.Sprintf("%s (sha256=%s want=%s)", ns.Name, actualHash[:12], expectedHash[:12])
			}
		}
		if reason == "" {
			continue
		}

		if c.healEnabled && sc.PersistedSilent("heal/"+ns.Name, rootCAHealMinAge) {
			healCandidates = append(healCandidates, rootCAHealCandidate{
				ns:     ns,
				cm:     cm,
				reason: reason,
			})
		}

		tupleKey := ns.Name + "/" + reason
		// Gate empty & hash_mismatch behind a 2m persistence window
		// (matching rootCAMissingMinAge) so mid-rotation kube-root-ca.crt
		// propagation sweeps do not false-alarm.
		if reason == rootCAReasonEmpty || reason == rootCAReasonMismatch {
			if !sc.Persisted(tupleKey) {
				continue
			}
		}
		sc.Emit(tupleKey, []string{ns.Name, reason}, detail)

		if !sc.Events.Capped() {
			cooldownKey := "root-ca." + ns.Name + "." + reason
			note := fmt.Sprintf("Namespace %s has drifted %s ConfigMap compared to %s/%s: %s",
				ns.Name, rootCAConfigMapName, rootCAReferenceNS, rootCAConfigMapName, detail)
			sc.Events.Emit(ctx, cooldownKey, k8sevents.WarningEvent{
				Namespace: metav1.NamespaceDefault,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Namespace",
					Name:       ns.Name,
					UID:        ns.UID,
				},
				Reason: rootCAEventReason,
				Note:   note,
			})
		}
	}

	if c.healEnabled && len(healCandidates) > 0 {
		c.healDriftedNamespaces(ctx, sc, refRaw, refTrimmed, healCandidates)
	}

	if fpInfraErr != nil {
		sc.Report.InfraErr(fpInfraErr)
	}
	res := sc.Finish()
	if fpBlocked && res.Pass && len(c.frontProxyEmitted.Last()) > 0 {
		// Safety net if Finish() saw no root-ca findings while front-proxy held alerts exist.
		res.Pass = false
	}
	return res
}

func (c *rootCADriftGuardCheck) checkFrontProxyCA(ctx context.Context, sc *probefw.SweepContext) (blocked bool, carryReason string, infraErr error) {
	c.frontProxyEmitted.Begin()
	cm, err := sc.Deps.GetConfigMap(ctx, rootCAReferenceNS, frontProxyAuthConfigMap)
	if err != nil {
		if apierrors.IsNotFound(err) {
			c.frontProxyEmitted.Prune(frontProxyCADriftGauge.DeleteLabelValues)
			return false, "", nil
		}
		// Preserve previously emitted front-proxy metrics when ConfigMap GET fails.
		last := c.frontProxyEmitted.Last()
		for _, k := range slices.Sorted(maps.Keys(last)) {
			lv := last[k]
			frontProxyCADriftGauge.WithLabelValues(lv...).Set(1)
			c.frontProxyEmitted.Emit(k, lv...)
			sc.Report.Find("front-proxy CA: " + k)
		}
		c.frontProxyEmitted.Prune(frontProxyCADriftGauge.DeleteLabelValues)
		if apierrors.IsForbidden(err) {
			sc.Log.V(1).Info("kube-system/extension-apiserver-authentication unreadable (403)", "error", err)
			return true, "extension-apiserver-authentication unreadable (403)", nil
		}
		return true, "front-proxy CA read error", fmt.Errorf("get %s/%s: %w", rootCAReferenceNS, frontProxyAuthConfigMap, err)
	}

	specs := []struct {
		key    string
		prefix string
	}{
		{key: frontProxyKeyRequestHeader, prefix: "requestheader_client_ca"},
		{key: frontProxyKeyClientCA, prefix: "client_ca"},
	}

	for _, sp := range specs {
		raw, present := cm.Data[sp.key]
		if !present {
			continue
		}
		certs, perr := parseX509PEMBundle([]byte(raw))
		if perr != nil {
			reason := sp.prefix + "_unparseable"
			detail := fmt.Sprintf("%s/%s key %s unparseable: %v", rootCAReferenceNS, frontProxyAuthConfigMap, sp.key, perr)
			c.emitFrontProxyFinding(ctx, sc, cm, reason, detail)
			continue
		}
		earliest := earliestNotAfter(certs)
		remaining := earliest.Sub(sc.Now)
		switch {
		case remaining < frontProxyCriticalHorizon:
			reason := sp.prefix + "_expiring_critical"
			detail := fmt.Sprintf("%s/%s key %s earliest NotAfter in %s (<7d, critical)", rootCAReferenceNS, frontProxyAuthConfigMap, sp.key, remaining.Truncate(time.Hour))
			c.emitFrontProxyFinding(ctx, sc, cm, reason, detail)
		case remaining < frontProxyWarnHorizon:
			reason := sp.prefix + "_expiring_warning"
			detail := fmt.Sprintf("%s/%s key %s earliest NotAfter in %s (<30d, warning)", rootCAReferenceNS, frontProxyAuthConfigMap, sp.key, remaining.Truncate(time.Hour))
			c.emitFrontProxyFinding(ctx, sc, cm, reason, detail)
		}
	}

	c.frontProxyEmitted.Prune(frontProxyCADriftGauge.DeleteLabelValues)
	return false, "", nil
}

func (c *rootCADriftGuardCheck) emitFrontProxyFinding(
	ctx context.Context,
	sc *probefw.SweepContext,
	cm *corev1.ConfigMap,
	reason, detail string,
) {
	c.frontProxyEmitted.Set(frontProxyCADriftGauge, 1, reason, reason)
	sc.Report.Find(detail)
	if sc.Events != nil && !sc.Events.Capped() && cm != nil {
		sc.Events.Emit(ctx, "front-proxy-ca."+reason, k8sevents.WarningEvent{
			Namespace: cm.Namespace,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "ConfigMap",
				Namespace:  cm.Namespace,
				Name:       cm.Name,
				UID:        cm.UID,
			},
			Reason: frontProxyEventReason,
			Note:   detail,
		})
	}
}

func (c *rootCADriftGuardCheck) healDriftedNamespaces(
	ctx context.Context,
	sc *probefw.SweepContext,
	refRaw, refTrimmed string,
	candidates []rootCAHealCandidate,
) {
	if err := verifyDualSourceCAProof(sc.Deps.ReadFile, refTrimmed, sc.Now); err != nil {
		sc.Log.Info("skip kube-root-ca.crt self-heal: dual-source CA proof failed (fail closed)",
			"error", err)
		return
	}

	healed := 0
	for _, cand := range candidates {
		if healed >= rootCAHealMaxPerSweep {
			sc.Log.V(1).Info("root-ca-drift-guard reached max self-heals per sweep", "max", rootCAHealMaxPerSweep)
			break
		}
		if heal.ObjectSelfHealMode(ctx, cand.ns) != "" {
			continue
		}
		healKey := probefw.SelfHealKey(CheckNameRootCADriftGuard, cand.ns.Name)
		proceed, unverifiable := sc.Deps.HealAllowed(ctx, sc.Log, heal.GateOpts{
			Heals:    &sc.Deps.Heals,
			Key:      healKey,
			Cooldown: rootCAHealCooldown,
			Now:      sc.Now,
		})
		if unverifiable {
			sc.Deps.IncError(ctx)
			return
		}
		if !proceed {
			continue
		}

		var executed bool
		var err error
		if cand.reason == rootCAReasonMissing {
			desired := &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: cand.ns.Name,
					Name:      rootCAConfigMapName,
				},
				Data: map[string]string{"ca.crt": refRaw},
			}
			executed, err = heal.CreateObject(ctx, heal.MutationOpts{
				CS:            sc.Deps.CS,
				Obj:           desired,
				Action:        "create-root-ca",
				Now:           sc.Now,
				BudgetGranted: true,
				Policy:        sc.Deps.Policy,
			}, func(ctx context.Context) error {
				_, cerr := sc.Deps.CS.CoreV1().ConfigMaps(cand.ns.Name).Create(ctx, desired, metav1.CreateOptions{})
				return cerr
			})
		} else {
			patchBytes, merr := json.Marshal(map[string]any{
				"data": map[string]string{"ca.crt": refRaw},
			})
			if merr != nil {
				heal.ResolvePolicy(ctx, sc.Deps.Policy).RefundGrantForAction(ctx, "patch-root-ca", sc.Now)
				sc.Deps.IncError(ctx)
				sc.Log.Error(merr, "marshal kube-root-ca.crt patch failed", "namespace", cand.ns.Name)
				continue
			}
			executed, err = heal.PatchObject(ctx, heal.MutationOpts{
				CS:            sc.Deps.CS,
				Obj:           cand.cm,
				Action:        "patch-root-ca",
				Now:           sc.Now,
				BudgetGranted: true,
				FluxKind:      "ConfigMap",
				FluxKey:       "root-ca/" + cand.ns.Name,
				Policy:        sc.Deps.Policy,
			}, func(ctx context.Context) error {
				_, perr := sc.Deps.CS.CoreV1().ConfigMaps(cand.ns.Name).Patch(
					ctx, cand.cm.Name, types.MergePatchType, patchBytes, metav1.PatchOptions{})
				return perr
			})
		}
		if err != nil {
			if !apierrors.IsForbidden(err) && !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
				sc.Deps.IncError(ctx)
			}
			sc.Log.Error(err, "kube-root-ca.crt self-heal failed", "namespace", cand.ns.Name, "reason", cand.reason)
			continue
		}
		if executed {
			sc.Deps.Heals.Stamp(healKey, sc.Now)
			healed++
			sc.Log.Info("HEAL: synchronized kube-root-ca.crt from dual-source proof",
				"namespace", cand.ns.Name, "reason", cand.reason)
		}
	}
}

func verifyDualSourceCAProof(readFile func(string) ([]byte, error), refTrimmed string, now time.Time) error {
	refCerts, err := parseX509PEMBundle([]byte(refTrimmed))
	if err != nil {
		return fmt.Errorf("kube-system reference CA unparseable: %w", err)
	}
	for i, cert := range refCerts {
		if !cert.IsCA {
			return fmt.Errorf("kube-system reference cert[%d] is not a CA", i)
		}
		if !cert.NotAfter.After(now) {
			return fmt.Errorf("kube-system reference cert[%d] expired at %s", i, cert.NotAfter.UTC().Format(time.RFC3339))
		}
	}

	if readFile == nil {
		return errors.New("mounted ServiceAccount CA reader unavailable")
	}
	mountedBytes, err := readFile(rootCAMountedCAPath)
	if err != nil {
		return fmt.Errorf("read mounted SA CA %s: %w", rootCAMountedCAPath, err)
	}
	mountedCerts, err := parseX509PEMBundle(mountedBytes)
	if err != nil {
		return fmt.Errorf("mounted SA CA unparseable: %w", err)
	}
	for i, cert := range mountedCerts {
		if !cert.IsCA {
			return fmt.Errorf("mounted SA cert[%d] is not a CA", i)
		}
		if !cert.NotAfter.After(now) {
			return fmt.Errorf("mounted SA cert[%d] expired at %s", i, cert.NotAfter.UTC().Format(time.RFC3339))
		}
	}

	if !caBundlesEqual(refCerts, mountedCerts) {
		return errors.New("kube-system reference CA does not match mounted ServiceAccount CA")
	}
	return nil
}

func parseX509PEMBundle(raw []byte) ([]*x509.Certificate, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("empty PEM bundle")
	}
	var certs []*x509.Certificate
	rest := trimmed
	for len(rest) > 0 {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			if len(bytes.TrimSpace(rest)) > 0 {
				return nil, errors.New("trailing non-PEM data")
			}
			break
		}
		if blk.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("unexpected PEM block type %q", blk.Type)
		}
		cert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse X.509 certificate: %w", err)
		}
		certs = append(certs, cert)
		rest = bytes.TrimSpace(rest)
	}
	if len(certs) == 0 {
		return nil, errors.New("no X.509 CERTIFICATE blocks found")
	}
	return certs, nil
}

func earliestNotAfter(certs []*x509.Certificate) time.Time {
	earliest := certs[0].NotAfter
	for _, cert := range certs[1:] {
		if cert.NotAfter.Before(earliest) {
			earliest = cert.NotAfter
		}
	}
	return earliest
}

func caBundlesEqual(a, b []*x509.Certificate) bool {
	if len(a) != len(b) {
		return false
	}
	rawA := make([][]byte, len(a))
	for i, c := range a {
		rawA[i] = c.Raw
	}
	rawB := make([][]byte, len(b))
	for i, c := range b {
		rawB[i] = c.Raw
	}
	slices.SortFunc(rawA, bytes.Compare)
	slices.SortFunc(rawB, bytes.Compare)
	for i := range rawA {
		if !bytes.Equal(rawA[i], rawB[i]) {
			return false
		}
	}
	return true
}

func rootCAHashSHA256(trimmed string) string {
	sum := sha256.Sum256([]byte(trimmed))
	return hex.EncodeToString(sum[:])
}
