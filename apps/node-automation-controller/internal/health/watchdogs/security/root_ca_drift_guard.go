// root_ca_drift_guard.go — health check "root-ca-drift-guard":
// detect-only guard verifying every Active (non-Terminating) namespace carries
// a kube-root-ca.crt ConfigMap whose trimmed data["ca.crt"] SHA-256 matches
// kube-system/kube-root-ca.crt.
//
// Lists all kube-root-ca.crt ConfigMaps cluster-wide in one paged call using
// FieldSelector "metadata.name=kube-root-ca.crt", skipping missing ConfigMaps in
// newly created namespaces (< 2m old) to avoid false positives during namespace
// provisioning races.
package security

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	// CheckNameRootCADriftGuard is the registry check name for root-ca-drift-guard.
	CheckNameRootCADriftGuard = "root-ca-drift-guard"

	rootCAConfigMapName  = "kube-root-ca.crt"
	rootCAReferenceNS    = "kube-system"
	rootCAMissingMinAge  = 2 * time.Minute
	rootCAEventReason    = "RootCADrift"
	rootCAEventCooldown  = time.Hour
	rootCAMaxEventsSweep = 10
	rootCAReasonMissing  = "missing"
	rootCAReasonEmpty    = "empty"
	rootCAReasonMismatch = "hash_mismatch"
)

var rootCADriftGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_root_ca_drift",
	Help: "1 while an active namespace has a missing, empty, or SHA-256-mismatched kube-root-ca.crt ConfigMap.",
}, []string{"namespace", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(rootCADriftGauge)
}

// NewRootCADriftGuardCheck constructs the root-ca-drift-guard check.
func NewRootCADriftGuardCheck(d *probefw.Deps) probefw.Check {
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:            CheckNameRootCADriftGuard,
		Gauge:           rootCADriftGauge,
		WhyPrefix:       "kube-root-ca.crt drift: ",
		EventCooldown:   rootCAEventCooldown,
		EventMaxSweep:   rootCAMaxEventsSweep,
		FirstSeenMinAge: rootCAMissingMinAge,
		HeavyCadence: &probefw.HeavyCadence{
			Interval:   probefw.HeavyScanInterval,
			StaggerKey: CheckNameRootCADriftGuard,
		},
		Run: runRootCADriftGuard,
	})
}

func runRootCADriftGuard(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	refCM, err := sc.Deps.GetConfigMap(ctx, rootCAReferenceNS, rootCAConfigMapName)
	if err != nil {
		if apierrors.IsNotFound(err) {
			sc.Log.V(1).Info("kube-system/kube-root-ca.crt absent — root CA drift check skipped")
			return sc.Finish()
		}
		if apierrors.IsForbidden(err) {
			sc.Log.V(1).Info("kube-system/kube-root-ca.crt unreadable (403) — carrying held state", "error", err)
			return sc.CarryFinish("kube-root-ca.crt unreadable (403)")
		}
		return sc.CarryInfraFinish("root-ca check error", fmt.Errorf("get %s/%s: %w", rootCAReferenceNS, rootCAConfigMapName, err))
	}

	refTrimmed := strings.TrimSpace(refCM.Data["ca.crt"])
	if refTrimmed == "" {
		sc.Log.V(1).Info("kube-system/kube-root-ca.crt ca.crt empty — root CA drift check skipped")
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
				Namespace: ns.Name,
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

	return sc.Finish()
}

func rootCAHashSHA256(trimmed string) string {
	sum := sha256.Sum256([]byte(trimmed))
	return hex.EncodeToString(sum[:])
}
