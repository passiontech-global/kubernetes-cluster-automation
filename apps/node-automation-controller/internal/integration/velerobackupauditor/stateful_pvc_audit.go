// stateful_pvc_audit.go — P12c observe-only audit of Bound StatefulSet PVCs
// against active Velero Schedules (namespace + resource + label selectors)
// and CNPG ScheduledBackups, emitting node_automation_stateful_pvc_unbacked{
// namespace, pvc} while honoring passiontech.dev/backup-exempt="true".
package velerobackupauditor

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

var statefulPVCUnbackedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_stateful_pvc_unbacked",
	Help: "1 while a Bound StatefulSet PVC is not covered by any active Velero Schedule or CNPG ScheduledBackup (honors passiontech.dev/backup-exempt=\"true\").",
}, []string{"namespace", "pvc"})

func init() {
	ctrlmetrics.Registry.MustRegister(statefulPVCUnbackedGauge)
}

type veleroScheduleCoverage struct {
	ns               string
	includedNS       map[string]bool
	excludedNS       map[string]bool
	allNS            bool
	excludesPVCs     bool
	selectors        []labels.Selector
	hasEmptySelector bool
}

func extractVeleroScheduleCoverage(s *unstructured.Unstructured) veleroScheduleCoverage {
	cov := veleroScheduleCoverage{
		ns:         s.GetNamespace(),
		includedNS: map[string]bool{},
		excludedNS: map[string]bool{},
	}
	incNS := stringSliceAt(s.Object, "spec", "template", "includedNamespaces")
	if len(incNS) == 0 {
		cov.allNS = true
	} else {
		for _, n := range incNS {
			if n == "*" {
				cov.allNS = true
			} else {
				cov.includedNS[n] = true
			}
		}
	}
	for _, n := range stringSliceAt(s.Object, "spec", "template", "excludedNamespaces") {
		cov.excludedNS[n] = true
	}

	incRes := stringSliceAt(s.Object, "spec", "template", "includedResources")
	if len(incRes) > 0 {
		includesPVC := false
		for _, r := range incRes {
			rl := strings.ToLower(r)
			if rl == "*" || rl == "persistentvolumeclaims" || rl == "persistentvolumeclaims.v1" || rl == "pvcs" {
				includesPVC = true
				break
			}
		}
		if !includesPVC {
			cov.excludesPVCs = true
		}
	}
	for _, r := range stringSliceAt(s.Object, "spec", "template", "excludedResources") {
		rl := strings.ToLower(r)
		if rl == "*" || rl == "persistentvolumeclaims" || rl == "persistentvolumeclaims.v1" || rl == "pvcs" {
			cov.excludesPVCs = true
			break
		}
	}

	hadSelectorSpec := false
	if selMap, ok := k8smeta.NestedMap(s.Object, "spec", "template", "labelSelector"); ok && len(selMap) > 0 {
		hadSelectorSpec = true
		if sel := parseUnstructuredLabelSelector(selMap); sel != nil {
			cov.selectors = append(cov.selectors, sel)
		}
	}
	if orList, ok := k8smeta.NestedSlice(s.Object, "spec", "template", "orLabelSelectors"); ok {
		for _, item := range orList {
			if m, ok := item.(map[string]any); ok && len(m) > 0 {
				hadSelectorSpec = true
				if sel := parseUnstructuredLabelSelector(m); sel != nil {
					cov.selectors = append(cov.selectors, sel)
				}
			}
		}
	}
	if !hadSelectorSpec && len(cov.selectors) == 0 {
		cov.hasEmptySelector = true
	}
	return cov
}

func (c veleroScheduleCoverage) coversPVC(pvc *corev1.PersistentVolumeClaim, sts *appsv1.StatefulSet) bool {
	if c.excludesPVCs {
		return false
	}
	ns := pvc.Namespace
	if c.excludedNS[ns] {
		return false
	}
	if !c.allNS && !c.includedNS[ns] {
		return false
	}
	if c.hasEmptySelector {
		return true
	}
	for _, sel := range c.selectors {
		if sel.Matches(labels.Set(pvc.Labels)) {
			return true
		}
		if sts != nil {
			if sel.Matches(labels.Set(sts.Labels)) || sel.Matches(labels.Set(sts.Spec.Template.Labels)) {
				return true
			}
		}
	}
	return false
}

func stringSliceAt(obj map[string]any, fields ...string) []string {
	raw, ok := k8smeta.NestedSlice(obj, fields...)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

func parseUnstructuredLabelSelector(m map[string]any) labels.Selector {
	ls := &metav1.LabelSelector{}
	if ml, ok := m["matchLabels"].(map[string]any); ok && len(ml) > 0 {
		ls.MatchLabels = make(map[string]string, len(ml))
		for k, v := range ml {
			if sv, ok := v.(string); ok {
				ls.MatchLabels[k] = sv
			}
		}
	}
	if me, ok := m["matchExpressions"].([]any); ok && len(me) > 0 {
		for _, item := range me {
			em, ok := item.(map[string]any)
			if !ok {
				continue
			}
			key, _ := em["key"].(string)
			op, _ := em["operator"].(string)
			var vals []string
			if rawVals, ok := em["values"].([]any); ok {
				for _, rv := range rawVals {
					if sv, ok := rv.(string); ok {
						vals = append(vals, sv)
					}
				}
			}
			if key != "" && op != "" {
				ls.MatchExpressions = append(ls.MatchExpressions, metav1.LabelSelectorRequirement{
					Key:      key,
					Operator: metav1.LabelSelectorOperator(op),
					Values:   vals,
				})
			}
		}
	}
	sel, err := metav1.LabelSelectorAsSelector(ls)
	if err != nil {
		return nil
	}
	return sel
}

func (a *veleroBackupAuditor) auditUnbackedStatefulPVCs(
	ctx context.Context,
	log logr.Logger,
	veleroCov []veleroScheduleCoverage,
) error {
	a.seenUnbackedPVC.Begin()
	if a.cs == nil {
		a.seenUnbackedPVC.Prune(statefulPVCUnbackedGauge.DeleteLabelValues)
		return nil
	}

	stss, err := kube.ListAll(ctx,
		metav1.ListOptions{Limit: kube.DefaultListPageSize, ResourceVersion: "0"},
		kube.StatefulSets(a.cs, metav1.NamespaceAll))
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.V(1).Info("unbacked stateful PVC audit skipped (403 statefulsets)", "error", err)
			return nil
		}
		return fmt.Errorf("list statefulsets: %w", err)
	}
	if len(stss) == 0 {
		a.seenUnbackedPVC.Prune(statefulPVCUnbackedGauge.DeleteLabelValues)
		return nil
	}

	pvcs, err := kube.ListAll(ctx,
		metav1.ListOptions{Limit: kube.DefaultListPageSize, ResourceVersion: "0"},
		kube.PersistentVolumeClaims(a.cs, metav1.NamespaceAll))
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.V(1).Info("unbacked stateful PVC audit skipped (403 pvcs)", "error", err)
			return nil
		}
		return fmt.Errorf("list pvcs: %w", err)
	}

	stsByNS := make(map[string][]*appsv1.StatefulSet)
	for i := range stss {
		s := &stss[i]
		if s.DeletionTimestamp != nil {
			continue
		}
		stsByNS[s.Namespace] = append(stsByNS[s.Namespace], s)
	}

	for i := range pvcs {
		pvc := &pvcs[i]
		if pvc.DeletionTimestamp != nil || pvc.Status.Phase != corev1.ClaimBound {
			continue
		}
		sts := matchStatefulSetForPVC(pvc, stsByNS[pvc.Namespace])
		if sts == nil {
			continue
		}
		if isBackupExempt(pvc, sts) {
			continue
		}
		if isPVCCoveredByBackups(pvc, sts, veleroCov, a.cnpgCoveredClusters) {
			continue
		}
		k := pausedKey{namespace: pvc.Namespace, schedule: pvc.Name}
		a.seenUnbackedPVC.Set(statefulPVCUnbackedGauge, 1, k, pvc.Namespace, pvc.Name)
		log.Info("OBSERVE: Bound StatefulSet PVC is not covered by any active Velero Schedule or CNPG ScheduledBackup",
			"namespace", pvc.Namespace, "pvc", pvc.Name, "statefulset", sts.Name)
	}
	a.seenUnbackedPVC.Prune(statefulPVCUnbackedGauge.DeleteLabelValues)
	return nil
}

func matchStatefulSetForPVC(pvc *corev1.PersistentVolumeClaim, nsSTSs []*appsv1.StatefulSet) *appsv1.StatefulSet {
	for _, ref := range pvc.OwnerReferences {
		if ref.Kind == "StatefulSet" {
			for _, s := range nsSTSs {
				if s.Name == ref.Name {
					return s
				}
			}
		}
	}
	for _, s := range nsSTSs {
		for _, vct := range s.Spec.VolumeClaimTemplates {
			prefix := vct.Name + "-" + s.Name + "-"
			if ordStr, ok := strings.CutPrefix(pvc.Name, prefix); ok && ordStr != "" {
				if _, err := strconv.Atoi(ordStr); err == nil {
					return s
				}
			}
		}
	}
	return nil
}

func isBackupExempt(pvc *corev1.PersistentVolumeClaim, sts *appsv1.StatefulSet) bool {
	if strings.EqualFold(strings.TrimSpace(pvc.Annotations[kube.AnnoBackupExempt]), "true") {
		return true
	}
	if sts != nil && strings.EqualFold(strings.TrimSpace(sts.Annotations[kube.AnnoBackupExempt]), "true") {
		return true
	}
	return false
}

func isPVCCoveredByBackups(
	pvc *corev1.PersistentVolumeClaim,
	sts *appsv1.StatefulSet,
	veleroCov []veleroScheduleCoverage,
	cnpgCovered map[string]bool,
) bool {
	if slices.ContainsFunc(veleroCov, func(c veleroScheduleCoverage) bool {
		return c.coversPVC(pvc, sts)
	}) {
		return true
	}
	if len(cnpgCovered) > 0 {
		for _, lbls := range []map[string]string{pvc.Labels, sts.Labels} {
			for _, k := range []string{"cnpg.io/cluster", "postgresql.cnpg.io/cluster"} {
				if cl := lbls[k]; cl != "" && cnpgCovered[pvc.Namespace+"/"+cl] {
					return true
				}
			}
		}
		if cnpgCovered[pvc.Namespace+"/"+sts.Name] {
			return true
		}
	}
	return false
}
