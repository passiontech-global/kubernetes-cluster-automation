// crd_stored_versions_guard_terminating.go — P1-6 Stuck-Terminating CRD &
// Dead-Finalizer Auditor for crd-stored-versions-guard.
//
// Flags CustomResourceDefinitions with DeletionTimestamp != nil aged >= 15m.
// For up to 5 stuck CRDs per sweep, issues a Limit: 50 PartialObjectMetadata
// list (k8smeta.ListPartialOrFallback) on the CRD's served version to report
// blocking child CR count and unique finalizer names in a 1h-deduped
// CRDTerminatingWedged Warning Event +
// node_automation_crd_terminating_wedged{crd,blocking_finalizer}.
//
// Strictly detect-only: NEVER strips customresourcecleanup.apiextensions.k8s.io
// or mutates CRDs/child CRs.
package apiserver

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	crdTermMinAge             = 15 * time.Minute
	crdTermEventCooldown      = time.Hour
	crdTermMaxInspectPerSweep = 5
	crdTermChildListLimit     = int64(50)
	crdTermMaxEventsPerSweep  = 20
	crdTermEventReason        = "CRDTerminatingWedged"
)

var crdTerminatingWedgedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_crd_terminating_wedged",
	Help: "1 while a CustomResourceDefinition sits Terminating >=15m, labeled by CRD and blocking finalizer.",
}, []string{"crd", "blocking_finalizer"})

func init() {
	ctrlmetrics.Registry.MustRegister(crdTerminatingWedgedGauge)
}

func (c *crdStoredVerCheck) auditTerminatingCRDs(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	termRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	crds, err := c.AllCRDs(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) || kube.IsCRDAbsent(err) {
			return
		}
		termRep.CarryLedgerTo(&c.termEmitted, "crd list error", summaryRep, nil)
		return
	}

	var stuck []*apiextensionsv1.CustomResourceDefinition
	for i := range crds {
		crd := &crds[i]
		if crd.DeletionTimestamp == nil {
			continue
		}
		if now.Sub(crd.DeletionTimestamp.Time) < crdTermMinAge {
			continue
		}
		stuck = append(stuck, crd)
	}
	if len(stuck) == 0 {
		return
	}
	slices.SortFunc(stuck, func(a, b *apiextensionsv1.CustomResourceDefinition) int {
		return cmp.Compare(a.Name, b.Name)
	})

	em := k8sevents.NewEventEmitter(c.CS, log, &c.termEventCooldown, crdTermEventCooldown,
		crdTermMaxEventsPerSweep, cmp.Or(c.Name, CheckNameCRDStoredVersionsGuard), now)

	for idx, crd := range stuck {
		var childCount int
		var childFinalizers []string
		listNote := ""

		if idx < crdTermMaxInspectPerSweep {
			if servedVer := crdServedVersion(crd); servedVer != "" && crd.Spec.Group != "" && crd.Spec.Names.Plural != "" {
				gvr := schema.GroupVersionResource{
					Group:    crd.Spec.Group,
					Version:  servedVer,
					Resource: crd.Spec.Names.Plural,
				}
				children, cerr := k8smeta.ListPartialSinglePageOrFallback(ctx, c.Meta, c.CS, c.Dyn, gvr,
					metav1.NamespaceAll, metav1.ListOptions{ResourceVersion: "0", Limit: crdTermChildListLimit})
				if cerr != nil {
					listNote = fmt.Sprintf("childListErr=%v", cerr)
				} else {
					childCount = len(children)
					finSet := map[string]bool{}
					for i := range children {
						for _, f := range children[i].Finalizers {
							if f != "" {
								finSet[f] = true
							}
						}
					}
					for f := range finSet {
						childFinalizers = append(childFinalizers, f)
					}
					slices.Sort(childFinalizers)
				}
			}
		}

		finalizerLabels := childFinalizers
		if len(finalizerLabels) == 0 {
			if len(crd.Finalizers) > 0 {
				finalizerLabels = slices.Clone(crd.Finalizers)
				slices.Sort(finalizerLabels)
			} else {
				finalizerLabels = []string{"none"}
			}
		}

		for _, fin := range finalizerLabels {
			tupleKey := crd.Name + "/" + fin
			termRep.Flag(crdTerminatingWedgedGauge, tupleKey, []string{crd.Name, fin})
		}

		age := now.Sub(crd.DeletionTimestamp.Time).Truncate(time.Minute)
		finSummary := strings.Join(finalizerLabels, ",")
		detail := fmt.Sprintf("CRD %s terminating >=%s (age=%s, blockingChildren=%d, finalizers=%s)",
			crd.Name, crdTermMinAge, age, childCount, finSummary)
		if listNote != "" {
			detail += " (" + listNote + ")"
		}
		summaryRep.Find(detail)
		heal.ResolvePolicy(ctx, c.Policy).Escalate(ctx, heal.EscalationEvent{
			SourceModule:      CheckNameCRDStoredVersionsGuard,
			Severity:          "warning",
			GuardrailReason:   "crd_terminating_wedged",
			TargetKind:        "CustomResourceDefinition",
			TargetName:        crd.Name,
			EvidenceSummary:   detail,
			ManualRunbookHint: fmt.Sprintf("Inspect blocking child CRs/finalizers on terminating CRD %s before removing stuck finalizers", crd.Name),
		})

		if !em.Capped() {
			cdKey := "crdterm." + crd.Name
			em.Emit(ctx, cdKey, k8sevents.WarningEvent{
				Namespace: "",
				Regarding: corev1.ObjectReference{
					APIVersion: "apiextensions.k8s.io/v1",
					Kind:       "CustomResourceDefinition",
					Name:       crd.Name,
					UID:        crd.UID,
				},
				Reason: crdTermEventReason,
				Note:   detail,
			})
		}
	}
}

func crdServedVersion(crd *apiextensionsv1.CustomResourceDefinition) string {
	firstServed := ""
	for _, v := range crd.Spec.Versions {
		if !v.Served || v.Name == "" {
			continue
		}
		if v.Storage {
			return v.Name
		}
		if firstServed == "" {
			firstServed = v.Name
		}
	}
	if firstServed != "" {
		return firstServed
	}
	if len(crd.Spec.Versions) > 0 {
		return crd.Spec.Versions[0].Name
	}
	return ""
}
