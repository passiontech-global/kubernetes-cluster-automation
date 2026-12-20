// apf_quarantine_breaker_reconcile.go — APF quarantine FlowSchema/PLC reconciliation and target/budget gate helpers.
// Split from apf_quarantine_breaker.go.
package apiserver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	"github.com/go-logr/logr"
	flowcontrolv1 "k8s.io/api/flowcontrol/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

type apfQuarantineActor struct {
	namespace string
	sa        string
}

func (c *apfQuarantineBreakerCheck) reconcileQuarantine(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	stormTargets []*apfSAStats,
	liveStorm map[string]bool,
) map[string]apfQuarantineActor {
	return c.reconcileQuarantineWithFastTrack(ctx, log, now, stormTargets, liveStorm, nil)
}

func (c *apfQuarantineBreakerCheck) reconcileQuarantineWithFastTrack(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	stormTargets []*apfSAStats,
	liveStorm map[string]bool,
	fastTrack map[string]bool,
) map[string]apfQuarantineActor {
	active := map[string]apfQuarantineActor{}
	ctx = heal.WithModuleIfUnset(ctx, CheckNameAPFQuarantineBreaker)

	var quarantineReady []*apfSAStats
	for _, st := range stormTargets {
		if st.observeOnly {
			// FlowSchema creation requires verified ServiceAccount attribution.
			continue
		}
		if c.isExempt(st.namespace, st.sa, "") {
			continue
		}
		if (c.cfg.healEnabled && c.streaks.Count(st.key()) >= apfQuarantineConsecutiveReq) ||
			(c.cfg.dsRolloutFastTrackEnabled && fastTrack[st.key()]) {
			quarantineReady = append(quarantineReady, st)
		}
	}

	if !c.cfg.healEnabled && !c.cfg.dsRolloutFastTrackEnabled {
		// Heal disabled: read-only check still reports existing quarantine FlowSchemas if any.
		if c.cleanupDue || len(c.activeEmitted.Last()) > 0 {
			if fss, err := c.listQuarantineFlowSchemas(ctx); err == nil {
				c.cleanupDue = false
				for i := range fss {
					if ns, sa, ok := parseQuarantineFlowSchemaSA(&fss[i]); ok {
						active[ns+"/"+sa] = apfQuarantineActor{namespace: ns, sa: sa}
					}
				}
			}
		}
		return active
	}

	if len(quarantineReady) == 0 && len(c.activeEmitted.Last()) == 0 && !c.cleanupDue {
		return active
	}

	existingFSs, listErr := c.listQuarantineFlowSchemas(ctx)
	if listErr != nil {
		if !apierrors.IsForbidden(listErr) {
			c.IncError(ctx)
			log.Info("WARN: list FlowSchemas failed", "error", listErr)
		}
		for k, lv := range c.activeEmitted.Last() {
			if len(lv) >= 2 {
				active[k] = apfQuarantineActor{namespace: lv[0], sa: lv[1]}
			}
		}
		return active
	}
	c.cleanupDue = false

	existingByName := map[string]*flowcontrolv1.FlowSchema{}
	expiredThisSweep := map[string]bool{}
	for i := range existingFSs {
		fs := &existingFSs[i]
		ns, sa, ok := parseQuarantineFlowSchemaSA(fs)
		if !ok {
			continue
		}
		key := ns + "/" + sa
		expired := isQuarantineExpired(fs, now)
		recovered := !liveStorm[key] && !isQuarantineMinHoldActive(fs, now)
		if expired || recovered {
			why := "recovered"
			if expired {
				why = "expired"
			}
			if c.deleteQuarantineFlowSchema(ctx, log, fs, why, now) {
				if expired {
					expiredThisSweep[key] = true
					c.streaks.Reset(key)
				}
				continue
			}
		}
		existingByName[fs.Name] = fs
		active[key] = apfQuarantineActor{namespace: ns, sa: sa}
	}

	var toReconcile []*apfSAStats
	for _, st := range quarantineReady {
		if !expiredThisSweep[st.key()] {
			toReconcile = append(toReconcile, st)
		}
	}
	if len(toReconcile) == 0 {
		return active
	}

	gate := probefw.NewAPFBudgetGate(c.Deps, CheckNameAPFQuarantineBreaker, now)
	defer gate.Finish(ctx)

	// Ensure PriorityLevelConfiguration/selfheal-quarantine exists once before FlowSchemas.
	if !c.ensureQuarantinePLC(ctx, log, gate, now) {
		return active
	}

	applied := 0
	for _, st := range toReconcile {
		if applied >= apfQuarantineMaxPerSweep {
			break
		}
		fsName := quarantineFlowSchemaName(st.namespace, st.sa)
		desired := desiredQuarantineFlowSchema(st.namespace, st.sa, now)
		if fastTrack[st.key()] {
			desired.Annotations[apfQuarantineMinHoldUntilAnno] = now.Add(apfDSRolloutMinHold).UTC().Format(time.RFC3339)
		}
		if cur, exists := existingByName[fsName]; exists {
			if apiequality.Semantic.DeepEqual(cur.Spec, desired.Spec) {
				active[st.key()] = apfQuarantineActor{namespace: st.namespace, sa: st.sa}
				continue
			}
			if !gate.Acquire(ctx, log, "flowschema/"+fsName) {
				break
			}
			updated := cur.DeepCopy()
			updated.Spec = desired.Spec
			if updated.Annotations == nil {
				updated.Annotations = map[string]string{}
			}
			updated.Annotations[apfQuarantineUntilAnno] = desired.Annotations[apfQuarantineUntilAnno]
			updated.Annotations[apfQuarantineSAAnno] = st.key()
			if updated.Labels == nil {
				updated.Labels = map[string]string{}
			}
			updated.Labels[apfQuarantineManagedLabel] = apfQuarantineManagedLabelVal

			executed, err := heal.PatchObject(ctx, heal.MutationOpts{
				CS:       c.CS,
				Obj:      updated,
				Action:   "patch-apf-quarantine-flowschema",
				Now:      now,
				FluxKind: "flowschema",
				FluxKey:  "flowschema/" + fsName,
				Policy:   c.Policy,
			}, func(pctx context.Context) error {
				_, uerr := c.CS.FlowcontrolV1().FlowSchemas().Update(pctx, updated, metav1.UpdateOptions{})
				return uerr
			})
			gate.RecordWriteResult(executed, err)
			if err != nil {
				c.logQuarantineWriteErr(ctx, log, "update flowschema", fsName, err)
				continue
			}
			if executed {
				applied++
				active[st.key()] = apfQuarantineActor{namespace: st.namespace, sa: st.sa}
				log.Info("ACTION: updated quarantine FlowSchema", "name", fsName, "sa", st.key())
			}
			continue
		}

		if !gate.Acquire(ctx, log, "flowschema/"+fsName) {
			break
		}
		executed, err := heal.CreateObject(ctx, heal.MutationOpts{
			CS:     c.CS,
			Obj:    desired,
			Action: "create-apf-quarantine-flowschema",
			Now:    now,
			Policy: c.Policy,
		}, func(cctx context.Context) error {
			_, cerr := c.CS.FlowcontrolV1().FlowSchemas().Create(cctx, desired, metav1.CreateOptions{})
			return cerr
		})
		gate.RecordWriteResult(executed, err)
		if err != nil {
			c.logQuarantineWriteErr(ctx, log, "create flowschema", fsName, err)
			continue
		}
		if executed {
			applied++
			active[st.key()] = apfQuarantineActor{namespace: st.namespace, sa: st.sa}
			log.Info("ACTION: quarantined ServiceAccount via APF FlowSchema",
				"flowschema", fsName, "sa", st.key(), "ttl", apfQuarantineTTL)
		}
	}

	return active
}

func (c *apfQuarantineBreakerCheck) listQuarantineFlowSchemas(ctx context.Context) ([]flowcontrolv1.FlowSchema, error) {
	items, err := kube.ListAll(ctx, metav1.ListOptions{
		Limit:           probefw.HealthListPageSize,
		ResourceVersion: "0",
		LabelSelector:   apfQuarantineManagedLabel + "=" + apfQuarantineManagedLabelVal,
	}, func(lctx context.Context, opts metav1.ListOptions) ([]flowcontrolv1.FlowSchema, string, error) {
		page, lerr := c.CS.FlowcontrolV1().FlowSchemas().List(lctx, opts)
		if lerr != nil {
			return nil, "", lerr
		}
		return page.Items, page.Continue, nil
	})
	if err != nil {
		return nil, err
	}
	var out []flowcontrolv1.FlowSchema
	for i := range items {
		fs := items[i]
		if strings.HasPrefix(fs.Name, apfQuarantineFSPrefix) ||
			fs.Labels[apfQuarantineManagedLabel] == apfQuarantineManagedLabelVal {
			out = append(out, fs)
		}
	}
	return out, nil
}

func parseQuarantineFlowSchemaSA(fs *flowcontrolv1.FlowSchema) (ns, sa string, ok bool) {
	if raw := fs.Annotations[apfQuarantineSAAnno]; raw != "" {
		if pns, psa, cut := strings.Cut(raw, "/"); cut && pns != "" && psa != "" {
			return pns, psa, true
		}
	}
	for _, r := range fs.Spec.Rules {
		for _, sub := range r.Subjects {
			if sub.Kind == flowcontrolv1.SubjectKindServiceAccount && sub.ServiceAccount != nil {
				if sub.ServiceAccount.Namespace != "" && sub.ServiceAccount.Name != "" {
					return sub.ServiceAccount.Namespace, sub.ServiceAccount.Name, true
				}
			}
		}
	}
	return "", "", false
}

func isQuarantineExpired(fs *flowcontrolv1.FlowSchema, now time.Time) bool {
	raw := strings.TrimSpace(fs.Annotations[apfQuarantineUntilAnno])
	if raw == "" {
		return false
	}
	until, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return false
	}
	return !now.Before(until)
}

func isQuarantineMinHoldActive(fs *flowcontrolv1.FlowSchema, now time.Time) bool {
	raw := strings.TrimSpace(fs.Annotations[apfQuarantineMinHoldUntilAnno])
	if raw == "" {
		return false
	}
	holdUntil, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return false
	}
	return now.Before(holdUntil)
}

func (c *apfQuarantineBreakerCheck) deleteQuarantineFlowSchema(
	ctx context.Context,
	log logr.Logger,
	fs *flowcontrolv1.FlowSchema,
	why string,
	now time.Time,
) bool {
	executed, err := heal.DeleteObject(ctx, heal.MutationOpts{
		CS:     c.CS,
		Obj:    fs,
		Action: "delete-apf-quarantine-flowschema",
		Now:    now,
		Policy: c.Policy,
	}, func(dctx context.Context) error {
		return c.CS.FlowcontrolV1().FlowSchemas().Delete(dctx, fs.Name, kube.UIDDeleteOptions(fs.UID, metav1.DeletePropagationBackground))
	})
	if err != nil {
		if !apierrors.IsNotFound(err) {
			c.logQuarantineWriteErr(ctx, log, "delete flowschema", fs.Name, err)
			return false
		}
		return true
	}
	if executed {
		log.Info("DELETE: removed quarantine FlowSchema", "name", fs.Name, "reason", why)
	}
	return executed
}

func (c *apfQuarantineBreakerCheck) ensureQuarantinePLC(
	ctx context.Context,
	log logr.Logger,
	gate *probefw.APFBudgetGate,
	now time.Time,
) bool {
	plcs := c.CS.FlowcontrolV1().PriorityLevelConfigurations()
	want := desiredQuarantinePLC()
	existing, err := plcs.Get(ctx, apfQuarantinePLCName, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		if !gate.Acquire(ctx, log, "prioritylevelconfiguration/"+apfQuarantinePLCName) {
			return false
		}
		executed, cerr := heal.CreateObject(ctx, heal.MutationOpts{
			CS:     c.CS,
			Obj:    want,
			Action: "create-apf-quarantine-plc",
			Now:    now,
			Policy: c.Policy,
		}, func(cctx context.Context) error {
			_, e := plcs.Create(cctx, want, metav1.CreateOptions{})
			return e
		})
		gate.RecordWriteResult(executed, cerr)
		if cerr != nil {
			c.logQuarantineWriteErr(ctx, log, "create prioritylevelconfiguration", apfQuarantinePLCName, cerr)
			return false
		}
		if executed {
			log.Info("ACTION: created APF quarantine PriorityLevelConfiguration", "name", apfQuarantinePLCName)
		}
		return executed
	case apierrors.IsForbidden(err):
		log.Info("WARN: apf quarantine PLC read forbidden (RBAC)", "error", err)
		return false
	case err != nil:
		c.IncError(ctx)
		log.Info("WARN: get PriorityLevelConfiguration failed", "name", apfQuarantinePLCName, "error", err)
		return false
	}

	if apiequality.Semantic.DeepEqual(existing.Spec, want.Spec) {
		return true
	}
	if !gate.Acquire(ctx, log, "prioritylevelconfiguration/"+apfQuarantinePLCName) {
		return false
	}
	updated := existing.DeepCopy()
	updated.Spec = want.Spec
	executed, uerr := heal.PatchObject(ctx, heal.MutationOpts{
		CS:       c.CS,
		Obj:      updated,
		Action:   "patch-apf-quarantine-plc",
		Now:      now,
		FluxKind: "prioritylevelconfiguration",
		FluxKey:  "prioritylevelconfiguration/" + apfQuarantinePLCName,
		Policy:   c.Policy,
	}, func(pctx context.Context) error {
		_, e := plcs.Update(pctx, updated, metav1.UpdateOptions{})
		return e
	})
	gate.RecordWriteResult(executed, uerr)
	if uerr != nil {
		c.logQuarantineWriteErr(ctx, log, "update prioritylevelconfiguration", apfQuarantinePLCName, uerr)
		return false
	}
	if executed {
		log.Info("ACTION: updated APF quarantine PriorityLevelConfiguration", "name", apfQuarantinePLCName)
	}
	return executed
}

func (c *apfQuarantineBreakerCheck) logQuarantineWriteErr(ctx context.Context, log logr.Logger, op, name string, err error) {
	if apierrors.IsForbidden(err) {
		log.Info("WARN: apf quarantine "+op+" forbidden (RBAC)", "name", name, "error", err)
		return
	}
	c.IncError(ctx)
	log.Error(err, "apf quarantine "+op+" failed", "name", name)
}

func desiredQuarantinePLC() *flowcontrolv1.PriorityLevelConfiguration {
	return &flowcontrolv1.PriorityLevelConfiguration{
		ObjectMeta: metav1.ObjectMeta{
			Name: apfQuarantinePLCName,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "node-automation-controller",
				apfQuarantineManagedLabel:      apfQuarantineManagedLabelVal,
			},
		},
		Spec: flowcontrolv1.PriorityLevelConfigurationSpec{
			Type: flowcontrolv1.PriorityLevelEnablementLimited,
			Limited: &flowcontrolv1.LimitedPriorityLevelConfiguration{
				NominalConcurrencyShares: ptr.To(apfQuarantinePLCShares),
				LendablePercent:          ptr.To(int32(0)),
				LimitResponse: flowcontrolv1.LimitResponse{
					Type: flowcontrolv1.LimitResponseTypeQueue,
					Queuing: &flowcontrolv1.QueuingConfiguration{
						Queues:           8,
						HandSize:         2,
						QueueLengthLimit: 10,
					},
				},
			},
		},
	}
}

func quarantineFlowSchemaName(ns, sa string) string {
	sum := sha256.Sum256([]byte(ns + "/" + sa))
	return apfQuarantineFSPrefix + hex.EncodeToString(sum[:6])
}

func desiredQuarantineFlowSchema(ns, sa string, now time.Time) *flowcontrolv1.FlowSchema {
	return &flowcontrolv1.FlowSchema{
		ObjectMeta: metav1.ObjectMeta{
			Name: quarantineFlowSchemaName(ns, sa),
			Annotations: map[string]string{
				apfQuarantineUntilAnno: now.Add(apfQuarantineTTL).UTC().Format(time.RFC3339),
				apfQuarantineSAAnno:    ns + "/" + sa,
			},
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "node-automation-controller",
				apfQuarantineManagedLabel:      apfQuarantineManagedLabelVal,
			},
		},
		Spec: flowcontrolv1.FlowSchemaSpec{
			MatchingPrecedence: apfQuarantinePrecedence,
			PriorityLevelConfiguration: flowcontrolv1.PriorityLevelConfigurationReference{
				Name: apfQuarantinePLCName,
			},
			DistinguisherMethod: &flowcontrolv1.FlowDistinguisherMethod{
				Type: flowcontrolv1.FlowDistinguisherMethodByUserType,
			},
			Rules: []flowcontrolv1.PolicyRulesWithSubjects{{
				Subjects: []flowcontrolv1.Subject{{
					Kind: flowcontrolv1.SubjectKindServiceAccount,
					ServiceAccount: &flowcontrolv1.ServiceAccountSubject{
						Namespace: ns,
						Name:      sa,
					},
				}},
				ResourceRules: []flowcontrolv1.ResourcePolicyRule{
					{
						APIGroups:  []string{"*"},
						Resources:  []string{"*"},
						Verbs:      []string{"*"},
						Namespaces: []string{"*"},
					},
					{
						APIGroups:    []string{"*"},
						Resources:    []string{"*"},
						Verbs:        []string{"*"},
						ClusterScope: true,
					},
				},
				NonResourceRules: []flowcontrolv1.NonResourcePolicyRule{{
					NonResourceURLs: []string{"*"},
					Verbs:           []string{"*"},
				}},
			}},
		},
	}
}
