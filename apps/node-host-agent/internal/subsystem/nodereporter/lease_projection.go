// lease_projection.go — Wave 18 Tier-2 off-node NodeHealthReport Lease
// projector: projects the full evaluated condition set (active True + 24h
// False tombstones + WatchdogStale + diagnostics) onto a per-node
// coordination.k8s.io/v1 Lease in node-ops with delta-driven + periodic
// heartbeat writes and fail-soft API error handling.
package nodereporter

import (
	"context"
	"fmt"
	"maps"
	"math"
	"strconv"
	"time"

	coordv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

const (
	healthLeaseUpsertAttempts = 3
	healthLeaseOpTimeout      = 10 * time.Second
)

type leaseCondState struct {
	status  corev1.ConditionStatus
	ltt     time.Time
	hadTrue bool
}

func (r *Reporter) syncHealthLease(
	ctx context.Context,
	node *corev1.Node,
	all []wantedCond,
	live map[corev1.NodeConditionType]corev1.NodeCondition,
	now metav1.Time,
) {
	if !r.cfg.HealthLeaseEnabled || r.cfg.Client == nil || r.cfg.NodeName == "" {
		return
	}

	report, fingerprint, err := r.buildHealthReport(all, live, now)
	if err != nil {
		if r.healthLeaseWrites != nil {
			r.healthLeaseWrites.WithLabelValues("error").Inc()
		}
		logger().Warn("nodereporter: failed to build NodeHealthReport",
			"node", r.cfg.NodeName, "error", err)
		return
	}

	hbInterval := r.cfg.HeartbeatInterval
	if hbInterval <= 0 {
		hbInterval = defaultHeartbeatInterval
	}
	changed := fingerprint != r.lastLeaseFingerprint
	hbDue := r.lastLeaseWrite.IsZero() || now.Sub(r.lastLeaseWrite) >= hbInterval
	if !changed && !hbDue {
		if r.healthLeaseWrites != nil {
			r.healthLeaseWrites.WithLabelValues("skipped").Inc()
		}
		return
	}

	payload, err := nodecond.EncodeHealthReport(report)
	if err != nil {
		if r.healthLeaseWrites != nil {
			r.healthLeaseWrites.WithLabelValues("error").Inc()
		}
		logger().Warn("nodereporter: failed to encode NodeHealthReport",
			"node", r.cfg.NodeName, "error", err)
		return
	}

	ns := r.cfg.HealthLeaseNamespace
	if ns == "" {
		ns = defaultHealthLeaseNamespace
	}
	leaseName := nodecond.HealthReportLeaseName(r.cfg.NodeName)
	if err := r.upsertHealthLease(ctx, ns, leaseName, node, payload, now.Time, hbInterval); err != nil {
		if r.healthLeaseWrites != nil {
			r.healthLeaseWrites.WithLabelValues("error").Inc()
		}
		logger().Warn("nodereporter: health lease upsert failed (fail-soft)",
			"node", r.cfg.NodeName, "namespace", ns, "lease", leaseName, "error", err)
		return
	}

	r.lastLeaseFingerprint = fingerprint
	r.lastLeaseWrite = now.Time
	if r.healthLeaseWrites != nil {
		r.healthLeaseWrites.WithLabelValues("ok").Inc()
	}
	if r.healthLeaseBytes != nil {
		r.healthLeaseBytes.Set(float64(len(payload)))
	}
}

func (r *Reporter) buildHealthReport(
	all []wantedCond,
	live map[corev1.NodeConditionType]corev1.NodeCondition,
	now metav1.Time,
) (nodecond.NodeHealthReport, string, error) {
	if r.leaseStates == nil {
		r.leaseStates = make(map[string]leaseCondState, len(all))
	}

	nowUTC := now.Time.UTC()
	projected := make([]nodecond.ProjectedCondition, 0, 16)
	semantic := make([]nodecond.ProjectedCondition, 0, 16)
	activeCount := 0

	for _, w := range all {
		key := string(w.typ)
		st, haveSt := r.leaseStates[key]
		cur, haveLive := live[w.typ]

		var ltt time.Time
		hadTrue := st.hadTrue
		if haveSt {
			if st.status == w.status {
				ltt = st.ltt
			} else {
				ltt = nowUTC
				if w.status == corev1.ConditionFalse && st.status == corev1.ConditionTrue {
					hadTrue = true
				}
			}
		} else {
			if haveLive && cur.Status == w.status && !cur.LastTransitionTime.IsZero() {
				ltt = cur.LastTransitionTime.Time.UTC()
			} else {
				ltt = nowUTC
			}
			if w.status == corev1.ConditionFalse && haveLive {
				if cur.Status == corev1.ConditionTrue {
					ltt = nowUTC
					hadTrue = true
				} else if !tierACoreConditions[w.typ] && !cur.LastTransitionTime.IsZero() &&
					nowUTC.Sub(cur.LastTransitionTime.Time) < sparseTombstoneTTL {
					hadTrue = true
				}
			}
		}
		if w.status == corev1.ConditionTrue {
			hadTrue = true
		} else if hadTrue && nowUTC.Sub(ltt) >= sparseTombstoneTTL {
			hadTrue = false
		}
		r.leaseStates[key] = leaseCondState{
			status:  w.status,
			ltt:     ltt,
			hadTrue: hadTrue,
		}

		if w.status == corev1.ConditionTrue {
			activeCount++
		}

		include := w.status == corev1.ConditionTrue ||
			w.typ == nodecond.WatchdogStale ||
			(w.status == corev1.ConditionFalse && hadTrue && nowUTC.Sub(ltt) < sparseTombstoneTTL)
		if !include {
			continue
		}

		pc := nodecond.ProjectedCondition{
			Type:               key,
			Status:             string(w.status),
			Reason:             w.reason,
			Message:            w.message,
			LastTransitionTime: ltt,
			LastHeartbeatTime:  nowUTC,
		}
		projected = append(projected, pc)

		sc := pc
		sc.LastHeartbeatTime = time.Time{}
		if w.typ == nodecond.WatchdogStale {
			// WatchdogStale=True carries a volatile "%ds" age message that
			// ticks every 30s; omit it from the semantic fingerprint so
			// unchanged health state does not force a Lease Update every
			// cycle between HeartbeatIntervals.
			sc.Message = ""
		}
		semantic = append(semantic, sc)
	}

	mode := r.cfg.ConditionMode
	if mode == "" {
		mode = defaultConditionMode
	}
	diags := map[string]string{
		"condition_mode":  mode,
		"total_evaluated": strconv.Itoa(len(all)),
		"active_count":    strconv.Itoa(activeCount),
	}

	report := nodecond.NodeHealthReport{
		SchemaVersion: nodecond.HealthReportSchemaVersion,
		Node:          r.cfg.NodeName,
		UpdatedAt:     nowUTC,
		ConditionMode: mode,
		ActiveCount:   activeCount,
		Conditions:    projected,
		Diagnostics:   diags,
	}

	// Canonical semantic fingerprint omits UpdatedAt and LastHeartbeatTime so
	// unchanged steady-state cycles skip API writes between HeartbeatIntervals.
	fpReport := nodecond.NodeHealthReport{
		SchemaVersion: nodecond.HealthReportSchemaVersion,
		Node:          r.cfg.NodeName,
		UpdatedAt:     time.Unix(1, 0).UTC(),
		ConditionMode: mode,
		ActiveCount:   activeCount,
		Conditions:    semantic,
		Diagnostics:   diags,
	}
	fp, err := nodecond.EncodeHealthReport(fpReport)
	if err != nil {
		return nodecond.NodeHealthReport{}, "", err
	}
	return report, fp, nil
}

func (r *Reporter) upsertHealthLease(
	ctx context.Context,
	namespace, leaseName string,
	node *corev1.Node,
	payload string,
	now time.Time,
	hbInterval time.Duration,
) error {
	leases := r.cfg.Client.CoordinationV1().Leases(namespace)
	holder := r.cfg.NodeName
	microNow := metav1.NewMicroTime(now.UTC())
	durSec64 := max(int64((hbInterval * 5).Seconds()), int64(defaultHealthLeaseDuration.Seconds()))
	if durSec64 > math.MaxInt32 {
		durSec64 = math.MaxInt32
	}
	durSec := int32(durSec64)
	nodeLabel := nodecond.HealthReportNodeLabelValue(r.cfg.NodeName)

	applyDesired := func(l *coordv1.Lease) {
		if l.Labels == nil {
			l.Labels = make(map[string]string, 2)
		}
		l.Labels[nodecond.HealthReportProjectionLabel] = nodecond.HealthReportProjectionValue
		l.Labels[nodecond.HealthReportNodeLabel] = nodeLabel
		if l.Annotations == nil {
			l.Annotations = make(map[string]string, 1)
		}
		l.Annotations[nodecond.HealthReportAnnoKey] = payload
		l.Spec.HolderIdentity = &holder
		l.Spec.RenewTime = &microNow
		l.Spec.LeaseDurationSeconds = &durSec
		if node != nil && node.UID != "" {
			l.OwnerReferences = ensureNodeOwnerRef(l.OwnerReferences, node)
		}
	}

	var lastErr error
	for range healthLeaseUpsertAttempts {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		gctx, gcancel := context.WithTimeout(ctx, healthLeaseOpTimeout)
		cur, err := leases.Get(gctx, leaseName, metav1.GetOptions{})
		gcancel()
		switch {
		case apierrors.IsNotFound(err):
			desired := &coordv1.Lease{
				ObjectMeta: metav1.ObjectMeta{
					Name:        leaseName,
					Namespace:   namespace,
					Labels:      map[string]string{},
					Annotations: map[string]string{},
				},
			}
			applyDesired(desired)
			cctx, ccancel := context.WithTimeout(ctx, healthLeaseOpTimeout)
			_, cerr := leases.Create(cctx, desired, metav1.CreateOptions{})
			ccancel()
			if cerr == nil {
				return nil
			}
			lastErr = cerr
			if apierrors.IsAlreadyExists(cerr) {
				continue
			}
			return cerr
		case err != nil:
			return err
		default:
			updated := cur.DeepCopy()
			updated.Labels = maps.Clone(cur.Labels)
			updated.Annotations = maps.Clone(cur.Annotations)
			applyDesired(updated)
			uctx, ucancel := context.WithTimeout(ctx, healthLeaseOpTimeout)
			_, uerr := leases.Update(uctx, updated, metav1.UpdateOptions{})
			ucancel()
			if uerr == nil {
				return nil
			}
			lastErr = uerr
			if apierrors.IsConflict(uerr) || apierrors.IsNotFound(uerr) {
				continue
			}
			return uerr
		}
	}
	if lastErr != nil {
		return lastErr
	}
	return fmt.Errorf("upsert health lease %s/%s: exhausted retries", namespace, leaseName)
}

func ensureNodeOwnerRef(refs []metav1.OwnerReference, node *corev1.Node) []metav1.OwnerReference {
	for i := range refs {
		if refs[i].Kind == "Node" && refs[i].APIVersion == "v1" && refs[i].Name == node.Name {
			if refs[i].UID == node.UID {
				return refs
			}
			out := append([]metav1.OwnerReference(nil), refs...)
			out[i].UID = node.UID
			return out
		}
	}
	out := append([]metav1.OwnerReference(nil), refs...)
	out = append(out, metav1.OwnerReference{
		APIVersion: "v1",
		Kind:       "Node",
		Name:       node.Name,
		UID:        node.UID,
	})
	return out
}
