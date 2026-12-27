// hcp_pki.go — certificateRefs X.509 NotAfter expiry auditing for
// K0smotronControlPlane Secrets.
package k0smotron

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func (c *HCPGuardianCheck) auditCertificateRefs(
	ctx context.Context,
	log logr.Logger,
	kcp *unstructured.Unstructured,
	clusterKey string,
	now time.Time,
	unhealthyRep *probefw.SweepReport,
	unhealthyEmitted *state.GaugeLedger[string],
	pkiRep *probefw.SweepReport,
	emitter *k8sevents.EventEmitter,
	liveKeys map[string]bool,
) {
	if c.CS == nil {
		return
	}
	refs, found := k8smeta.NestedSlice(kcp.Object, "spec", "certificateRefs")
	if !found || len(refs) == 0 {
		return
	}
	ns := kcp.GetNamespace()
	for _, raw := range refs {
		refMap, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		secName, _ := refMap["name"].(string)
		if secName == "" {
			continue
		}
		secNS, _ := refMap["namespace"].(string)
		if secNS == "" {
			secNS = ns
		}
		sec, err := c.GetSecret(ctx, secNS, secName)
		if apierrors.IsNotFound(err) {
			seenKey := "pki-missing/" + secNS + "/" + secName
			liveKeys[seenKey] = true
			if first, _ := c.firstSeen.Observe(seenKey, now); now.Sub(first) >= c.stallMinAge {
				msg := fmt.Sprintf("K0smotronControlPlane %s/%s certificateRefs Secret %s/%s missing", ns, kcp.GetName(), secNS, secName)
				key := clusterKey + "/" + secName + "/" + reasonPKISecretMissing
				unhealthyRep.Emit(hcpUnhealthyGauge, key, []string{clusterKey, secName, reasonPKISecretMissing}, msg)
			}
			continue
		}
		if err != nil {
			if apierrors.IsForbidden(err) {
				log.V(1).Info("k0smotron PKI secret read skipped (403)", "cluster", clusterKey, "secret", secNS+"/"+secName, "error", err)
			} else {
				log.Error(err, "k0smotron PKI secret read failed", "cluster", clusterKey, "secret", secNS+"/"+secName)
				unhealthyRep.InfraErr(fmt.Errorf("cluster %s read certificateRefs secret %s/%s: %w", clusterKey, secNS, secName, err))
			}
			secLabel := secNS + "/" + secName
			pkiKey := clusterKey + "/" + secLabel
			if lv, ok := c.pkiExpiryEmitted.Last()[pkiKey]; ok {
				pkiRep.Carry(pkiKey, lv)
			}
			unhealthyRep.CarryLedgerWhere(unhealthyEmitted, CheckNameHCPGuardian, func(_ string, lv []string) bool {
				return len(lv) >= 3 && lv[0] == clusterKey && lv[1] == secName &&
					(lv[2] == reasonPKICertExpiring || lv[2] == reasonPKICertExpired || lv[2] == reasonPKISecretMissing)
			})
			liveKeys["pki-missing/"+secNS+"/"+secName] = true
			continue
		}

		earliest, hasCert := earliestSecretCertNotAfter(sec)
		if !hasCert {
			continue
		}
		remaining := earliest.Sub(now)
		secLabel := secNS + "/" + secName
		pkiRep.Set(hcpPKICertExpirySecondsGauge, remaining.Seconds(), clusterKey+"/"+secLabel, []string{clusterKey, secLabel})
		if remaining >= c.pkiWarnWindow {
			continue
		}
		reason := reasonPKICertExpiring
		if remaining <= 0 {
			reason = reasonPKICertExpired
		}
		msg := fmt.Sprintf("certificateRefs Secret %s expires at %s (remaining=%s < %s)",
			secLabel, earliest.UTC().Format(time.RFC3339), remaining.Round(time.Minute), c.pkiWarnWindow)
		key := clusterKey + "/" + secName + "/" + reason
		unhealthyRep.Emit(hcpUnhealthyGauge, key, []string{clusterKey, secName, reason}, msg)
		emitter.Emit(ctx, key, k8sevents.WarningEvent{
			Namespace: secNS,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Secret",
				Namespace:  secNS,
				Name:       secName,
				UID:        sec.UID,
			},
			Reason: eventReasonCertExpiring,
			Note:   msg,
		})
		if reason == reasonPKICertExpired {
			c.escalateIssue(ctx, now, "pki-expired/"+clusterKey+"/"+secName, "critical", reasonPKICertExpired,
				"Secret", secNS, secName, msg,
				fmt.Sprintf("Rotate expired k0smotron certificateRefs Secret %s/%s immediately", secNS, secName))
		}
	}
}

func earliestSecretCertNotAfter(sec *corev1.Secret) (time.Time, bool) {
	if sec == nil {
		return time.Time{}, false
	}
	var earliest time.Time
	found := false
	for _, key := range slices.Sorted(maps.Keys(sec.Data)) {
		if !strings.HasSuffix(key, ".crt") && key != "crt" && key != "cert" {
			continue
		}
		if t, ok := probefw.EarliestPEMNotAfter(sec.Data[key]); ok && (!found || t.Before(earliest)) {
			earliest = t
			found = true
		}
	}
	return earliest, found
}
