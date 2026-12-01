// tls_secret_audit.go — Check B of cert-drift-auditor: days-until-
// expiry for every kubernetes.io/tls Secret's tls.crt (the paged
// sweep that also feeds the replicator-cert-drift replicator diff in
// replicated_secret_audit.go), plus the linkerd-identity-issuer
// serial fingerprint watch that stamps a rollout restart on
// linkerd-identity when cert-manager rotates the issuer (issuer-serial-watch).
package certdriftauditor

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

// ---------------------------------------------------------------------------
// Check B — TLS secret expiry
// ---------------------------------------------------------------------------

func (a *certDriftAuditor) auditTLSSecrets(ctx context.Context) error {
	a.seenSecrets.Begin() // drop any aborted sweep's leftover emissions
	log := logf.FromContext(ctx)

	// replicator-cert-drift — the sweep collects one extra payload on
	// the same paged read: replicated holds every destination
	// carrying the replicated-from annotation for the source-diff
	// pass. tls.crt bytes are NOT retained cluster-wide — the
	// replicated diff GETs each source on demand (replicated secrets
	// are a handful per cluster; holding every TLS secret's PEM for
	// the whole audit was the map this used to keep).
	var replicated []replicatedSecretRef
	var replicateToSources []replicateToSourceRef
	presentTLS := map[secretMetricKey]bool{}
	// Server-side type filter + continue-token pagination: the
	// all-namespaces secret read is the biggest this module makes —
	// page it at kube.DefaultListPageSize so no single response dominates.
	err := kube.ListEach(ctx, metav1.ListOptions{
		FieldSelector:   "type=kubernetes.io/tls",
		Limit:           kube.DefaultListPageSize,
		ResourceVersion: "0",
	}, kube.Secrets(a.cs, metav1.NamespaceAll),
		func(items []corev1.Secret) error {
			for i := range items {
				s := &items[i]
				// Belt-and-suspenders: the type field selector is applied
				// server-side on a real apiserver, but fake clientsets
				// ignore it — an in-code check keeps both honest (same
				// rule as the pod-phase filter in cilium_identity_auditor).
				if s.Type != corev1.SecretTypeTLS {
					continue
				}
				presentTLS[secretMetricKey{s.Namespace, s.Name}] = true
				if src := strings.TrimSpace(s.Annotations[replicatedFromAnno]); src != "" {
					replicated = append(replicated, replicatedSecretRef{
						namespace: s.Namespace, name: s.Name,
						source: src, dest: s.Data["tls.crt"],
						obj: &corev1.Secret{ObjectMeta: *s.ObjectMeta.DeepCopy()},
					})
				}
				if targets := parseLiteralReplicateTo(s.Namespace, s.Annotations[replicateToAnno]); len(targets) > 0 {
					replicateToSources = append(replicateToSources, replicateToSourceRef{
						namespace: s.Namespace,
						name:      s.Name,
						targets:   targets,
					})
				}
				block, _ := pem.Decode(s.Data["tls.crt"])
				if block == nil {
					log.Info("skip: tls secret carries no decodable tls.crt PEM",
						"secret", s.Namespace+"/"+s.Name)
					continue
				}
				cert, err := x509.ParseCertificate(block.Bytes)
				if err != nil {
					log.Error(err, "tls.crt parse failed",
						"secret", s.Namespace+"/"+s.Name)
					continue
				}
				// Reuse this same paged read for the live-socket audit:
				// it needs serial/SAN/creation metadata, which is free
				// here but would otherwise cost a second cluster-wide
				// TLS-Secret list at the end of every sweep.
				if cert.SerialNumber != nil {
					if a.liveRunSecretMeta == nil {
						a.liveRunSecretMeta = map[secretMetricKey]tlsSecretMeta{}
					}
					var dnsName string
					if len(cert.DNSNames) > 0 {
						dnsName = cert.DNSNames[0]
					}
					a.liveRunSecretMeta[secretMetricKey{s.Namespace, s.Name}] = tlsSecretMeta{
						name:         s.Name,
						serialHex:    cert.SerialNumber.Text(16),
						notAfter:     cert.NotAfter,
						creationTime: s.CreationTimestamp.Time,
						dnsName:      dnsName,
						dnsNames:     append([]string(nil), cert.DNSNames...),
						ipNames:      certIPStrings(cert.IPAddresses),
						commonName:   cert.Subject.CommonName,
					}
				}
				key := secretMetricKey{s.Namespace, s.Name}
				// Days, not seconds — the alert budget this feeds ("fires
				// <30d, pages <7d") thinks in days; negatives mean expired.
				untilExpiry := cert.NotAfter.Sub(a.now.Now())
				// Cardinality gate: only Secrets inside the alert window
				// (or already expired) emit — every far-future cert would
				// otherwise open one series per TLS Secret cluster-wide.
				// A Secret rotated back out of the window is simply not
				// re-asserted here, so the Prune below deletes its stale
				// series; the metric name, labels and <30d alert budget
				// are unchanged.
				if untilExpiry > tlsExpiryEmitWindow {
					continue
				}
				a.seenSecrets.Set(metrics.TLSSecretDaysToExpiry,
					untilExpiry.Hours()/24,
					key, s.Namespace, s.Name)
			}
			return nil
		})
	if err != nil {
		return fmt.Errorf("list tls secrets: %w", err)
	}
	// The census is complete (possibly empty) — publish it for the
	// live-socket duty even when no cert parsed.
	a.liveRunSecretSet = true

	// Prune series for secrets gone (or no longer parseable) since the
	// last sweep — otherwise /metrics keeps reporting a dead secret.
	a.seenSecrets.Prune(metrics.TLSSecretDaysToExpiry.DeleteLabelValues)

	// replicator-cert-drift — the replicator drift diff rides the same read: every
	// replicated destination's tls.crt is compared against its
	// source via a direct Get (replicated secrets are rare — a
	// cluster-wide tls.crt byte map was not worth retaining), and
	// missing literal replicate-to targets are checked against active
	// namespaces.
	a.auditReplicatedSecrets(ctx, replicated, replicateToSources, presentTLS)
	return nil
}

// auditLinkerdIssuer tracks the linkerd-identity-issuer Secret's
// certificate fingerprint (SerialNumber): a cert-manager rotation
// changes it, and linkerd-identity must re-roll to serve the new
// issuer — a wedged rollout after rotation breaks mTLS mesh-wide.
// First sight only seeds the fingerprint; a CHANGE patches a rollout
// annotation on Deployment/linkerd-identity (30m cooldown).
func (a *certDriftAuditor) auditLinkerdIssuer(ctx context.Context, s *corev1.Secret) {
	log := logf.FromContext(ctx)
	var serial string
	for _, key := range []string{"tls.crt", "crt.pem", "ca.crt"} {
		block, _ := pem.Decode(s.Data[key])
		if block == nil {
			continue
		}
		if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
			serial = cert.SerialNumber.String()
			break
		}
	}
	if serial == "" {
		return
	}
	if !a.linkerdIssuerTracked {
		a.linkerdIssuerTracked = true
		a.linkerdIssuerSerial = serial
		return
	}
	if serial == a.linkerdIssuerSerial {
		return
	}
	now := a.now.Now()
	// The restart touches a LIVE workload (a Deployment rollout), so
	// it passes the same gates as every pod heal: first the WIDER of
	// the in-RAM ledger and the persisted rollout stamp (the
	// annotation survives an operator restart — an in-RAM-only
	// cooldown refunds the window and double-restarts linkerd-identity),
	// then the fail-closed maintenance mutex (cordon/drain/kured
	// defers the restart; "cannot verify" skips AND IncErrors the
	// queue).
	deploy, err := a.cs.AppsV1().Deployments(kube.LinkerdNS).
		Get(ctx, kube.LinkerdIdentityName, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			// No Linkerd (or a mid-reinstall gap): there is no
			// rollout target to nudge. A benign absence, not a
			// failed check — no queue error, and the new fingerprint
			// stays unlatched so the rollout retries when the
			// Deployment is back (wave3.2/issuer-404).
			log.Info("skip issuer rollout: linkerd-identity Deployment absent",
				"namespace", kube.LinkerdNS, "name", kube.LinkerdIdentityName)
			return
		}
		metrics.IncError(a.queue)
		log.Error(err, "linkerd-identity get failed")
		return
	}
	if heal.PersistedCooledDown(ctx, &a.linkerdIssuerHeals, deploy,
		kube.AnnoLastLinkerdIssuerRollout, kube.LinkerdIdentityName,
		linkerdIssuerCooldown, now) {
		// Deliberately NOT latching the serial here: sealing the new
		// fingerprint before the rollout is delivered means the next
		// sweep reads serial == linkerdIssuerSerial and returns early
		// — a cooldown-window or transient patch failure would drop
		// the re-roll forever. The fingerprint is stored only after
		// the Patch below succeeds.
		last := now.Add(-linkerdIssuerCooldown) // keep "ago" sane if both clocks somehow read empty
		if t, ok := a.linkerdIssuerHeals.Last(kube.LinkerdIdentityName); ok && t.After(last) {
			last = t
		}
		if t, ok := kube.AnnoTime(deploy, kube.AnnoLastLinkerdIssuerRollout); ok && t.After(last) {
			last = t
		}
		log.Info("skip issuer rollout: inside cooldown",
			"ago", now.Sub(last).Truncate(time.Minute))
		return
	}
	// Fail-closed maintenance mutex — the shared preamble with no
	// additional ledger cooldown (PersistedCooledDown already ran the
	// wider-of check above).
	proceed, unverifiable := heal.Gate(ctx, log, a.verdict, a.cs, a.dyn,
		kube.LinkerdIdentityName, now)
	switch {
	case unverifiable:
		metrics.IncError(a.queue)
		return
	case !proceed:
		return
	}
	// SSA ping-pong defense + quorum guard, same pairing as every
	// workload restart: the Flux gate keeps a GitOps-owned Deployment
	// from being fought (before reserving the sweep slot so a denial
	// cannot leak ownerDisrupt), and the slot keeps a sibling
	// pod-delete check from double-booking linkerd-identity this sweep —
	// either denial refunds the heal grant (no mutation executed).
	wKey := kube.LinkerdNS + "/Deployment/" + kube.LinkerdIdentityName
	if !heal.FluxPatchGate("deployment", deploy, "tls-secret-audit:"+wKey, now) {
		heal.RefundGrant(now)
		return
	}
	if !kube.TryReserveWorkloadKey(ctx, wKey) {
		heal.RefundGrant(now)
		return
	}
	// The rollout stamp rides the shared kube.RestartTemplatePatch
	// builder — the same spec.template.metadata.annotations restartedAt
	// document every restart-by-annotation module patches with
	// (Strategy merge; containers merge by name, the template
	// annotation triggers the rollout).
	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:            a.cs,
		Obj:           deploy,
		Action:        "rollout-linkerd-identity",
		Now:           now,
		BudgetGranted: true,
	}, func(ctx context.Context) error {
		_, perr := a.cs.AppsV1().Deployments(kube.LinkerdNS).Patch(ctx, kube.LinkerdIdentityName,
			types.StrategicMergePatchType, kube.RestartTemplatePatch(now),
			metav1.PatchOptions{})
		return perr
	})
	if err != nil {
		kube.ReleaseWorkloadKey(ctx, wKey)
		if apierrors.IsNotFound(err) {
			log.Info("skip issuer rollout: linkerd-identity vanished mid-patch — grant refunded",
				"namespace", kube.LinkerdNS, "name", kube.LinkerdIdentityName)
			return
		}
		metrics.IncError(a.queue)
		log.Error(err, "linkerd-identity rollout stamp failed")
		return
	}
	if !executed {
		kube.ReleaseWorkloadKey(ctx, wKey)
		return
	}
	// The rollout is delivered — latch the new fingerprint and the
	// in-RAM half of the cooldown NOW (a failed persisted stamp must
	// not let the next 15m sweep re-roll the Deployment), then stamp
	// the persisted annotation so the window survives an operator
	// restart. StampPersisted only stamps the ledger when its patch
	// lands, so a failed stamp leaves the RAM clock as the sole guard.
	a.linkerdIssuerSerial = serial
	a.linkerdIssuerHeals.Stamp(kube.LinkerdIdentityName, now)
	metrics.ControlPlanePodHealsTotal.WithLabelValues(kube.LinkerdIdentityName).Inc()
	log.Info("ACTION: issuer cert rotated (serial changed) — stamped rollout annotation on linkerd-identity")
	if err := heal.StampPersisted(ctx, deploy,
		func(ctx context.Context, data []byte) error {
			_, serr := heal.PatchObject(ctx, heal.MutationOpts{
				CS:     a.cs,
				Obj:    deploy,
				Action: "stamp-annotation",
				Now:    now,
			}, func(ctx context.Context) error {
				_, perr := a.cs.AppsV1().Deployments(kube.LinkerdNS).Patch(ctx,
					kube.LinkerdIdentityName, types.StrategicMergePatchType,
					data, metav1.PatchOptions{})
				return perr
			})
			return serr
		},
		kube.AnnoLastLinkerdIssuerRollout, &a.linkerdIssuerHeals,
		kube.LinkerdIdentityName, now); err != nil {
		metrics.IncError(a.queue)
		log.Error(err, "linkerd-identity persisted cooldown stamp failed")
	}
}
