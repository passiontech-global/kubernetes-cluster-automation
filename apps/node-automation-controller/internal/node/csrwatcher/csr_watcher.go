// csr-watcher — handles kubelet-serving CertificateSigningRequests
// that sit pending forever. k0s/kubeadm nodes request a serving cert
// via signer kubernetes.io/kubelet-serving on join/rotation; nothing
// in-cluster auto-approves them, so a node whose CSR was missed runs
// with a stale serving cert (metrics-server/kubelet API break).
//
// Detect mode (approve=false — default): warn-logs each pending CSR
// once and takes no action — not an error, never IncError.
//
// Approve mode: runs the same checks a conformant kubelet-serving
// approver does before appending an Approved condition via
// UpdateApproval — spec.username is "system:node:<name>", a Node
// named <name> exists, the requester is in system:nodes, the usages
// are the serving triple only, and the x509 CSR inside spec.request
// names exactly that node (CN, O=system:nodes, SANs ⊆ the node's own
// status.addresses — a serving cert may carry no foreign identity).
// Validation failures warn+skip and IncError once per CSR. Capped at
// 5 approvals per run to bound a misbehaving flood.
package csrwatcher

import (
	"cmp"
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/maintenance"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	kubeletServingSigner      = "kubernetes.io/kubelet-serving"
	nodeUserPrefix            = "system:node:"
	nodesGroup                = "system:nodes"
	csrMinAge                 = 15 * time.Minute // fresh CSRs may still be under review
	csrMaxApprovalsRun        = 5
	csrPendingTotalAlertLimit = 200
	csrPendingUserAlertLimit  = 20
	csrEventCooldown          = 30 * time.Minute
	csrMaxEventsSweep         = 20
	csrGCMinAge               = time.Hour
	csrMaxGCPerRun            = 30
	csrMaxRequestBytes        = 64 << 10 // cap PEM payload size before pem.Decode
	csrMinExpirationSeconds   = 600      // k8s certificates.k8s.io/v1 minimum (10m)
	csrMaxExpirationSeconds   = 366 * 24 * 3600
	csrGCEnabledEnv           = "NODE_AUTOMATION_CSR_GC_ENABLED"
	csrEventReasonVolumeHigh  = "CSRVolumeHigh"
	csrEventReasonUserVolHigh = "CSRUsernameVolumeHigh"
	csrStatusApproved         = "approved"
	csrStatusDenied           = "denied"
	csrStatusFailed           = "failed"
	csrStatusPending          = "pending"
)

var csrTotalGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_csr_total",
	Help: "Total CertificateSigningRequests by signer and status (approved, denied, pending, failed).",
}, []string{"signer", "status"})

func init() {
	ctrlmetrics.Registry.MustRegister(csrTotalGauge)
}

type csrWatcher struct {
	cs        kubernetes.Interface
	dyn       dynamic.Interface
	verdict   *maintenance.Verdict
	policy    *heal.Policy
	approve   bool
	gcEnabled bool
	// queue is the module's ops name — stamped from Deps.Name (the
	// registry row) so the periodic's name and every IncError label
	// come from one place.
	queue string
	// now is the wall-clock seam so tests can age a CSR past
	// csrMinAge without sleeping. nil reads as system time.
	now           shared.Clock
	warned        state.SeenSet // detect mode: warn-logged once per CSR
	reported      state.SeenSet // approve mode: IncError fired once per CSR
	csrEmitted    state.GaugeLedger[string]
	eventCooldown state.CooldownSet
}

// Setup registers the 10m sweep — always runs (detect mode
// still reports pending CSRs); `approve` only controls the action.
func Setup(d shared.Deps) error {
	return shared.SetupWithConfig(d, configFromEnv, func(cfg watcherConfig) error {
		w := &csrWatcher{
			cs:        d.CS,
			dyn:       d.Dyn,
			verdict:   d.Maintenance,
			approve:   cfg.approve,
			gcEnabled: cfg.gcEnabled,
			queue:     d.Name,
			now:       shared.SystemClock,
		}
		return shared.AddPeriodic(d.Mgr, w.queue, 10*time.Minute, w.run)
	})
}

// watcherConfig is the module's env-resolved knob set — carried
// through SetupWithConfig's parse step.
type watcherConfig struct {
	approve   bool
	gcEnabled bool
}

// configFromEnv resolves CSR_APPROVER_ENABLED and
// NODE_AUTOMATION_CSR_GC_ENABLED — SUB-gates, not registration gates:
// the sweep registers either way, the flags only control approval/GC.
// SetupWithConfig runs the parse before the Deps.Disabled check.
func configFromEnv() watcherConfig {
	return watcherConfig{
		approve:   envx.Gate("CSR_APPROVER_ENABLED", false),
		gcEnabled: envx.Gate(csrGCEnabledEnv, false),
	}
}

func (w *csrWatcher) run(ctx context.Context) error {
	log := logf.FromContext(ctx)
	now := w.now.Now()

	// Watch-cache list across all signers so one read feeds both the
	// cluster-wide CSR census and kubelet-serving approval/GC (approval
	// re-checks live Node addresses and uses optimistic RV updates; GC
	// uses UID-preconditioned deletes).
	csrs, err := kube.ListAll(ctx,
		metav1.ListOptions{
			Limit:           kube.DefaultListPageSize,
			ResourceVersion: "0",
		},
		kube.CertificateSigningRequests(w.cs))
	if err != nil {
		return fmt.Errorf("list certificatesigningrequests: %w", err)
	}

	w.recordCSRCensusAndVolumeAlerts(ctx, log, csrs, now)

	approved, pending := 0, 0
	for i := range csrs {
		csr := &csrs[i]
		if csr.Spec.SignerName != kubeletServingSigner {
			continue
		}
		if csrDecided(csr) {
			continue
		}
		if now.Sub(csr.CreationTimestamp.Time) <= csrMinAge {
			continue
		}
		pending++
		if !w.approve {
			if w.warned.Add(csr.Name) {
				log.Info("WARN: pending kubelet-serving CSR — "+
					"auto-approve disabled, manual `kubectl certificate approve` needed",
					"csr", csr.Name, "username", csr.Spec.Username)
			}
			continue
		}
		if approved >= csrMaxApprovalsRun {
			log.Info("SKIP rest: approval cap reached",
				"cap", csrMaxApprovalsRun, "csr", csr.Name, "pending", pending)
			break
		}
		if !w.validNodeCSR(ctx, csr) {
			continue
		}
		// One timestamp for both fields — the in-tree approver sets
		// LastUpdateTime AND LastTransitionTime, and consumers that
		// key on transition time (kubectl certificate, cert-manager's
		// approver parity checks) read it as unset otherwise.
		// DeepCopy before mutating Status.Conditions so dry-run
		// suppression or UpdateApproval failure never poisons csrs[i]
		// for same-sweep gcSupersededCSRs.
		stamp := metav1.NewTime(now)
		toApprove := csr.DeepCopy()
		toApprove.Status.Conditions = append(toApprove.Status.Conditions,
			certificatesv1.CertificateSigningRequestCondition{
				Type:               certificatesv1.CertificateApproved,
				Status:             corev1.ConditionTrue,
				Reason:             "NodeOpsAutoApprove",
				Message:            "validated by node-automation-controller",
				LastUpdateTime:     stamp,
				LastTransitionTime: stamp,
			})
		var updatedCSR *certificatesv1.CertificateSigningRequest
		executed, err := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     w.cs,
			Obj:    csr,
			Action: "approve-kubelet-serving-csr",
			Now:    now,
			Policy: w.policy,
		}, func(ctx context.Context) error {
			var uerr error
			updatedCSR, uerr = w.cs.CertificatesV1().CertificateSigningRequests().
				UpdateApproval(ctx, toApprove.Name, toApprove, metav1.UpdateOptions{})
			return uerr
		})
		if err != nil {
			metrics.IncError(w.queue)
			log.Error(err, "CSR approval failed", "csr", csr.Name)
			continue
		}
		if !executed {
			continue
		}
		if updatedCSR != nil {
			csrs[i] = *updatedCSR
		} else {
			csrs[i] = *toApprove
		}
		approved++
		log.Info("APPROVED kubelet-serving CSR",
			"csr", csr.Name,
			"node", csr.Spec.Username[len(nodeUserPrefix):])
	}

	deleted := 0
	if w.gcEnabled {
		deleted = w.gcSupersededCSRs(ctx, log, csrs, now)
	}

	// Prune the warn-once/report-once sets for CSRs that vanished
	// (approved/denied then garbage-collected, or deleted) — keyed by
	// the churn-prone csr-xxxxx names, they would grow forever. The
	// main loop breaks on the approval cap, so this needs its own
	// pass over the full list.
	seen := map[string]struct{}{}
	for i := range csrs {
		seen[csrs[i].Name] = struct{}{}
	}
	live := func(name string) bool {
		_, ok := seen[name]
		return ok
	}
	w.warned.Prune(live)
	w.reported.Prune(live)
	log.Info("sweep done", "pending", pending, "approved", approved, "gcDeleted", deleted)
	return nil
}

func csrClassifyStatus(csr *certificatesv1.CertificateSigningRequest) string {
	var hasDenied, hasApproved bool
	for _, c := range csr.Status.Conditions {
		if c.Status == corev1.ConditionFalse {
			continue
		}
		switch c.Type {
		case certificatesv1.CertificateFailed:
			return csrStatusFailed
		case certificatesv1.CertificateDenied:
			hasDenied = true
		case certificatesv1.CertificateApproved:
			hasApproved = true
		}
	}
	if hasDenied {
		return csrStatusDenied
	}
	if hasApproved {
		return csrStatusApproved
	}
	return csrStatusPending
}

func (w *csrWatcher) recordCSRCensusAndVolumeAlerts(
	ctx context.Context,
	log logr.Logger,
	csrs []certificatesv1.CertificateSigningRequest,
	now time.Time,
) {
	type signerStatusKey struct {
		signer string
		status string
	}
	counts := map[signerStatusKey]int{}
	pendingByUser := map[string]int{}
	totalPending := 0

	for i := range csrs {
		csr := &csrs[i]
		signer := cmp.Or(strings.TrimSpace(csr.Spec.SignerName), "unknown")
		status := csrClassifyStatus(csr)
		counts[signerStatusKey{signer: signer, status: status}]++
		if status == csrStatusPending {
			totalPending++
			user := cmp.Or(strings.TrimSpace(csr.Spec.Username), "unknown")
			pendingByUser[user]++
		}
	}

	w.csrEmitted.Begin()
	for k, n := range counts {
		ledgerKey := k.signer + "\x00" + k.status
		w.csrEmitted.Set(csrTotalGauge, float64(n), ledgerKey, k.signer, k.status)
	}
	w.csrEmitted.Prune(csrTotalGauge.DeleteLabelValues)

	em := k8sevents.NewEventEmitter(w.cs, log, &w.eventCooldown, csrEventCooldown, csrMaxEventsSweep, w.queue, now)
	if totalPending > csrPendingTotalAlertLimit {
		note := fmt.Sprintf("Cluster has %d pending CertificateSigningRequests across all signers (threshold >%d)",
			totalPending, csrPendingTotalAlertLimit)
		log.Info("WARN: "+note, "pendingTotal", totalPending, "threshold", csrPendingTotalAlertLimit)
		em.Emit(ctx, "csr-volume-total", k8sevents.WarningEvent{
			Namespace: metav1.NamespaceDefault,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Namespace",
				Name:       metav1.NamespaceDefault,
			},
			Reason: csrEventReasonVolumeHigh,
			Note:   note,
		})
	}

	var highUsers []string
	for user, n := range pendingByUser {
		if n > csrPendingUserAlertLimit {
			highUsers = append(highUsers, user)
		}
	}
	slices.Sort(highUsers)
	for _, user := range highUsers {
		n := pendingByUser[user]
		note := fmt.Sprintf("CSR requester %q has %d pending CertificateSigningRequests (threshold >%d)",
			user, n, csrPendingUserAlertLimit)
		log.Info("WARN: "+note, "username", user, "pending", n, "threshold", csrPendingUserAlertLimit)
		if !em.Capped() {
			em.Emit(ctx, "csr-volume-user:"+user, k8sevents.WarningEvent{
				Namespace: metav1.NamespaceDefault,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Namespace",
					Name:       metav1.NamespaceDefault,
				},
				Reason: csrEventReasonUserVolHigh,
				Note:   note,
			})
		}
	}
}

func (w *csrWatcher) gcSupersededCSRs(
	ctx context.Context,
	log logr.Logger,
	csrs []certificatesv1.CertificateSigningRequest,
	now time.Time,
) int {
	// Group kubelet-serving CSRs (pending or approved) by username so the
	// newest CSR per node/username is ALWAYS retained.
	newestByUser := map[string]string{}
	newestAtByUser := map[string]time.Time{}
	for i := range csrs {
		csr := &csrs[i]
		if csr.DeletionTimestamp != nil || csr.Spec.SignerName != kubeletServingSigner {
			continue
		}
		user := strings.TrimSpace(csr.Spec.Username)
		if user == "" {
			continue
		}
		status := csrClassifyStatus(csr)
		if status != csrStatusPending && status != csrStatusApproved {
			continue
		}
		ts := csr.CreationTimestamp.Time
		curName, seen := newestByUser[user]
		curTS := newestAtByUser[user]
		if !seen || ts.After(curTS) || (ts.Equal(curTS) && csr.Name > curName) {
			newestByUser[user] = csr.Name
			newestAtByUser[user] = ts
		}
	}

	var candidates []*certificatesv1.CertificateSigningRequest
	for i := range csrs {
		csr := &csrs[i]
		if csr.DeletionTimestamp != nil || csr.Spec.SignerName != kubeletServingSigner {
			continue
		}
		if csrDecided(csr) {
			continue
		}
		user := strings.TrimSpace(csr.Spec.Username)
		if user == "" {
			continue
		}
		if newestByUser[user] == csr.Name {
			continue // ALWAYS retain newest CSR per node/username
		}
		if csr.CreationTimestamp.IsZero() || now.Sub(csr.CreationTimestamp.Time) <= csrGCMinAge {
			continue
		}
		candidates = append(candidates, csr)
	}
	if len(candidates) == 0 {
		return 0
	}

	// Deterministic oldest-first pruning up to csrMaxGCPerRun.
	slices.SortFunc(candidates, func(a, b *certificatesv1.CertificateSigningRequest) int {
		if !a.CreationTimestamp.Time.Equal(b.CreationTimestamp.Time) {
			if a.CreationTimestamp.Before(&b.CreationTimestamp) {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.Name, b.Name)
	})

	proceed, unverifiable := heal.Allowed(ctx, log, heal.GateOpts{
		Scope:              heal.ScopeAny,
		Action:             "gc-superseded-csr",
		SkipBudget:         true,
		SkipPartitionGuard: true,
		Verdict:            w.verdict,
		CS:                 w.cs,
		Dyn:                w.dyn,
		Now:                now,
		Policy:             w.policy,
	})
	if unverifiable {
		metrics.IncError(w.queue)
		return 0
	}
	if !proceed {
		return 0
	}

	deleted := 0
	for _, csr := range candidates {
		if deleted >= csrMaxGCPerRun {
			log.Info("SKIP rest: CSR GC cap reached", "cap", csrMaxGCPerRun, "remaining", len(candidates)-deleted)
			break
		}
		uid := csr.UID
		executed, err := heal.DeleteObject(ctx, heal.MutationOpts{
			CS:     w.cs,
			Obj:    csr,
			Action: "gc-superseded-csr",
			Now:    now,
			Policy: w.policy,
		}, func(dctx context.Context) error {
			return w.cs.CertificatesV1().CertificateSigningRequests().
				Delete(dctx, csr.Name, kube.UIDDeleteOptions(uid, metav1.DeletePropagationBackground))
		})
		if err != nil {
			if apierrors.IsNotFound(err) || apierrors.IsConflict(err) {
				continue
			}
			metrics.IncError(w.queue)
			log.Error(err, "superseded CSR delete failed", "csr", csr.Name, "username", csr.Spec.Username)
			continue
		}
		if !executed {
			continue
		}
		deleted++
		log.Info("DELETED superseded pending kubelet-serving CSR",
			"csr", csr.Name, "username", csr.Spec.Username,
			"age", now.Sub(csr.CreationTimestamp.Time).Round(time.Minute))
	}
	return deleted
}

// validNodeCSR enforces the kubelet-serving binding a conformant
// approver applies: the requester must be system:node:<name> in
// system:nodes, the Node must exist, the usages must be the serving
// triple only, and the embedded x509 CSR must ask for THIS node's
// identity — CN=system:node:<name>, O=system:nodes, and every SAN
// drawn from the node's own status.addresses (a serving cert naming
// another host/IP is an impersonation attempt). Every rejection path
// fails closed: a malformed or unverifiable CSR is skipped, never
// approved. Failures warn every run but IncError only once per CSR.
func (w *csrWatcher) validNodeCSR(ctx context.Context,
	csr *certificatesv1.CertificateSigningRequest) bool {
	log := logf.FromContext(ctx)
	fail := func(reason string) bool {
		if w.reported.Add(csr.Name) {
			metrics.IncError(w.queue)
		}
		log.Info("WARN: CSR failed validation — skipping",
			"csr", csr.Name, "username", csr.Spec.Username, "reason", reason)
		return false
	}
	nodeName := strings.TrimPrefix(csr.Spec.Username, nodeUserPrefix)
	if nodeName == "" || nodeName == csr.Spec.Username {
		return fail("username is not " + nodeUserPrefix + "<nodeName>")
	}
	// The requester must actually sit in the nodes group — the
	// username string is just a claim, spec.groups is what the
	// apiserver authenticated.
	if !slices.Contains(csr.Spec.Groups, nodesGroup) {
		return fail("requester groups lack " + nodesGroup)
	}
	// Require DigitalSignature + ServerAuth; permit KeyEncipherment (RSA),
	// and reject any other usage (such as clientAuth). Real ECDSA/Ed25519
	// kubelet-serving CSRs omit KeyEncipherment (H29).
	hasDS := false
	hasSA := false
	for _, u := range csr.Spec.Usages {
		switch u {
		case certificatesv1.UsageDigitalSignature:
			hasDS = true
		case certificatesv1.UsageServerAuth:
			hasSA = true
		case certificatesv1.UsageKeyEncipherment:
		default:
			return fail("usage not allowed for kubelet-serving: " + string(u))
		}
	}
	if !hasDS || !hasSA {
		return fail("usages missing required digital signature or server auth")
	}
	if csr.Spec.ExpirationSeconds != nil {
		exp := *csr.Spec.ExpirationSeconds
		if exp < csrMinExpirationSeconds || exp > csrMaxExpirationSeconds {
			return fail(fmt.Sprintf("expirationSeconds %d outside allowed range [%d, %d]",
				exp, csrMinExpirationSeconds, csrMaxExpirationSeconds))
		}
	}
	if len(csr.Spec.Request) == 0 || len(csr.Spec.Request) > csrMaxRequestBytes {
		return fail(fmt.Sprintf("spec.request size %d outside allowed range (0, %d]",
			len(csr.Spec.Request), csrMaxRequestBytes))
	}
	block, _ := pem.Decode(csr.Spec.Request)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return fail("spec.request is not a PEM certificate request")
	}
	req, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return fail("unparseable x509 CSR: " + err.Error())
	}
	if err := req.CheckSignature(); err != nil {
		return fail("CSR signature invalid: " + err.Error())
	}
	// The CSR must ask for the same identity the username claims —
	// not for some other node (and not for a non-node CN at all).
	if req.Subject.CommonName != nodeUserPrefix+nodeName {
		return fail("CSR CN is not " + csr.Spec.Username)
	}
	if len(req.Subject.Organization) != 1 || req.Subject.Organization[0] != nodesGroup {
		return fail("CSR O must be solely " + nodesGroup)
	}
	node, err := w.cs.CoreV1().Nodes().Get(ctx, nodeName, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return fail("node does not exist: " + nodeName)
		}
		// A transient Get failure is not proof the node is absent —
		// still fail closed, but record what actually happened.
		return fail("node lookup failed: " + err.Error())
	}
	// Every SAN must resolve to this node's own addresses — a
	// kubelet-serving cert may name only the node it serves.
	// Email/URI SANs have no place in a serving cert at all.
	dnsOK := map[string]struct{}{}
	ipOK := map[netip.Addr]struct{}{}
	for _, a := range node.Status.Addresses {
		switch a.Type {
		case corev1.NodeInternalDNS, corev1.NodeExternalDNS, corev1.NodeHostName:
			dnsOK[a.Address] = struct{}{}
		case corev1.NodeInternalIP, corev1.NodeExternalIP:
			if addr, perr := netip.ParseAddr(a.Address); perr == nil {
				ipOK[addr.Unmap()] = struct{}{}
			}
		}
	}
	if len(req.EmailAddresses) > 0 || len(req.URIs) > 0 {
		return fail("CSR carries non-DNS/IP SANs")
	}
	if len(req.DNSNames)+len(req.IPAddresses) == 0 {
		return fail("CSR carries no DNS or IP SANs")
	}
	for _, d := range req.DNSNames {
		if _, ok := dnsOK[d]; !ok {
			return fail("CSR DNS SAN is not a node address: " + d)
		}
	}
	for _, ip := range req.IPAddresses {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			return fail("CSR IP SAN is invalid")
		}
		if _, match := ipOK[addr.Unmap()]; !match {
			return fail("CSR IP SAN is not a node address: " + ip.String())
		}
	}
	return true
}

// csrDecided reports whether the CSR already has a terminal
// Approved/Denied/Failed condition.
func csrDecided(csr *certificatesv1.CertificateSigningRequest) bool {
	return csrClassifyStatus(csr) != csrStatusPending
}
