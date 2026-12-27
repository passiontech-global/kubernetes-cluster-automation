// immutable_job_healer.go — the immutable-job-heal immutable-Job apply error
// healer of helmrelease-unlocker: a Flux Kustomization Ready=False
// >=15m on a `field is immutable` Job apply error gets the
// completed/failed Job reaped so kustomize-controller can recreate
// it. The 30m cooldown rides the in-RAM ledger plus the persisted
// passiontech.dev/last-immutable-job-heal stamp on the Kustomization.
package helmreleaseunlocker

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

const (
	// immutable-job-heal — a Flux Kustomization Ready=False >=15m on an
	// immutable-Job apply error gets the completed/failed Job
	// deleted so kustomize-controller recreates it; the cooldown is
	// per-Kustomization (in-RAM + persisted annotation).
	immutableJobMinAge        = 15 * time.Minute
	immutableJobCooldown      = 30 * time.Minute
	immutableJobHealAnno      = kube.AnnoLastImmutableJobHeal
	fluxKustomizeNameLabel    = "kustomize.toolkit.fluxcd.io/name"
	fluxKustomizeNamespaceLbl = "kustomize.toolkit.fluxcd.io/namespace"
)

// immutableJobRe extracts the Job reference out of the kustomize
// apply error `Job.batch "<name>" is invalid: ... field is
// immutable`. The apiserver qualifies the name as "ns/name" when the
// request carried a namespace — capture both halves so the healer
// targets the namespace the apply actually failed in, not a guess.
var immutableJobRe = regexp.MustCompile(`Job\.batch "([a-z0-9](?:[a-z0-9.-]*/)?[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)" is invalid`)

// fluxJobRefRe catches Flux's resource-ref rendering `Job/<ns>/<name>`
// inside Ready=False messages — kustomize-controller reports apply
// failures against the inventory ref, which always carries the
// namespace the object lives in.
var fluxJobRefRe = regexp.MustCompile(`\bJob/([a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)/([a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)\b`)

// healImmutableJobs scans Kustomizations (listed by the caller —
// shared with the artifact-source healer so the sweep pages it
// once, nil on pre-v1 flux) for Ready=False >=15m whose
// message is the immutable-Job apply error: a Job manifest changed an
// immutable field (spec.template), so apply fails forever until the
// OLD Job object disappears — and a Job that already ran to Complete
// or Failed is pure residue. Deleting it unblocks the apply. The
// 30m cooldown rides the in-RAM ledger + the persisted
// passiontech.dev/last-immutable-job-heal stamp on the Kustomization.
func (u *helmReleaseUnlocker) healImmutableJobs(ctx context.Context,
	kustomizations *unstructured.UnstructuredList) {
	log := logf.FromContext(ctx)
	if kustomizations == nil {
		return // pre-v1 flux or a failed list — nothing to scan
	}
	now := u.now.Now()
	for i := range kustomizations.Items {
		k := &kustomizations.Items[i]
		if suspended, _ := k8smeta.NestedBool(k.Object, "spec", "suspend"); suspended {
			continue
		}
		c, _ := k8smeta.ConditionOf(k.Object, "Ready")
		if c.Status != "False" {
			continue
		}
		// Require both `Job.batch "<name>" is invalid` and `field is
		// immutable` within the same error line/clause (M-25), so an
		// unrelated Job error in a multi-resource failure cannot match a
		// different resource's immutability error.
		var m []string
		for _, seg := range strings.FieldsFunc(c.Message, func(r rune) bool {
			return r == '\n' || r == ';'
		}) {
			if !strings.Contains(strings.ToLower(seg), "field is immutable") {
				continue
			}
			if found := immutableJobRe.FindStringSubmatch(seg); found != nil {
				m = found
				break
			}
		}
		if m == nil {
			continue
		}
		// The captured ref is "name" or "ns/name" — split it so the
		// namespace the apiserver rejected is used verbatim.
		jobRefNS, jobName := "", m[1]
		if idx := strings.LastIndex(jobName, "/"); idx >= 0 {
			jobRefNS, jobName = jobName[:idx], jobName[idx+1:]
		}
		// Only match a Flux Job/<ns>/<name> ref targeting the SAME jobName
		// (never overwrite jobName with an earlier Job in a multi-error message, M23).
		for _, fm := range fluxJobRefRe.FindAllStringSubmatch(c.Message, -1) {
			if fm[2] == jobName && (jobRefNS == "" || fm[1] == jobRefNS) {
				jobRefNS = fm[1]
				break
			}
		}
		since := c.LastTransitionTime
		if since.IsZero() {
			since = k.GetCreationTimestamp().Time
		}
		if now.Sub(since) < immutableJobMinAge {
			continue
		}
		key := k.GetNamespace() + "/" + k.GetName()
		// Cooldown: wider of the in-RAM ledger and the persisted stamp.
		if heal.PersistedCooledDown(ctx, &u.immutableJob.healed, k,
			immutableJobHealAnno, key, immutableJobCooldown, now) {
			continue
		}
		// Resolve the Job's namespace: when spec.targetNamespace is set,
		// enforce jobRefNS == targetNamespace strictly; when empty, allow
		// cluster-admin flux-system Kustomizations to target workload
		// namespaces (still gated by Flux ownership labels below), while
		// pinning tenant Kustomizations to their own namespace.
		tns, _ := k8smeta.NestedString(k.Object, "spec", "targetNamespace")
		jobNS := k.GetNamespace()
		if tns != "" {
			jobNS = tns
			if jobRefNS != "" && jobRefNS != jobNS {
				log.Info("skip: immutable Job namespace does not match Kustomization target namespace",
					"kustomization", key, "expectedNS", jobNS, "messageNS", jobRefNS, "job", jobName)
				continue
			}
		} else if jobRefNS != "" && jobRefNS != jobNS {
			if k.GetNamespace() == "flux-system" {
				jobNS = jobRefNS
			} else {
				log.Info("skip: immutable Job namespace does not match Kustomization target namespace",
					"kustomization", key, "expectedNS", jobNS, "messageNS", jobRefNS, "job", jobName)
				continue
			}
		}
		job, err := u.cs.BatchV1().Jobs(jobNS).Get(ctx, jobName, metav1.GetOptions{})
		gone, err := kube.ConfirmAbsent(err)
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, context.Canceled) {
				metrics.IncError(u.queue)
			}
			log.Error(err, "immutable-job lookup failed", "kustomization", key, "job", jobNS+"/"+jobName)
			continue
		}
		if gone {
			continue // already gone — nothing to reap
		}
		if job.Labels[fluxKustomizeNameLabel] != k.GetName() ||
			job.Labels[fluxKustomizeNamespaceLbl] != k.GetNamespace() {
			log.Info("skip: immutable Job does not carry matching Flux Kustomization ownership labels",
				"kustomization", key, "job", jobNS+"/"+job.Name,
				"labelName", job.Labels[fluxKustomizeNameLabel],
				"labelNamespace", job.Labels[fluxKustomizeNamespaceLbl])
			continue
		}
		if job.DeletionTimestamp != nil {
			log.Info("skip: immutable Job already terminating",
				"kustomization", key, "job", jobNS+"/"+job.Name)
			continue
		}
		done := job.Status.Active == 0 && kube.JobTerminal(job)
		if !done {
			log.Info("skip: immutable Job still active — deleting it mid-run would orphan its pods",
				"kustomization", key, "job", jobNS+"/"+job.Name)
			continue
		}
		targetObj := metav1.Object(job)
		if heal.ObjectSelfHealMode(ctx, k) != "" {
			targetObj = k
		}
		executed, err := heal.DeleteObject(ctx, heal.MutationOpts{
			CS:     u.cs,
			Obj:    targetObj,
			Action: "delete-immutable-job",
			Now:    now,
		}, func(ctx context.Context) error {
			return u.cs.BatchV1().Jobs(jobNS).Delete(ctx, job.Name,
				kube.UIDDeleteOptions(job.UID, metav1.DeletePropagationBackground))
		})
		if err != nil {
			if apierrors.IsNotFound(err) || apierrors.IsConflict(err) {
				// Raced with kustomize-controller's own recreate or a
				// prior heal — the apply is already unblocked. Benign:
				// a skip, not an error (cilium-identity janitor parity).
				log.Info("skip: immutable Job already gone or changed concurrently — raced with its own cleanup",
					"kustomization", key, "job", jobNS+"/"+job.Name)
				continue
			}
			if ctx.Err() == nil && !errors.Is(err, context.Canceled) {
				metrics.IncError(u.queue)
			}
			log.Error(err, "immutable job delete failed", "job", jobNS+"/"+job.Name)
			continue
		}
		if !executed {
			continue
		}
		log.Info("ACTION: delete completed/failed immutable Job — apply can recreate it",
			"kustomization", key, "job", jobNS+"/"+job.Name)
		// The in-RAM stamp lands WITH the heal — the Job is already
		// deleted, so a failed annotation write below must not refund
		// the cooldown (the annotation is only the restart-proof half).
		u.immutableJob.healed.Stamp(key, now)
		// Persist the stamp — the durable half of the 30m cooldown.
		payload, err := kube.MergePatchAnnos(map[string]any{
			immutableJobHealAnno: now.UTC().Format(time.RFC3339),
		})
		if err != nil {
			continue
		}
		if _, err := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     u.cs,
			Obj:    k,
			Action: "stamp-immutable-job-heal",
			Now:    now,
		}, func(ctx context.Context) error {
			_, perr := u.dyn.Resource(fluxKustomizationGVR).Namespace(k.GetNamespace()).
				Patch(ctx, k.GetName(), types.MergePatchType, payload, metav1.PatchOptions{})
			return perr
		}); err != nil {
			if ctx.Err() == nil && !errors.Is(err, context.Canceled) {
				metrics.IncError(u.queue)
			}
			log.Error(err, "immutable-job heal stamp failed", "kustomization", key)
		}
	}
}
