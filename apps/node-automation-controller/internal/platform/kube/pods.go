// pods.go — Pod- and DaemonSet-shape helpers shared by several
// modules: the "rollout settled" verdict, the pod Ready condition
// read, and the spec container-name probe the pinned patchers rely
// on.
package kube

import (
	"context"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
)

// ---------------------------------------------------------------------------
// DaemonSet helpers.
// ---------------------------------------------------------------------------

// DaemonSetSettled mirrors the bash "rollout settled" check:
// observedGeneration == generation, updatedNumberScheduled ==
// desiredNumberScheduled and numberReady == desiredNumberScheduled.
func DaemonSetSettled(ds *appsv1.DaemonSet) bool {
	return ds.Status.ObservedGeneration == ds.Generation &&
		ds.Status.UpdatedNumberScheduled == ds.Status.DesiredNumberScheduled &&
		ds.Status.NumberReady == ds.Status.DesiredNumberScheduled
}

// PodReadyCond reports whether the pod's Ready condition is True.
func PodReadyCond(p *corev1.Pod) bool {
	for _, c := range p.Status.Conditions {
		if c.Type == corev1.PodReady {
			return c.Status == corev1.ConditionTrue
		}
	}
	return false
}

// PodControllerKey returns the cooldown/ledger key that survives pod
// replacement: "<ns>/<controller name>" when a controller owner
// reference exists — a "<ns>/<pod>" key is useless for workload pods
// because the recreated pod carries a fresh random suffix (Deployment
// pods get the ReplicaSet's name, which outlives every pod it
// spawns), so the re-heal of the SAME failure reads as a brand-new
// target and fires every sweep. Standalone pods fall back to
// "<ns>/<pod>" — with no controller there is no churn to key across.
func PodControllerKey(p *corev1.Pod) string {
	if ref := metav1.GetControllerOf(p); ref != nil && ref.Name != "" {
		return p.Namespace + "/" + ref.Name
	}
	return p.Namespace + "/" + p.Name
}

// PodSpecHasContainer reports whether the pod spec carries a container
// named name. The pinned patchers' strategic-merge patches merge
// containers by name and cannot create one (a name-only entry has no
// image and the apiserver rejects the pod spec), so a missing
// container must be a skip, not a patch.
func PodSpecHasContainer(ps *corev1.PodSpec, name string) bool {
	for i := range ps.Containers {
		if ps.Containers[i].Name == name {
			return true
		}
	}
	return false
}

// IsNativeSidecarContainer reports whether c is a K8s 1.29+ native
// sidecar (an initContainer with restartPolicy: Always).
func IsNativeSidecarContainer(c corev1.Container) bool {
	return c.RestartPolicy != nil && *c.RestartPolicy == corev1.ContainerRestartPolicyAlways
}

// PodReadySince returns the pod's PodReady=True LastTransitionTime —
// the clock for stable-age fuses and "settled for >= min" gates.
// ok=false when the pod is not Ready, or the Ready condition is
// missing / carries a zero transition time — an unverifiable age is
// never treated as a settled pod (mirrors PodReadyCond, which reads
// the first PodReady-typed condition).
func PodReadySince(pod *corev1.Pod) (since time.Time, ok bool) {
	for _, c := range pod.Status.Conditions {
		if c.Type == corev1.PodReady {
			if c.Status != corev1.ConditionTrue || c.LastTransitionTime.IsZero() {
				return time.Time{}, false
			}
			return c.LastTransitionTime.Time, true
		}
	}
	return time.Time{}, false
}

// PodUnreadyFor reports how long the pod's Ready condition has been
// non-True. Missing/zero transition time or a Ready=True condition
// both fail closed (not counted as stale-unready).
func PodUnreadyFor(pod *corev1.Pod, now time.Time) (time.Duration, bool) {
	for _, c := range pod.Status.Conditions {
		if c.Type != corev1.PodReady {
			continue
		}
		if c.Status == corev1.ConditionTrue || c.LastTransitionTime.IsZero() {
			return 0, false
		}
		return now.Sub(c.LastTransitionTime.Time), true
	}
	return 0, false
}

// PodMergePatcher returns the patch func heal.FirstSeenPersisted /
// heal.ClearPersistedFirstSeen take when a first-seen stamp is
// carried on the pod itself: a JSON merge patch to the pod object —
// the annotation survives an operator restart that would otherwise
// re-arm an in-memory window mid-incident.
func PodMergePatcher(cs kubernetes.Interface, pod *corev1.Pod) func(context.Context, []byte) error {
	return func(ctx context.Context, data []byte) error {
		_, err := cs.CoreV1().Pods(pod.Namespace).Patch(ctx,
			pod.Name, types.MergePatchType, data, metav1.PatchOptions{})
		return err
	}
}

// PodClaimedPVCs returns the PVC claim names referenced by pod's
// PersistentVolumeClaim and generic Ephemeral volumes.
func PodClaimedPVCs(pod *corev1.Pod) []string {
	var claims []string
	for _, v := range pod.Spec.Volumes {
		switch {
		case v.PersistentVolumeClaim != nil:
			if v.PersistentVolumeClaim.ClaimName != "" {
				claims = append(claims, v.PersistentVolumeClaim.ClaimName)
			}
		case v.Ephemeral != nil:
			// Generic ephemeral volumes materialize a PVC named
			// <pod>-<volume> owned by the pod.
			claims = append(claims, pod.Name+"-"+v.Name)
		}
	}
	return claims
}

// LeaseHolderPodCandidates returns candidate pod names derived from a
// coordinationv1.Lease's HolderIdentity ("<pod>_<uuid>" tries the pod
// prefix first, then the verbatim identity).
func LeaseHolderPodCandidates(lease *coordinationv1.Lease) []string {
	if lease == nil || lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity == "" {
		return nil
	}
	holder := *lease.Spec.HolderIdentity
	if i := strings.LastIndex(holder, "_"); i > 0 {
		return []string{holder[:i], holder}
	}
	return []string{holder}
}

// JobHasCondition reports whether job j carries condType with status True.
func JobHasCondition(j *batchv1.Job, condType batchv1.JobConditionType) bool {
	for _, c := range j.Status.Conditions {
		if c.Type == condType && c.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

// JobTerminal reports whether job j has reached JobComplete=True or JobFailed=True.
func JobTerminal(j *batchv1.Job) bool {
	return JobHasCondition(j, batchv1.JobComplete) || JobHasCondition(j, batchv1.JobFailed)
}

// NormalizeOwnerWorkload resolves an owner reference's (Kind, Name) pair,
// normalizing ReplicaSet owners with a pod-template-hash suffix to their
// owning ("Deployment", <deployment-name>).
func NormalizeOwnerWorkload(kind, name string) (normKind, normName string) {
	if kind == "ReplicaSet" {
		if dep := DeploymentFromReplicaSetName(name); dep != "" {
			return "Deployment", dep
		}
	}
	return kind, name
}

// PodStartupSince returns when pod entered its initialization/startup phase
// (PodInitialized=False LastTransitionTime if set, else StartTime or
// CreationTimestamp, clamped forward to PodScheduled=True if scheduling happened
// later).
func PodStartupSince(pod *corev1.Pod) time.Time {
	var since time.Time
	for _, cond := range pod.Status.Conditions {
		if cond.Type == corev1.PodInitialized && cond.Status == corev1.ConditionFalse {
			if !cond.LastTransitionTime.IsZero() {
				since = cond.LastTransitionTime.Time
			}
			break
		}
	}
	if since.IsZero() {
		if pod.Status.StartTime != nil && !pod.Status.StartTime.IsZero() {
			since = pod.Status.StartTime.Time
		} else {
			since = pod.CreationTimestamp.Time
		}
	}
	for _, cond := range pod.Status.Conditions {
		if cond.Type == corev1.PodScheduled && cond.Status == corev1.ConditionTrue &&
			!cond.LastTransitionTime.IsZero() && cond.LastTransitionTime.Time.After(since) {
			since = cond.LastTransitionTime.Time
		}
	}
	return since
}

// IsDNSPod reports whether pod is a CoreDNS or node-local-dns pod by name
// prefix or standard Kubernetes DNS app labels.
func IsDNSPod(pod *corev1.Pod) bool {
	if strings.HasPrefix(pod.Name, "coredns-") ||
		strings.HasPrefix(pod.Name, "node-local-dns-") {
		return true
	}
	switch pod.Labels["k8s-app"] {
	case "kube-dns", "node-local-dns":
		return true
	}
	return pod.Labels["app.kubernetes.io/name"] == "coredns" ||
		pod.Labels["app.kubernetes.io/name"] == "node-local-dns"
}

// PodSandboxNoIPCondition reports whether pod is scheduled onto a node
// without hostNetwork, has an empty PodIP/PodIPs, and currently carries
// PodReadyToStartContainers=False caused by an IP-less / not-ready sandbox
// (excluding image pull and container config errors).
func PodSandboxNoIPCondition(pod *corev1.Pod) (corev1.PodCondition, bool) {
	if pod == nil || pod.Spec.HostNetwork || pod.Spec.NodeName == "" {
		return corev1.PodCondition{}, false
	}
	if pod.Status.PodIP != "" || len(pod.Status.PodIPs) > 0 {
		return corev1.PodCondition{}, false
	}
	if pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
		return corev1.PodCondition{}, false
	}
	for _, cs := range pod.Status.InitContainerStatuses {
		if isNonSandboxContainerWaiting(cs.State.Waiting) {
			return corev1.PodCondition{}, false
		}
	}
	for _, cs := range pod.Status.ContainerStatuses {
		if isNonSandboxContainerWaiting(cs.State.Waiting) {
			return corev1.PodCondition{}, false
		}
	}
	for _, c := range pod.Status.Conditions {
		if c.Type != corev1.PodReadyToStartContainers || c.Status != corev1.ConditionFalse {
			continue
		}
		lowerReason := strings.ToLower(strings.TrimSpace(c.Reason))
		lowerMsg := strings.ToLower(strings.TrimSpace(c.Message))
		if strings.Contains(lowerMsg, "sandbox has no ip") ||
			strings.Contains(lowerMsg, "no ip address") ||
			(lowerReason == "podsandboxnotready" &&
				(lowerMsg == "" ||
					strings.Contains(lowerMsg, "sandbox") ||
					strings.Contains(lowerMsg, "network") ||
					strings.Contains(lowerMsg, "cni") ||
					strings.Contains(lowerMsg, "ip"))) {
			return c, true
		}
	}
	return corev1.PodCondition{}, false
}

// IsPodSandboxNoIP reports whether PodSandboxNoIPCondition matches pod.
func IsPodSandboxNoIP(pod *corev1.Pod) bool {
	_, ok := PodSandboxNoIPCondition(pod)
	return ok
}

func isNonSandboxContainerWaiting(w *corev1.ContainerStateWaiting) bool {
	if w == nil {
		return false
	}
	switch w.Reason {
	case "ImagePullBackOff", "ErrImagePull", "InvalidImageName", "CreateContainerConfigError":
		return true
	}
	return false
}
