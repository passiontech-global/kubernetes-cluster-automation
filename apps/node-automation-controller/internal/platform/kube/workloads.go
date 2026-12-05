// workloads.go — shared workload sizing and CronJob→Job helpers:
// ProportionalReplicas and ManualJobFromCronJob.
package kube

import (
	"maps"
	"strings"

	batchv1 "k8s.io/api/batch/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/k8sname"
)

const cronJobManualNameMax = 63

// ProportionalReplicas is the cluster-proportional-autoscaler
// "linear" formula with includeUnschedulableNodes=true — every Node
// object counts, cordoned or not:
//
//	replicas = max(minReplicas, ceil(totalNodes / nodesPerReplica))
//
// nodesPerReplica<=0 is clamped to 1 — a 0 divisor would otherwise
// mean "one replica per node" anyway under the CPA semantics.
func ProportionalReplicas(totalNodes, minReplicas, nodesPerReplica int) int32 {
	if nodesPerReplica <= 0 {
		nodesPerReplica = 1
	}
	n := (totalNodes + nodesPerReplica - 1) / nodesPerReplica
	if n < minReplicas {
		n = minReplicas
	}
	return int32(n)
}

// ManualJobFromCronJob clones cj.Spec.JobTemplate into a manual
// batch/v1 Job named "<cj.Name><suffix>" (truncating cj.Name so the
// result stays within the 63-char DNS-1123 subdomain limit), stamping
// cronjob.kubernetes.io/instantiate=manual, extraLabels, and a
// ControllerReference back to cj.
func ManualJobFromCronJob(cj *batchv1.CronJob, suffix string, extraLabels map[string]string) *batchv1.Job {
	labels := maps.Clone(cj.Spec.JobTemplate.Labels)
	if labels == nil && len(extraLabels) > 0 {
		labels = map[string]string{}
	}
	for k, v := range extraLabels {
		labels[k] = v
	}
	annotations := maps.Clone(cj.Spec.JobTemplate.Annotations)
	if annotations == nil {
		annotations = map[string]string{}
	}
	annotations["cronjob.kubernetes.io/instantiate"] = "manual"

	var jobName string
	if suffix == "" {
		jobName = k8sname.DNSLabelWithHash(cj.Name, cronJobManualNameMax)
	} else {
		jobName = k8sname.TruncateLabelWithSuffix(cj.Name, strings.TrimPrefix(suffix, "-"), cronJobManualNameMax)
	}

	return &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Name:        jobName,
			Namespace:   cj.Namespace,
			Labels:      labels,
			Annotations: annotations,
			OwnerReferences: []metav1.OwnerReference{
				*metav1.NewControllerRef(cj, batchv1.SchemeGroupVersion.WithKind("CronJob")),
			},
		},
		Spec: *cj.Spec.JobTemplate.Spec.DeepCopy(),
	}
}
