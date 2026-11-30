// cronjob.go — shared batch/v1 CronJob → manual Job instantiation
// helper used by cronjob-catchup and cert-drift-auditor (nebula-pki
// rotator trigger).
package kube

import (
	"maps"
	"strings"

	batchv1 "k8s.io/api/batch/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const cronJobManualNameMax = 63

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

	name := cj.Name
	if maxLen := cronJobManualNameMax - len(suffix); maxLen > 0 && len(name) > maxLen {
		name = strings.TrimRight(name[:maxLen], "-.")
	} else if maxLen <= 0 {
		name = ""
	}

	return &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name + suffix,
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
