// imagepull_secret_auditor_missing.go — public/credential-provider registry
// exemptions and missing-imagePullSecret workload/pod auditing for
// imagepull-secret-auditor. Split from imagepull_secret_auditor.go.
package gitops

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

var publicImageRegistries = map[string]bool{
	"docker.io":            true,
	"index.docker.io":      true,
	"registry-1.docker.io": true,
	"registry.k8s.io":      true,
	"k8s.gcr.io":           true,
	"mirror.gcr.io":        true,
	"ghcr.io":              true,
	"quay.io":              true,
	"gcr.io":               true,
	"us.gcr.io":            true,
	"eu.gcr.io":            true,
	"asia.gcr.io":          true,
	// Multi-regional Google Artifact Registry hosts used by public OSS
	// registries (e.g. goldilocks, network-problem-detector).
	"us-docker.pkg.dev":          true,
	"europe-docker.pkg.dev":      true,
	"asia-docker.pkg.dev":        true,
	"mcr.microsoft.com":          true,
	"public.ecr.aws":             true,
	"ecr-public.aws.com":         true,
	"cr.l5d.io":                  true,
	"cr.strrl.dev":               true,
	"docker.dragonflydb.io":      true,
	"cgr.dev":                    true,
	"nvcr.io":                    true,
	"docker.elastic.co":          true,
	"registry.access.redhat.com": true,
	"registry.gitlab.com":        true,
	"lscr.io":                    true,
}

// isExemptRegistryHost matches public registries and cloud-provider registries
// backed by kubelet credential providers (regional Artifact Registry, private
// AWS ECR, and Azure ACR) so they do not false-fire MissingImagePullSecret.
func isExemptRegistryHost(host string) bool {
	if host == "localhost" || publicImageRegistries[host] {
		return true
	}
	if strings.HasSuffix(host, "-docker.pkg.dev") && len(host) > len("-docker.pkg.dev") {
		return true
	}
	if strings.HasSuffix(host, ".azurecr.io") && len(host) > len(".azurecr.io") {
		return true
	}
	if rest, ok := strings.CutSuffix(host, ".amazonaws.com"); ok {
		if acct, region, ok2 := strings.Cut(rest, ".dkr.ecr."); ok2 &&
			acct != "" && !strings.Contains(acct, ".") &&
			region != "" && !strings.Contains(region, ".") {
			return true
		}
	}
	return false
}

func imageRegistry(image string) (registry string, hasExplicitDomain bool) {
	img := strings.TrimSpace(image)
	if img == "" {
		return "", false
	}
	slash := strings.IndexByte(img, '/')
	if slash < 0 {
		// Short name e.g. "nginx:1.25" -> Docker Hub.
		return "docker.io", false
	}
	first := img[:slash]
	if !strings.ContainsAny(first, ".:") && first != "localhost" {
		// Org/repo e.g. "library/nginx:1.25" -> Docker Hub.
		return "docker.io", false
	}
	return strings.ToLower(first), true
}

func isPrivateRegistryImage(image string) (string, bool) {
	reg, explicit := imageRegistry(image)
	if !explicit || reg == "" {
		return "", false
	}
	host := reg
	if colon := strings.IndexByte(reg, ':'); colon >= 0 {
		host = reg[:colon]
	}
	if isExemptRegistryHost(host) {
		return "", false
	}
	return reg, true
}

func hasEffectivePullSecret(ns, saName string, lrefs []corev1.LocalObjectReference, saHasPullSecrets map[string]bool) bool {
	for _, r := range lrefs {
		if r.Name != "" {
			return true
		}
	}
	if saName == "" {
		saName = "default"
	}
	return saHasPullSecrets[ns+"/"+saName]
}

func privateRegistriesForPodSpec(spec *corev1.PodSpec) []string {
	seen := map[string]bool{}
	check := func(image string) {
		if reg, ok := isPrivateRegistryImage(image); ok {
			seen[reg] = true
		}
	}
	for i := range spec.InitContainers {
		check(spec.InitContainers[i].Image)
	}
	for i := range spec.Containers {
		check(spec.Containers[i].Image)
	}
	for i := range spec.EphemeralContainers {
		check(spec.EphemeralContainers[i].Image)
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for reg := range seen {
		out = append(out, reg)
	}
	slices.Sort(out)
	return out
}

func (p *imagePullSecretAuditorCheck) auditMissingPullSecrets(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	census *pullSecretCensus,
	rep *probefw.SweepReport,
	missingRep *probefw.SweepReport,
) {
	record := func(apiVersion, kind, ns, name string, uid types.UID, spec *corev1.PodSpec, saName string) {
		if hasEffectivePullSecret(ns, saName, spec.ImagePullSecrets, census.saHasPullSecrets) {
			return
		}
		for _, reg := range privateRegistriesForPodSpec(spec) {
			key := ns + "/" + kind + "/" + name + "/" + reg
			missingRep.Flag(imagePullMissingSecretGauge, key, []string{ns, kind, name, reg})
			rep.Find(fmt.Sprintf("%s/%s/%s(missing_pull_secret:%s)", ns, kind, name, reg))
			p.emitMissingPullSecretEvent(ctx, log, now, apiVersion, kind, ns, name, uid, reg)
		}
	}

	for i := range census.pods {
		pod := &census.pods[i]
		if pod.DeletionTimestamp != nil ||
			pod.Status.Phase == corev1.PodSucceeded ||
			pod.Status.Phase == corev1.PodFailed {
			continue
		}
		if pod.Annotations["kubernetes.io/config.mirror"] != "" {
			continue
		}
		saName := pod.Spec.ServiceAccountName
		if saName == "" {
			saName = pod.Spec.DeprecatedServiceAccount
		}
		record("v1", "Pod", pod.Namespace, pod.Name, pod.UID, &pod.Spec, saName)
	}

	for i := range census.deps {
		dep := &census.deps[i]
		if dep.DeletionTimestamp != nil {
			continue
		}
		saName := dep.Spec.Template.Spec.ServiceAccountName
		if saName == "" {
			saName = dep.Spec.Template.Spec.DeprecatedServiceAccount
		}
		record("apps/v1", "Deployment", dep.Namespace, dep.Name, dep.UID, &dep.Spec.Template.Spec, saName)
	}

	for i := range census.stss {
		sts := &census.stss[i]
		if sts.DeletionTimestamp != nil {
			continue
		}
		saName := sts.Spec.Template.Spec.ServiceAccountName
		if saName == "" {
			saName = sts.Spec.Template.Spec.DeprecatedServiceAccount
		}
		record("apps/v1", "StatefulSet", sts.Namespace, sts.Name, sts.UID, &sts.Spec.Template.Spec, saName)
	}

	for i := range census.dss {
		ds := &census.dss[i]
		if ds.DeletionTimestamp != nil {
			continue
		}
		saName := ds.Spec.Template.Spec.ServiceAccountName
		if saName == "" {
			saName = ds.Spec.Template.Spec.DeprecatedServiceAccount
		}
		record("apps/v1", "DaemonSet", ds.Namespace, ds.Name, ds.UID, &ds.Spec.Template.Spec, saName)
	}
}

func (p *imagePullSecretAuditorCheck) emitMissingPullSecretEvent(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	apiVersion, kind, ns, name string,
	uid types.UID,
	reg string,
) {
	cooldownKey := "missingpullsec." + kind + "." + ns + "." + name + "." + reg
	probefw.EmitWarningDeduped(ctx, p.CS, log, &p.eventCooldown, cooldownKey, imagePullMissingSecretEventCooldown, now, k8sevents.WarningEvent{
		Namespace: ns,
		Regarding: corev1.ObjectReference{
			APIVersion: apiVersion,
			Kind:       kind,
			Namespace:  ns,
			Name:       name,
			UID:        uid,
		},
		Reason:            imagePullMissingSecretEventReason,
		Note:              fmt.Sprintf("%s %s/%s pulls private registry %s without imagePullSecrets on workload or ServiceAccount", kind, ns, name, reg),
		ReportingInstance: p.Name,
	})
}
