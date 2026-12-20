// k8s_version_skew_api_guard_userns.go — Wave 19 #7 controller-side
// K8s 1.33+ spec.hostUsers == false Pod↔Node compatibility guard:
// cross-checks Pods opting into Linux user namespaces against their
// assigned Node's ContainerRuntimeVersion (containerd >= 2.0 / cri-o >= 1.28)
// and KernelVersion (>= 6.3), emitting node_automation_k8s_version_skew{node,reason}
// plus Pod-targeted Warning Events on incompatibility. Strictly observe-only.
package resources

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	skewReasonUserNSRuntimeIncompat = "userns_runtime_incompatible"
	skewReasonUserNSKernelIncompat  = "userns_kernel_incompatible"
	userNSIncompatibleEventReason   = "PodUserNSIncompatible"

	userNSMinContainerdMajor = 2
	userNSMinCRIOMajor       = 1
	userNSMinCRIOMinor       = 28
	userNSMinKernelMajor     = 6
	userNSMinKernelMinor     = 3
)

type userNSCompatFinding struct {
	pod    *corev1.Pod
	node   string
	reason string
	detail string
}

func (c *k8sVersionSkewAPIGuardCheck) scanUserNSCompat(
	ctx context.Context,
	sc *probefw.SweepContext,
	nodes []corev1.Node,
	skewRep *probefw.SweepReport,
	em *k8sevents.EventEmitter,
) {
	pods, err := sc.Deps.AllPods(ctx)
	if err != nil {
		skewRep.CarryLedgerTo(&c.skewEmitted, "pod list failed (userns compat)", &sc.Report, func(_ string, lv []string) bool {
			return len(lv) >= 2 && (lv[1] == skewReasonUserNSRuntimeIncompat || lv[1] == skewReasonUserNSKernelIncompat)
		})
		if !apierrors.IsForbidden(err) {
			sc.Report.InfraErr(fmt.Errorf("list pods for hostUsers compat: %w", err))
		}
		return
	}

	findings := evaluateUserNSCompat(pods, nodes)
	if len(findings) == 0 {
		return
	}

	flaggedNodeReason := map[string]bool{}
	for _, f := range findings {
		k := f.node + "/" + f.reason
		if !flaggedNodeReason[k] {
			flaggedNodeReason[k] = true
			skewRep.Flag(k8sVersionSkewGauge, k, []string{f.node, f.reason})
		}
		sc.Report.Find(fmt.Sprintf("%s/%s on %s (%s: %s)",
			f.pod.Namespace, f.pod.Name, f.node, f.reason, f.detail))
		if !em.Capped() {
			evKey := "userns:" + f.pod.Namespace + "/" + f.pod.Name + "/" + f.reason
			em.Emit(ctx, evKey, k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("userns-incompat."+f.pod.Name, evKey, sc.Now),
				Namespace: cmp.Or(f.pod.Namespace, "default"),
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Pod",
					Namespace:  f.pod.Namespace,
					Name:       f.pod.Name,
					UID:        f.pod.UID,
				},
				Reason: userNSIncompatibleEventReason,
				Note: fmt.Sprintf("Pod %s/%s sets spec.hostUsers=false on incompatible Node %s: %s",
					f.pod.Namespace, f.pod.Name, f.node, f.detail),
			})
		}
	}
}

func evaluateUserNSCompat(pods []corev1.Pod, nodes []corev1.Node) []userNSCompatFinding {
	var userNSPods []*corev1.Pod
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil ||
			p.Status.Phase == corev1.PodSucceeded ||
			p.Status.Phase == corev1.PodFailed ||
			p.Spec.NodeName == "" ||
			p.Spec.HostUsers == nil || *p.Spec.HostUsers {
			continue
		}
		userNSPods = append(userNSPods, p)
	}
	if len(userNSPods) == 0 {
		return nil
	}

	nodeByName := make(map[string]*corev1.Node, len(nodes))
	for i := range nodes {
		nodeByName[nodes[i].Name] = &nodes[i]
	}

	var findings []userNSCompatFinding
	for _, p := range userNSPods {
		n := nodeByName[p.Spec.NodeName]
		if n == nil {
			continue
		}
		ni := n.Status.NodeInfo
		if rt := strings.TrimSpace(ni.ContainerRuntimeVersion); rt != "" {
			if incompat, detail := isUserNSRuntimeIncompatible(rt); incompat {
				findings = append(findings, userNSCompatFinding{
					pod:    p,
					node:   n.Name,
					reason: skewReasonUserNSRuntimeIncompat,
					detail: detail,
				})
			}
		}
		if kv := strings.TrimSpace(ni.KernelVersion); kv != "" {
			if incompat, detail := isUserNSKernelIncompatible(kv); incompat {
				findings = append(findings, userNSCompatFinding{
					pod:    p,
					node:   n.Name,
					reason: skewReasonUserNSKernelIncompat,
					detail: detail,
				})
			}
		}
	}

	slices.SortFunc(findings, func(a, b userNSCompatFinding) int {
		if x := cmp.Compare(a.node, b.node); x != 0 {
			return x
		}
		if x := cmp.Compare(a.pod.Namespace, b.pod.Namespace); x != 0 {
			return x
		}
		if x := cmp.Compare(a.pod.Name, b.pod.Name); x != 0 {
			return x
		}
		return cmp.Compare(a.reason, b.reason)
	})
	return findings
}

func isUserNSRuntimeIncompatible(rt string) (bool, string) {
	lower := strings.ToLower(strings.TrimSpace(rt))
	switch {
	case strings.HasPrefix(lower, "containerd://"):
		verStr := strings.TrimPrefix(lower, "containerd://")
		v, ok := parseK8sMinor(verStr)
		if !ok {
			return false, ""
		}
		if v.major < userNSMinContainerdMajor {
			return true, fmt.Sprintf("containerRuntime %q < containerd %d.0 required for spec.hostUsers=false", rt, userNSMinContainerdMajor)
		}
		return false, ""
	case strings.HasPrefix(lower, "cri-o://"):
		verStr := strings.TrimPrefix(lower, "cri-o://")
		v, ok := parseK8sMinor(verStr)
		if !ok {
			return false, ""
		}
		if v.major < userNSMinCRIOMajor || (v.major == userNSMinCRIOMajor && v.minor < userNSMinCRIOMinor) {
			return true, fmt.Sprintf("containerRuntime %q < cri-o %d.%d required for spec.hostUsers=false", rt, userNSMinCRIOMajor, userNSMinCRIOMinor)
		}
		return false, ""
	case strings.HasPrefix(lower, "docker://"), strings.HasPrefix(lower, "cri-dockerd://"):
		return true, fmt.Sprintf("containerRuntime %q does not support Kubernetes spec.hostUsers=false user namespaces", rt)
	default:
		return false, ""
	}
}

func isUserNSKernelIncompatible(kv string) (bool, string) {
	v, ok := parseK8sMinor(kv)
	if !ok {
		return false, ""
	}
	if v.major < userNSMinKernelMajor || (v.major == userNSMinKernelMajor && v.minor < userNSMinKernelMinor) {
		return true, fmt.Sprintf("kernel %q < %d.%d required for idmapped overlayfs with spec.hostUsers=false", kv, userNSMinKernelMajor, userNSMinKernelMinor)
	}
	return false, ""
}
