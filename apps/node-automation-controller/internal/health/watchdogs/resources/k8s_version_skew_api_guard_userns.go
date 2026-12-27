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
	"time"

	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	skewReasonUserNSRuntimeIncompat      = "userns_runtime_incompatible"
	skewReasonUserNSKernelIncompat       = "userns_kernel_incompatible"
	skewReasonUserNSStorageIDMapIncompat = "userns_storage_idmap_incompatible"
	userNSIncompatibleEventReason        = "PodUserNSIncompatible"

	envUserNSNonIDMapProvisioners     = "NODE_AUTOMATION_USERNS_NON_IDMAP_PROVISIONERS"
	defaultUserNSNonIDMapProvisioners = "nfs.csi.k8s.io,kubernetes.io/nfs,driver.longhorn.io"

	userNSMinContainerdMajor = 2
	userNSMinCRIOMajor       = 1
	userNSMinCRIOMinor       = 28
	userNSMinKernelMajor     = 6
	userNSMinKernelMinor     = 3
	userNSIDMapEventLookback = 30 * time.Minute
)

func parseLowerCommaSet(raw string) map[string]bool {
	out := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		if tok := strings.ToLower(strings.TrimSpace(part)); tok != "" {
			out[tok] = true
		}
	}
	return out
}

func (c *k8sVersionSkewAPIGuardCheck) activeNonIDMapProvisioners() map[string]bool {
	if c.userNSNonIDMapConfigured {
		return c.userNSNonIDMapProvs
	}
	return parseLowerCommaSet(defaultUserNSNonIDMapProvisioners)
}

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
			return len(lv) >= 2 && (lv[1] == skewReasonUserNSRuntimeIncompat ||
				lv[1] == skewReasonUserNSKernelIncompat ||
				lv[1] == skewReasonUserNSStorageIDMapIncompat)
		})
		if !apierrors.IsForbidden(err) {
			sc.Report.InfraErr(fmt.Errorf("list pods for hostUsers compat: %w", err))
		}
		return
	}

	userNSPods := activeUserNSPods(pods)
	if len(userNSPods) == 0 {
		return
	}

	findings := evaluateUserNSCompat(pods, nodes)
	storageFindings, storageDegraded := c.evaluateUserNSStorageIDMap(ctx, sc, userNSPods)
	findings = append(findings, storageFindings...)
	if len(findings) > 0 {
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
	if storageDegraded {
		skewRep.CarryLedgerTo(&c.skewEmitted, "userns storage idmap list unavailable", &sc.Report, func(_ string, lv []string) bool {
			return len(lv) >= 2 && lv[1] == skewReasonUserNSStorageIDMapIncompat
		})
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

func activeUserNSPods(pods []corev1.Pod) []*corev1.Pod {
	var out []*corev1.Pod
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil ||
			p.Status.Phase == corev1.PodSucceeded ||
			p.Status.Phase == corev1.PodFailed ||
			p.Spec.HostUsers == nil || *p.Spec.HostUsers {
			continue
		}
		out = append(out, p)
	}
	return out
}

func (c *k8sVersionSkewAPIGuardCheck) evaluateUserNSStorageIDMap(
	ctx context.Context,
	sc *probefw.SweepContext,
	userNSPods []*corev1.Pod,
) ([]userNSCompatFinding, bool) {
	nonIDMap := c.activeNonIDMapProvisioners()

	needsPVC := false
	for _, p := range userNSPods {
		for _, v := range p.Spec.Volumes {
			if v.PersistentVolumeClaim != nil {
				needsPVC = true
				break
			}
		}
		if needsPVC {
			break
		}
	}

	pvcByKey := map[string]*corev1.PersistentVolumeClaim{}
	pvByName := map[string]*corev1.PersistentVolume{}
	scByName := map[string]*storagev1.StorageClass{}
	defaultSC := ""
	degraded := false
	if needsPVC {
		if pvcs, err := sc.Deps.AllPVCs(ctx); err == nil {
			for i := range pvcs {
				pvcByKey[pvcs[i].Namespace+"/"+pvcs[i].Name] = &pvcs[i]
			}
		} else {
			degraded = true
			if !apierrors.IsForbidden(err) {
				sc.Log.V(1).Info("userns MOUNT_ATTR_IDMAP audit: PVC list skipped", "error", err)
			}
		}
		if pvs, err := sc.Deps.AllPersistentVolumes(ctx); err == nil {
			for i := range pvs {
				pvByName[pvs[i].Name] = &pvs[i]
			}
		} else {
			degraded = true
			if !apierrors.IsForbidden(err) {
				sc.Log.V(1).Info("userns MOUNT_ATTR_IDMAP audit: PV list skipped", "error", err)
			}
		}
		if scs, err := sc.Deps.AllStorageClasses(ctx); err == nil {
			for i := range scs {
				scByName[scs[i].Name] = &scs[i]
				if scs[i].Annotations["storageclass.kubernetes.io/is-default-class"] == "true" && defaultSC == "" {
					defaultSC = scs[i].Name
				}
			}
		} else {
			degraded = true
			if !apierrors.IsForbidden(err) {
				sc.Log.V(1).Info("userns MOUNT_ATTR_IDMAP audit: StorageClass list skipped", "error", err)
			}
		}
	}

	idmapEventByPod := map[string]string{}
	evCutoff := sc.Now.Add(-userNSIDMapEventLookback)
	if evs, err := sc.Deps.AllEvents(ctx); err == nil {
		for i := range evs {
			ev := &evs[i]
			if ev.Type != corev1.EventTypeWarning || ev.InvolvedObject.Kind != "Pod" {
				continue
			}
			ts := userNSEventTimestamp(ev)
			if !ts.IsZero() && ts.Before(evCutoff) {
				continue
			}
			if strings.Contains(strings.ToUpper(ev.Message), "MOUNT_ATTR_IDMAP") {
				key := ev.InvolvedObject.Namespace + "/" + ev.InvolvedObject.Name
				if idmapEventByPod[key] == "" {
					idmapEventByPod[key] = ev.Message
				}
			}
		}
	} else {
		degraded = true
		if !apierrors.IsForbidden(err) {
			sc.Log.V(1).Info("userns MOUNT_ATTR_IDMAP audit: Event list skipped", "error", err)
		}
	}

	var findings []userNSCompatFinding
	for _, p := range userNSPods {
		var reasons []string
		// (1) Raw block volumeDevices.
		if hasPodVolumeDevices(p) {
			reasons = append(reasons, "uses raw block volumeDevices (incompatible with hostUsers=false MOUNT_ATTR_IDMAP)")
		}
		// (2) Inline NFS volumes.
		for _, v := range p.Spec.Volumes {
			if v.NFS != nil {
				reasons = append(reasons, fmt.Sprintf("inline nfs volume %q does not support MOUNT_ATTR_IDMAP", v.Name))
			}
		}
		// (3) PVCs backed by non-idmap StorageClass/PV provisioners.
		for _, v := range p.Spec.Volumes {
			if v.PersistentVolumeClaim == nil {
				continue
			}
			claimName := v.PersistentVolumeClaim.ClaimName
			pvc := pvcByKey[p.Namespace+"/"+claimName]
			if pvc == nil {
				continue
			}
			if prov, bad := pvcNonIDMapProvisioner(pvc, pvByName, scByName, defaultSC, nonIDMap); bad {
				reasons = append(reasons, fmt.Sprintf("PVC %s uses non-idmap storage provisioner %q", claimName, prov))
			}
		}
		// (4) Warning Events mentioning MOUNT_ATTR_IDMAP.
		if evMsg := idmapEventByPod[p.Namespace+"/"+p.Name]; evMsg != "" {
			reasons = append(reasons, "Pod Warning Event reports MOUNT_ATTR_IDMAP failure: "+evMsg)
		}
		if len(reasons) == 0 {
			continue
		}
		findings = append(findings, userNSCompatFinding{
			pod:    p,
			node:   cmp.Or(p.Spec.NodeName, "unscheduled"),
			reason: skewReasonUserNSStorageIDMapIncompat,
			detail: strings.Join(reasons, "; "),
		})
	}
	return findings, degraded
}

func userNSEventTimestamp(ev *corev1.Event) time.Time {
	if !ev.LastTimestamp.IsZero() {
		return ev.LastTimestamp.Time
	}
	if !ev.EventTime.IsZero() {
		return ev.EventTime.Time
	}
	if !ev.FirstTimestamp.IsZero() {
		return ev.FirstTimestamp.Time
	}
	return ev.CreationTimestamp.Time
}

func hasPodVolumeDevices(p *corev1.Pod) bool {
	for i := range p.Spec.Containers {
		if len(p.Spec.Containers[i].VolumeDevices) > 0 {
			return true
		}
	}
	for i := range p.Spec.InitContainers {
		if len(p.Spec.InitContainers[i].VolumeDevices) > 0 {
			return true
		}
	}
	for i := range p.Spec.EphemeralContainers {
		if len(p.Spec.EphemeralContainers[i].VolumeDevices) > 0 {
			return true
		}
	}
	return false
}

func pvcNonIDMapProvisioner(
	pvc *corev1.PersistentVolumeClaim,
	pvByName map[string]*corev1.PersistentVolume,
	scByName map[string]*storagev1.StorageClass,
	defaultSC string,
	nonIDMap map[string]bool,
) (string, bool) {
	if pvc.Spec.VolumeName != "" {
		if pv := pvByName[pvc.Spec.VolumeName]; pv != nil {
			if pv.Spec.NFS != nil {
				return "kubernetes.io/nfs", true
			}
			if pv.Spec.CSI != nil {
				drv := strings.ToLower(strings.TrimSpace(pv.Spec.CSI.Driver))
				if nonIDMap[drv] {
					return pv.Spec.CSI.Driver, true
				}
			}
			if prov := strings.TrimSpace(pv.Annotations["pv.kubernetes.io/provisioned-by"]); prov != "" {
				if nonIDMap[strings.ToLower(prov)] {
					return prov, true
				}
			}
			if pv.Spec.StorageClassName != "" {
				if scObj := scByName[pv.Spec.StorageClassName]; scObj != nil {
					if nonIDMap[strings.ToLower(strings.TrimSpace(scObj.Provisioner))] {
						return scObj.Provisioner, true
					}
				}
			}
		}
	}
	scName := ""
	if pvc.Spec.StorageClassName != nil {
		if *pvc.Spec.StorageClassName == "" {
			// Explicit empty StorageClassName binds to a static PV; do not fall
			// back to the cluster default StorageClass.
			return "", false
		}
		scName = *pvc.Spec.StorageClassName
	} else if ann := pvc.Annotations["volume.beta.kubernetes.io/storage-class"]; ann != "" {
		scName = ann
	} else {
		scName = defaultSC
	}
	if scName != "" {
		if scObj := scByName[scName]; scObj != nil {
			if nonIDMap[strings.ToLower(strings.TrimSpace(scObj.Provisioner))] {
				return scObj.Provisioner, true
			}
		}
	}
	return "", false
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
