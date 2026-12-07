// fsreadonly.go — fs-readonly updateFSReadonlyEvidence: ro ext4/xfs/btrfs
// mounts under the PVC provisioner roots parsed out of
// /proc/<pid>/mounts → state-fs-readonly (FilesystemReadOnly) ahead
// of statfs. The kernelfail contract overview lives in kernelfail.go.
package kernelfail

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
)

// fsErrorLatchTTL bounds state-fs-readonly's kernel-error
// evidence: a marker older than this no longer holds the latch
// (a single ext4 error from a transient USB reset must not
// latch FilesystemReadOnly forever).
const (
	fsErrorLatchTTL        = 30 * time.Minute
	csiVolumeROStreakNeed  = 2
	csiVolumeROMaxDistinct = 3
	csiVolumeROLogCadence  = 15 * time.Minute
)

// CSIVolumeReadonly identifies a pod-scoped CSI volume mount observed
// read-only for >= 2 cycles while host rootfs and kubelet dir stayed
// read-write.
type CSIVolumeReadonly struct {
	PodUID string
	PV     string
	Mount  string
	FSType string
}

type csiReadonlyState struct {
	mu     sync.Mutex
	streak map[string]int
	latest []CSIVolumeReadonly
}

// LatestReadonlyCSIVolumes returns a snapshot of currently confirmed
// isolated CSI PVC read-only mounts (pruned immediately on recovery).
func (r *Runner) LatestReadonlyCSIVolumes() []CSIVolumeReadonly {
	r.csiRO.mu.Lock()
	defer r.csiRO.mu.Unlock()
	if len(r.csiRO.latest) == 0 {
		return nil
	}
	out := make([]CSIVolumeReadonly, len(r.csiRO.latest))
	copy(out, r.csiRO.latest)
	return out
}

// --- fs-readonly: read-only mounts under PVC dirs ---

// pvcMountFSTypes are the journaled filesystems a PVC backing mount
// realistically uses — the plan's ext4/xfs plus btrfs (same failure
// class, same ro-remount signature).
var pvcMountFSTypes = map[string]bool{
	"ext4": true, "xfs": true, "btrfs": true,
}

// k8sROBindExcludeRe filters the EXPECTED read-only binds Kubernetes
// creates under pod volume dirs — configmap/secret/projected/
// downwardapi/serviceaccount mounts are ro by design and must never
// count as filesystem faults.
var k8sROBindExcludeRe = regexp.MustCompile(
	`kubernetes\.io~(configmap|secret|projected|downwardapi)|` +
		`kubernetes\.io/serviceaccount`)

// pvcMountRoots returns the host-side roots whose submounts are PVC
// backing volumes — OpenEBS LocalPV, local-path-provisioner, and the
// kubelet pods dir (hostPath + PVC bind mounts alike). The mount
// table reports HOST paths, so these are literal host paths —
// OpenEBSLocalDir already follows that convention.
func (r *Runner) pvcMountRoots() []string {
	roots := []string{
		r.deps.OpenEBSLocalDir,
		"/opt/local-path-provisioner",
		"/var/lib/k0s/kubelet/pods",
		"/var/lib/kubelet/pods",
	}
	if p := r.deps.KubeletPodsDir; p != "" &&
		p != "/var/lib/k0s/kubelet/pods" &&
		p != "/var/lib/kubelet/pods" {
		if r.deps.HostRoot != "" && r.deps.HostRoot != "/" && strings.HasPrefix(p, r.deps.HostRoot+"/") {
			stripped := strings.TrimPrefix(p, r.deps.HostRoot)
			if stripped != "/var/lib/k0s/kubelet/pods" && stripped != "/var/lib/kubelet/pods" {
				roots = append(roots, stripped)
			}
		}
	}
	return roots
}

type roMountScan struct {
	hostOrKubeletRO bool
	hostRO          []string
	csiRO           []CSIVolumeReadonly
	distinctCSIPVs  map[string]bool
}

var hostKubeletMountPoints = map[string]bool{
	"/":                         true,
	"/var":                      true,
	"/var/lib":                  true,
	"/var/lib/k0s":              true,
	"/var/lib/k0s/kubelet":      true,
	"/var/lib/k0s/kubelet/pods": true,
	"/var/lib/kubelet":          true,
	"/var/lib/kubelet/pods":     true,
}

// isCSIStagingGlobalMount reports whether mp matches kubelet's CSI staging
// globalmount path (<kubelet-dir>/plugins/kubernetes.io/csi/<driver>/<vol-hash>/globalmount).
func isCSIStagingGlobalMount(mp string) bool {
	cleaned := strings.TrimSuffix(mp, "/")
	parts := strings.Split(cleaned, "/")
	n := len(parts)
	if n < 6 {
		return false
	}
	if parts[n-1] != "globalmount" || parts[n-4] != "csi" || parts[n-5] != "kubernetes.io" || parts[n-6] != "plugins" {
		return false
	}
	driver, volHash := parts[n-3], parts[n-2]
	return driver != "" && driver != "." && driver != ".." &&
		volHash != "" && volHash != "." && volHash != ".."
}

// parseCSIPodVolumeMount extracts (podUID, pvName) from
// <kubelet-dir>/pods/<pod-uid>/volumes/kubernetes.io~csi/<pv-name>/mount.
func parseCSIPodVolumeMount(mp string) (podUID, pv string, ok bool) {
	cleaned := strings.TrimSuffix(mp, "/")
	parts := strings.Split(cleaned, "/")
	if len(parts) < 6 {
		return "", "", false
	}
	n := len(parts)
	if parts[n-1] != "mount" || parts[n-3] != "kubernetes.io~csi" || parts[n-4] != "volumes" || parts[n-6] != "pods" {
		return "", "", false
	}
	podUID = parts[n-5]
	pv = parts[n-2]
	if podUID == "" || pv == "" {
		return "", "", false
	}
	return podUID, pv, true
}

func (r *Runner) scanReadonlyMounts() (roMountScan, bool) {
	// /proc/1/mounts is the host mount table under hostPID (the
	// DaemonSet contract); ProcRoot/mounts covers odd layouts.
	var data []byte
	var err error
	for _, p := range []string{
		filepath.Join(r.deps.ProcRoot, "1", "mounts"),
		filepath.Join(r.deps.ProcRoot, "mounts"),
	} {
		if data, err = os.ReadFile(p); err == nil {
			break
		}
	}
	if err != nil {
		return roMountScan{}, false
	}
	scan := roMountScan{distinctCSIPVs: map[string]bool{}}
	roots := r.pvcMountRoots()
	for _, m := range procfs.LastByMountPoint(procfs.ParseMounts(data)) {
		if !m.HasOpt("ro") || !pvcMountFSTypes[m.FSType] {
			continue
		}
		if hostKubeletMountPoints[m.MountPoint] {
			scan.hostOrKubeletRO = true
			scan.hostRO = append(scan.hostRO, m.MountPoint+" ("+m.FSType+")")
			continue
		}
		under := false
		for _, root := range roots {
			if root == "" {
				continue
			}
			if m.MountPoint == root || strings.HasPrefix(m.MountPoint, root+"/") {
				under = true
				break
			}
		}
		if !under {
			continue
		}
		if k8sROBindExcludeRe.MatchString(m.MountPoint) ||
			k8sROBindExcludeRe.MatchString(m.Source) {
			continue
		}
		if podUID, pv, isCSI := parseCSIPodVolumeMount(m.MountPoint); isCSI {
			scan.csiRO = append(scan.csiRO, CSIVolumeReadonly{
				PodUID: podUID,
				PV:     pv,
				Mount:  m.MountPoint,
				FSType: m.FSType,
			})
			scan.distinctCSIPVs[pv] = true
			continue
		}
		scan.hostRO = append(scan.hostRO, m.MountPoint+" ("+m.FSType+")")
	}
	return scan, true
}

// roPVCMounts returns "mp (fstype)" for every node-level ro ext4/xfs/btrfs
// mount (host/kubelet/LocalPV or >=3 distinct CSI PVCs) using
// procfs.LastByMountPoint. Isolated 1..2 CSI PVC mounts while host+kubelet
// remain rw are handled via CSI-scoped events/metrics rather than node-wide
// FilesystemReadOnly. ok=false when the host mounts table cannot be read.
func (r *Runner) roPVCMounts() ([]string, bool) {
	scan, ok := r.scanReadonlyMounts()
	if !ok {
		return nil, false
	}
	out := append([]string(nil), scan.hostRO...)
	if scan.hostOrKubeletRO || len(scan.distinctCSIPVs) >= csiVolumeROMaxDistinct {
		for _, v := range scan.csiRO {
			out = append(out, v.Mount+" ("+v.FSType+")")
		}
	}
	return out, true
}

// updateFSReadonlyEvidence drives state-fs-readonly — the kernelfail
// evidence latch feeding FilesystemReadOnly — while routing isolated
// 1..2 CSI PVC RO mounts (with host rootfs + kubelet dir rw for >=2 cycles)
// and kmsg-fs-error records on isolated CSI block devices to per-PVC
// metrics/events instead of node-wide FilesystemReadOnly.
func (r *Runner) updateFSReadonlyEvidence() {
	latched := r.deps.Store.Exists(latchdefs.LatchFSReadonly)
	p := r.deps.Store.Path(latchdefs.LatchFSReadonly)
	scan, mountsOK := r.scanReadonlyMounts()

	evidence := ""
	var kmsgCSIVols []CSIVolumeReadonly
	if b, err := os.ReadFile(r.statePath(kmsgFsErrorFile)); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			if epoch, perr := strconv.ParseInt(f[0], 10, 64); perr == nil {
				age := r.deps.Clock.Now().Unix() - epoch
				if age >= 0 && age < int64(fsErrorLatchTTL.Seconds()) {
					devs := parseKmsgFsErrorDevs(f[1:])
					var csiOnly bool
					csiOnly, kmsgCSIVols = r.correlateFSErrorDevsWithMountinfo(devs, scan)
					if !csiOnly {
						evidence = "kernel-fs-error"
					}
				} else if age >= int64(fsErrorLatchTTL.Seconds()) {
					_ = os.Remove(r.statePath(kmsgFsErrorFile))
				}
			}
		}
	}
	ros := append([]string(nil), scan.hostRO...)
	nodeWideCSI := scan.hostOrKubeletRO || len(scan.distinctCSIPVs) >= csiVolumeROMaxDistinct
	if nodeWideCSI {
		for _, v := range scan.csiRO {
			ros = append(ros, v.Mount+" ("+v.FSType+")")
		}
	}
	if len(ros) > 0 {
		if evidence != "" {
			evidence += " + "
		}
		evidence += "ro-mount: " + strings.Join(ros, ", ")
	}

	if mountsOK {
		r.updateCSIVolumeReadonlyState(scan, evidence != "")
	}
	if evidence == "" && len(kmsgCSIVols) > 0 {
		for _, v := range kmsgCSIVols {
			r.deps.Store.SuspectLog(
				"csi-ro-"+v.PodUID+"-"+v.PV,
				fmt.Sprintf("%s pod_uid=%s pv=%s fstype=%s mount=%s source=kmsg-fs-error",
					latchdefs.LogPrefixCSIVolumeReadOnly, v.PodUID, v.PV, v.FSType, v.Mount),
				csiVolumeROLogCadence,
			)
		}
	}

	switch {
	case evidence != "" && !latched:
		r.ensureStateLatch(p, latchdefs.LatchFilePrefix+latchdefs.LatchFSReadonly, evidence)
		if r.deps.Escalate != nil {
			r.deps.Escalate.ReportLatch(
				"hostmetrics",
				"FilesystemReadOnly",
				r.deps.NodeName,
				evidence,
				"Inspect kernel dmesg/mount tables for read-only filesystem transitions and drain/recover storage.",
			)
		}
	case evidence == "" && latched && mountsOK:
		// STATE-EXIT: the file is the contract half; the log line
		// is what nodereporter's filelog tails for the transition.
		r.deps.Store.Exit(latchdefs.LatchFSReadonly, nil)
	}
}

func parseKmsgFsErrorDevs(fields []string) []string {
	var devs []string
	for _, tok := range fields {
		if raw, ok := strings.CutPrefix(tok, "dev="); ok {
			for d := range strings.SplitSeq(raw, ",") {
				d = strings.TrimPrefix(strings.TrimSpace(d), "/dev/")
				if d != "" {
					devs = append(devs, d)
				}
			}
			return devs
		}
	}
	if dev := extractFSErrorDevice(strings.Join(fields, " ")); dev != "" {
		return []string{dev}
	}
	return nil
}

type mountinfoEntry struct {
	mountPoint string
	fsType     string
	source     string
	readOnly   bool
}

func parseMountinfoEntries(data []byte) map[string]mountinfoEntry {
	byMP := map[string]mountinfoEntry{}
	for line := range strings.SplitSeq(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 7 {
			continue
		}
		sep := -1
		for i := 5; i < len(f); i++ {
			if f[i] == "-" {
				sep = i
				break
			}
		}
		if sep < 0 || sep+2 >= len(f) {
			continue
		}
		mp := filepath.Clean(procfs.UnescapeMountPath(f[4]))
		ro := false
		for opt := range strings.SplitSeq(f[5], ",") {
			if opt == "ro" {
				ro = true
				break
			}
		}
		byMP[mp] = mountinfoEntry{
			mountPoint: mp,
			fsType:     f[sep+1],
			source:     procfs.UnescapeMountPath(f[sep+2]),
			readOnly:   ro,
		}
	}
	return byMP
}

func (r *Runner) mountinfoSourceMatchesDev(source, dev string) bool {
	if source == "" || dev == "" {
		return false
	}
	if filepath.Base(source) == dev || strings.TrimPrefix(source, "/dev/") == dev {
		return true
	}
	if strings.HasPrefix(dev, "dm-") && r.deps.SysBlockDir != "" {
		if b, err := os.ReadFile(filepath.Join(r.deps.SysBlockDir, dev, "dm", "name")); err == nil {
			if dmName := strings.TrimSpace(string(b)); dmName != "" && source == "/dev/mapper/"+dmName {
				return true
			}
		}
	}
	return false
}

// correlateFSErrorDevsWithMountinfo reports true when every errored block
// device in kmsg-fs-error resolves in /proc/1/mountinfo exclusively to
// isolated CSI PVC mounts (< csiVolumeROMaxDistinct total) while host / and
// kubelet mounts remain rw. Any ambiguity (missing device, unreadable
// mountinfo, host/non-CSI mount, >= 3 distinct CSI PVs) returns false so the
// caller fails closed and escalates node-wide LatchFSReadonly.
func (r *Runner) correlateFSErrorDevsWithMountinfo(devs []string, scan roMountScan) (bool, []CSIVolumeReadonly) {
	if len(devs) == 0 || scan.hostOrKubeletRO || len(scan.hostRO) > 0 {
		return false, nil
	}
	mountinfoPath := r.deps.MountinfoFile
	if mountinfoPath == "" && r.deps.ProcRoot != "" {
		mountinfoPath = filepath.Join(r.deps.ProcRoot, "1", "mountinfo")
	}
	if mountinfoPath == "" {
		return false, nil
	}
	data, err := os.ReadFile(mountinfoPath)
	if err != nil {
		return false, nil
	}
	entries := parseMountinfoEntries(data)
	rootEnt, hasRoot := entries["/"]
	if !hasRoot || rootEnt.readOnly {
		return false, nil
	}
	for _, kubeMP := range []string{"/var/lib/kubelet", "/var/lib/k0s/kubelet"} {
		if ent, ok := entries[kubeMP]; ok && ent.readOnly {
			return false, nil
		}
	}

	allCSIPVs := make(map[string]bool, len(scan.distinctCSIPVs))
	for pv := range scan.distinctCSIPVs {
		allCSIPVs[pv] = true
	}
	var csiVols []CSIVolumeReadonly
	seenVol := map[string]bool{}
	for _, dev := range devs {
		matchedPodCSI := 0
		for _, ent := range entries {
			if !r.mountinfoSourceMatchesDev(ent.source, dev) {
				continue
			}
			podUID, pv, isCSI := parseCSIPodVolumeMount(ent.mountPoint)
			if !isCSI {
				if isCSIStagingGlobalMount(ent.mountPoint) {
					continue
				}
				return false, nil
			}
			matchedPodCSI++
			allCSIPVs[pv] = true
			if len(allCSIPVs) >= csiVolumeROMaxDistinct {
				return false, nil
			}
			key := podUID + "\x00" + pv + "\x00" + ent.mountPoint
			if !seenVol[key] {
				seenVol[key] = true
				csiVols = append(csiVols, CSIVolumeReadonly{
					PodUID: podUID,
					PV:     pv,
					Mount:  ent.mountPoint,
					FSType: ent.fsType,
				})
			}
		}
		if matchedPodCSI == 0 {
			return false, nil
		}
	}
	return true, csiVols
}

func (r *Runner) updateCSIVolumeReadonlyState(scan roMountScan, nodeLevelActive bool) {
	active := make(map[string]bool, len(scan.csiRO))
	for _, v := range scan.csiRO {
		active[v.PodUID+"\x00"+v.PV+"\x00"+v.Mount] = true
	}

	r.csiRO.mu.Lock()
	if r.csiRO.streak == nil {
		r.csiRO.streak = map[string]int{}
	}
	for k := range r.csiRO.streak {
		if !active[k] {
			delete(r.csiRO.streak, k)
		}
	}
	var confirmed []CSIVolumeReadonly
	if !nodeLevelActive && !scan.hostOrKubeletRO && len(scan.hostRO) == 0 &&
		len(scan.distinctCSIPVs) > 0 && len(scan.distinctCSIPVs) < csiVolumeROMaxDistinct {
		for _, v := range scan.csiRO {
			key := v.PodUID + "\x00" + v.PV + "\x00" + v.Mount
			r.csiRO.streak[key]++
			if r.csiRO.streak[key] >= csiVolumeROStreakNeed {
				confirmed = append(confirmed, v)
			}
		}
	}
	r.csiRO.latest = confirmed
	r.csiRO.mu.Unlock()

	for _, v := range confirmed {
		r.deps.Store.SuspectLog(
			"csi-ro-"+v.PodUID+"-"+v.PV,
			fmt.Sprintf("%s pod_uid=%s pv=%s fstype=%s mount=%s",
				latchdefs.LogPrefixCSIVolumeReadOnly, v.PodUID, v.PV, v.FSType, v.Mount),
			csiVolumeROLogCadence,
		)
	}
}
