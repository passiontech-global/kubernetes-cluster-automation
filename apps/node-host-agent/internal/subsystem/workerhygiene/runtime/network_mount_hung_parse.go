// network_mount_hung_parse.go — pure mountinfo parsing, network/FUSE
// classification, detail formatting, pod-UID path extraction, and probe PID
// /proc snapshots for NetworkMountHungCheck.
// Split out of network_mount_hung.go.
package runtime

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

type leakedPID struct {
	pid   int
	comm  string
	start string
}

func snapshotProbePIDs(fs procfs.FS) map[int]leakedPID {
	pids, err := fs.PIDs()
	if err != nil {
		return nil
	}
	selfPID := os.Getpid()
	out := make(map[int]leakedPID)
	for _, pid := range pids {
		st, ok := fs.Stat(pid)
		if !ok || len(st.Fields) < 2 {
			continue
		}
		if st.Comm != "stat" && st.Comm != "nsenter" {
			continue
		}
		ppid, perr := strconv.Atoi(st.Fields[1])
		if perr != nil {
			continue
		}
		// Match only children of this agent process or D-state stat children
		// reparented to PID 1 after ErrWaitDelay killed nsenter.
		if ppid != selfPID && !(ppid == 1 && st.Fields[0] == "D") {
			continue
		}
		out[pid] = leakedPID{pid: pid, comm: st.Comm, start: procfs.StatStartTime(st)}
	}
	return out
}

func findNewProbePIDs(fs procfs.FS, pre map[int]leakedPID) []leakedPID {
	post := snapshotProbePIDs(fs)
	if len(post) == 0 {
		return nil
	}
	var leaked []leakedPID
	for pid, cur := range post {
		if prev, existed := pre[pid]; !existed || prev.start != cur.start || prev.comm != cur.comm {
			leaked = append(leaked, cur)
		}
	}
	return leaked
}

func parseNetworkMounts(entries []wdeps.MountEntry) []wdeps.NetworkMountHungEntry {
	lastByMount := make(map[string]string)
	for _, ent := range entries {
		if !ent.HasMount || !ent.HasSep || ent.Mountpoint == "" || ent.FSType == "" {
			continue
		}
		lastByMount[ent.Mountpoint] = ent.FSType
	}
	var out []wdeps.NetworkMountHungEntry
	for mp, fsType := range lastByMount {
		if isNetworkOrFUSEFSType(fsType) {
			out = append(out, wdeps.NetworkMountHungEntry{
				Mountpoint: mp,
				FSType:     fsType,
			})
		}
	}
	slices.SortFunc(out, func(a, b wdeps.NetworkMountHungEntry) int {
		if cmp := strings.Compare(a.Mountpoint, b.Mountpoint); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.FSType, b.FSType)
	})
	return out
}

func isNetworkOrFUSEFSType(fsType string) bool {
	switch fsType {
	case "nfs", "nfs4", "cifs", "smb3", "ceph":
		return true
	case "fusectl", "fuse.lxcfs":
		return false
	}
	return strings.HasPrefix(fsType, "fuse.")
}

func formatMountHungDetail(confirmed []wdeps.NetworkMountHungEntry) string {
	parts := make([]string, 0, len(confirmed))
	for _, m := range confirmed {
		parts = append(parts, fmt.Sprintf("%s(%s)", m.Mountpoint, m.FSType))
	}
	detail := "mounts=" + strings.Join(parts, ",")
	if len(detail) > maxMountHungDetailLen {
		return detail[:maxMountHungDetailLen]
	}
	return detail
}

func formatMountStaleDetail(confirmed []wdeps.NetworkMountStaleEntry) string {
	parts := make([]string, 0, len(confirmed))
	for _, m := range confirmed {
		if m.PodUID != "" {
			parts = append(parts, fmt.Sprintf("%s(%s,pod=%s)", m.Mountpoint, m.FSType, m.PodUID))
		} else {
			parts = append(parts, fmt.Sprintf("%s(%s)", m.Mountpoint, m.FSType))
		}
	}
	detail := "mounts=" + strings.Join(parts, ",")
	if len(detail) > maxMountHungDetailLen {
		return detail[:maxMountHungDetailLen]
	}
	return detail
}

func isStaleMountErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ESTALE) || errors.Is(err, syscall.ENOTCONN) {
		return true
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "stale file handle") ||
		strings.Contains(low, "transport endpoint is not connected")
}

func extractPodUIDFromMountPath(mp, podsDir string) string {
	cleanMP := filepath.Clean(mp)
	if podsDir != "" {
		hostPodsDir := filepath.Clean(fsx.HostSidePath(podsDir))
		if hostPodsDir != "" && hostPodsDir != "/" {
			if rel, ok := strings.CutPrefix(cleanMP, hostPodsDir+"/"); ok {
				if uid := podUIDFromPodsRel(rel); uid != "" {
					return uid
				}
			}
		}
	}
	if _, afterPods, ok := strings.Cut(cleanMP, "/pods/"); ok {
		return podUIDFromPodsRel(afterPods)
	}
	return ""
}

func podUIDFromPodsRel(rel string) string {
	parts := strings.SplitN(rel, "/", 3)
	if len(parts) < 3 {
		return ""
	}
	uid, sub := parts[0], parts[1]
	if uid == "" || uid == "." || uid == ".." {
		return ""
	}
	switch sub {
	case "volumes", "volumeDevices", "volume-subpaths":
		return uid
	}
	return ""
}

func mountCooldownKey(mp string) string {
	sum := sha256.Sum256([]byte(filepath.Clean(mp)))
	return staleMountUmountCooldownPrefix + hex.EncodeToString(sum[:4])
}

func pathMatchesMount(target, mountpoint string) bool {
	cleanTarget := strings.TrimSuffix(target, " (deleted)")
	cleanTarget = filepath.Clean(cleanTarget)
	cleanMP := filepath.Clean(mountpoint)
	return cleanTarget == cleanMP || strings.HasPrefix(cleanTarget, cleanMP+"/")
}
