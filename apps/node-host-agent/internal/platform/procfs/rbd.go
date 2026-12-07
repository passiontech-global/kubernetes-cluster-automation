// rbd.go — shared sysfs/mountinfo/kubelet-pods kernel RBD reference
// scanner used by both hostmetrics/kernelfail (detect-only) and
// workerhygiene/ctr (guarded opt-in orphan unmap).
package procfs

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// ListRBDDeviceIDs returns sorted numeric device IDs under sysRBDDevicesDir
// (e.g. /sys/bus/rbd/devices). Returns (nil, true, nil) when the directory does
// not exist or is empty, and (nil, false, err) on non-ENOENT ReadDir errors.
func ListRBDDeviceIDs(sysRBDDevicesDir string) (ids []string, ok bool, err error) {
	if sysRBDDevicesDir == "" {
		return nil, true, nil
	}
	ents, rerr := os.ReadDir(sysRBDDevicesDir)
	if rerr != nil {
		if os.IsNotExist(rerr) {
			return nil, true, nil
		}
		return nil, false, rerr
	}
	for _, e := range ents {
		if !e.IsDir() && e.Type()&os.ModeSymlink == 0 {
			continue
		}
		id := e.Name()
		if _, perr := strconv.Atoi(id); perr != nil {
			continue
		}
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		ai, _ := strconv.Atoi(ids[i])
		aj, _ := strconv.Atoi(ids[j])
		if ai != aj {
			return ai < aj
		}
		return ids[i] < ids[j]
	})
	return ids, true, nil
}

// ReadTrimmedSysfs reads and trims one sysfs attribute file; returns "" on error.
func ReadTrimmedSysfs(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func sysBlockDirForRBDDevices(sysRBDDevicesDir string) string {
	clean := filepath.Clean(sysRBDDevicesDir)
	// Standard layout: <root>/sys/bus/rbd/devices -> <root>/sys/block
	if filepath.Base(clean) == "devices" &&
		filepath.Base(filepath.Dir(clean)) == "rbd" &&
		filepath.Base(filepath.Dir(filepath.Dir(clean))) == "bus" {
		return filepath.Join(filepath.Dir(filepath.Dir(filepath.Dir(clean))), "block")
	}
	return ""
}

func populateRBDMajMin(sysRBDDevicesDir string, devIDs []string) map[string]string {
	majMinToID := map[string]string{}
	sysBlockDir := sysBlockDirForRBDDevices(sysRBDDevicesDir)
	for _, id := range devIDs {
		devDir := filepath.Join(sysRBDDevicesDir, id)
		// Real Linux drivers/block/rbd.c ABI exposes separate major and minor files.
		maj := ReadTrimmedSysfs(filepath.Join(devDir, "major"))
		min := ReadTrimmedSysfs(filepath.Join(devDir, "minor"))
		if maj != "" && min != "" {
			majMinToID[maj+":"+min] = id
		} else if mm := ReadTrimmedSysfs(filepath.Join(devDir, "dev")); mm != "" {
			// Legacy synthetic fallback when major/minor are absent.
			majMinToID[mm] = id
		}
		if sysBlockDir == "" {
			continue
		}
		blkDir := filepath.Join(sysBlockDir, "rbd"+id)
		if mm := ReadTrimmedSysfs(filepath.Join(blkDir, "dev")); mm != "" {
			majMinToID[mm] = id
		}
		if ents, err := os.ReadDir(blkDir); err == nil {
			prefix := "rbd" + id + "p"
			for _, ent := range ents {
				name := ent.Name()
				if !strings.HasPrefix(name, prefix) {
					continue
				}
				if mm := ReadTrimmedSysfs(filepath.Join(blkDir, name, "dev")); mm != "" {
					majMinToID[mm] = id
				}
			}
		}
	}
	return majMinToID
}

// CollectReferencedRBDDevices reads mountinfoFile and cross-checks devIDs
// against mountinfo and active kubeletPodsDir volume/volumeDevices entries.
// Returns nil if mountinfoFile fails with a non-ENOENT error (inconclusive).
func CollectReferencedRBDDevices(sysRBDDevicesDir, mountinfoFile, kubeletPodsDir string, devIDs []string) map[string]bool {
	var miData []byte
	if mountinfoFile != "" {
		data, err := os.ReadFile(mountinfoFile)
		if err != nil && !os.IsNotExist(err) {
			return nil
		}
		miData = data
	}
	ref, ok := CollectReferencedRBDDevicesFromBytes(sysRBDDevicesDir, miData, kubeletPodsDir, devIDs)
	if !ok {
		return nil
	}
	return ref
}

// CollectReferencedRBDDevicesFromBytes cross-checks devIDs against pre-read
// mountinfo bytes and active kubeletPodsDir volume/volumeDevices entries.
// Returns (nil, false) if kubeletPodsDir or any pod volume directory fails with
// a non-ENOENT error (fail-closed so transient EACCES/EMFILE/EIO never marks
// live RBD devices as unreferenced orphans).
func CollectReferencedRBDDevicesFromBytes(sysRBDDevicesDir string, mountinfoData []byte, kubeletPodsDir string, devIDs []string) (map[string]bool, bool) {
	return collectReferencedRBDDevicesWith(sysRBDDevicesDir, mountinfoData, kubeletPodsDir, devIDs, statBlockRdev)
}

func collectReferencedRBDDevicesWith(
	sysRBDDevicesDir string,
	mountinfoData []byte,
	kubeletPodsDir string,
	devIDs []string,
	rdevFn func(string) (uint32, uint32, bool),
) (map[string]bool, bool) {
	ref := map[string]bool{}
	majMinToID := populateRBDMajMin(sysRBDDevicesDir, devIDs)

	for line := range strings.SplitSeq(string(mountinfoData), "\n") {
		f := strings.Fields(line)
		if len(f) < 7 {
			continue
		}
		if id, ok := majMinToID[f[2]]; ok {
			ref[id] = true
		}
		// CSI volumeMode: Block PVCs bind-mount /dev/rbd<id> from devtmpfs/udev:
		// f[2] is devtmpfs maj:min (e.g. 0:5) and f[sep+2] is "udev"/"devtmpfs",
		// while f[3] (mount root) carries "/rbd<id>" (or "/rbd<id>p<part>").
		mountRoot := UnescapeMountPath(f[3])
		for _, id := range devIDs {
			if MatchesRBDDeviceRef(mountRoot, id) {
				ref[id] = true
			}
		}
		sep := -1
		for i := 5; i < len(f); i++ {
			if f[i] == "-" {
				sep = i
				break
			}
		}
		if sep > 0 && sep+2 < len(f) {
			src := UnescapeMountPath(f[sep+2])
			for _, id := range devIDs {
				if MatchesRBDDeviceRef(src, id) {
					ref[id] = true
				}
			}
		}
	}

	if kubeletPodsDir != "" {
		podEnts, err := os.ReadDir(kubeletPodsDir)
		if err != nil {
			if !os.IsNotExist(err) {
				return nil, false
			}
			return ref, true
		}
		for _, pe := range podEnts {
			if !pe.IsDir() {
				continue
			}
			for _, kind := range []string{"volumes", "volumeDevices"} {
				volBase := filepath.Join(kubeletPodsDir, pe.Name(), kind)
				volTypes, vterr := os.ReadDir(volBase)
				if vterr != nil {
					if !os.IsNotExist(vterr) {
						return nil, false
					}
					continue
				}
				for _, vt := range volTypes {
					if !vt.IsDir() {
						continue
					}
					vols, verr := os.ReadDir(filepath.Join(volBase, vt.Name()))
					if verr != nil {
						if !os.IsNotExist(verr) {
							return nil, false
						}
						continue
					}
					for _, v := range vols {
						vPath := filepath.Join(volBase, vt.Name(), v.Name())
						checkEntry := func(p string) {
							if target, lerr := os.Readlink(p); lerr == nil {
								for _, id := range devIDs {
									if MatchesRBDDeviceRef(target, id) {
										ref[id] = true
									}
								}
							}
							if rdevFn != nil {
								if maj, min, ok := rdevFn(p); ok {
									if id, found := majMinToID[fmt.Sprintf("%d:%d", maj, min)]; found {
										ref[id] = true
									}
								}
							}
						}
						checkEntry(vPath)
						if kind == "volumeDevices" && v.IsDir() {
							subEnts, serr := os.ReadDir(vPath)
							if serr != nil {
								if !os.IsNotExist(serr) {
									return nil, false
								}
							} else {
								for _, se := range subEnts {
									checkEntry(filepath.Join(vPath, se.Name()))
								}
							}
						}
						if data, rerr := os.ReadFile(filepath.Join(vPath, "vol_data.json")); rerr == nil {
							s := string(data)
							for _, id := range devIDs {
								if ContainsRBDDevicePath(s, id) {
									ref[id] = true
								}
							}
						}
					}
				}
			}
		}
	}
	return ref, true
}

// MatchesRBDDeviceRef checks whether a device path ends with "/rbd<id>" or
// a partition suffix "/rbd<id>p<digits>" so partitioned "/dev/rbd1p1"
// matches id="1" while "/dev/rbd10" and "/dev/rbd10p1" do not.
func MatchesRBDDeviceRef(path, id string) bool {
	if id == "" {
		return false
	}
	needle := "/rbd" + id
	idx := strings.LastIndex(path, needle)
	if idx < 0 {
		return false
	}
	tail := path[idx+len(needle):]
	if tail == "" {
		return true
	}
	if tail[0] != 'p' || len(tail) < 2 {
		return false
	}
	for i := 1; i < len(tail); i++ {
		if tail[i] < '0' || tail[i] > '9' {
			return false
		}
	}
	return true
}

// ContainsRBDDevicePath checks for "/dev/rbd<id>" at a non-digit boundary so
// id="1" never falsely matches "/dev/rbd10".
func ContainsRBDDevicePath(s, id string) bool {
	if id == "" {
		return false
	}
	needle := "/dev/rbd" + id
	for offset := 0; offset <= len(s)-len(needle); {
		idx := strings.Index(s[offset:], needle)
		if idx < 0 {
			return false
		}
		after := offset + idx + len(needle)
		if after == len(s) || s[after] < '0' || s[after] > '9' {
			return true
		}
		offset += idx + len(needle)
	}
	return false
}
