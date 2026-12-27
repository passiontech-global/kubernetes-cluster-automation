// unlinked_open_files.go — the unlinked-open-files guard
// (wdeps.CheckUnlinkedOpenFiles). A process holding an fd on a
// deleted regular file pins the inode: `rm` freed the name, not the
// space, and the block stays accounted until the last fd closes or
// the process dies. On a node already past the disk watermark the
// difference between "rm fixed it" and "rm did nothing" is exactly
// these leaked files — log shippers are the classic offender
// (fluent-bit/vector hold the rotated log's fd until a reopen
// signal makes them drop it).
//
// The check runs only under disk pressure (the sweep is a /proc fd
// walk — IO on the disk that is already full, so it also stamps a
// lastScan like disk-bloat): it walks <ProcRoot>/<pid>/fd, selects
// regular files whose link target ends in " (deleted)" and whose
// size crosses the 64MiB floor, dedups by (dev,ino) — several
// processes can hold the same leaked file — and exports the held
// bytes/count as node_agent_* series. When the log-shipper comms
// hold >=512MiB of deleted-but-open bytes they get SIGHUP on the
// last-unlinked-fd-sighup 30m budget (vector reloads on SIGHUP;
// fluent-bit hot-reloads only with -Y and otherwise shuts down —
// either way the deleted inode is released, by reopen or restart).
package runtime

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

const (
	// unlinkedFDsWatermark is the /var/lib/k0s used ratio above
	// which the fd sweep runs — deleted-but-open space only matters
	// under disk pressure (same statfs source as disk-bloat).
	unlinkedFDsWatermark = 0.80
	// unlinkedFDsMinBytes is the per-file floor — below 64MiB the
	// pinned space is noise, not the runaway the check exists for.
	unlinkedFDsMinBytes = int64(64) << 20
	// unlinkedSighupBytes is the log-shipper held-bytes total that
	// arms the reopen signal — small leaked files don't justify
	// signalling anything (512MiB).
	unlinkedSighupBytes = int64(512) << 20
	// unlinkedSighupInterval is the last-unlinked-fd-sighup budget.
	unlinkedSighupInterval = 30 * time.Minute
)

// unlinkedSighupComms are the log-shipper process names that
// release deleted fds on SIGHUP — vector by hot reload, fluent-bit
// by hot reload (-Y) or graceful shutdown (kubelet restarts it).
// Either disposition drops the deleted inode the same sweep.
var unlinkedSighupComms = map[string]bool{
	"fluent-bit": true,
	"vector":     true,
}

// UnlinkedOpenFilesCheck is the deleted-but-open fd guard as a
// Check; it owns the scan stamp (the /proc fd walk is bounded like
// disk-bloat's — once per BloatScanInterval while over the
// watermark).
type UnlinkedOpenFilesCheck struct {
	d        *wdeps.Deps
	lastScan time.Time
}

// Name returns the check label / WD_SIG key.
func (c *UnlinkedOpenFilesCheck) Name() string { return wdeps.CheckUnlinkedOpenFiles }

// Run executes one unlinked-open-files round.
func (c *UnlinkedOpenFilesCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckUnlinkedOpenFiles) {
		return
	}
	used, ok := c.d.DiskUsageRatio(c.d.Cfg.K0sDataDir)
	if !ok {
		// statfs failed or returned garbage — inconclusive; keep
		// the series like a failed probe.
		c.d.CycleResult(wdeps.CheckUnlinkedOpenFiles, "abort")
		return
	}
	if used <= unlinkedFDsWatermark {
		c.d.UnlinkedOpenFileBytes = 0
		c.d.UnlinkedOpenFileCount = 0
		c.d.CycleResult(wdeps.CheckUnlinkedOpenFiles, "ok")
		return
	}
	// The fd walk is IO on the disk that is already full — at most
	// once per BloatScanInterval while over the watermark; the last
	// exported series values persist meanwhile.
	now := c.d.Cfg.Seams.Host.Clock.Now()
	if age := now.Sub(c.lastScan); !c.lastScan.IsZero() && age >= 0 && age < c.d.Cfg.Disk.BloatScanInterval {
		c.d.CycleResult(wdeps.CheckUnlinkedOpenFiles, "ok")
		return
	}
	total, count, holderBytes, holderPids, holderIdents, holderUnitKeys, unitBytes, sweepOK := c.sweep(e)
	if !sweepOK {
		c.d.CycleResult(wdeps.CheckUnlinkedOpenFiles, "inconclusive")
		return
	}
	c.lastScan = now
	c.d.UnlinkedOpenFileBytes = total
	c.d.UnlinkedOpenFileCount = int64(count)
	if len(holderPids) == 0 {
		c.d.CycleResult(wdeps.CheckUnlinkedOpenFiles, "ok")
		return
	}
	// Evaluate the 512MiB threshold per pod/PID unit (already deduped by
	// (dev, ino) per unitKey in sweep so sibling PIDs sharing one deleted
	// inode are never double-counted).
	var eligiblePids []int
	var maxUnitBytes int64
	for _, pid := range holderPids {
		ub := unitBytes[holderUnitKeys[pid]]
		if ub > maxUnitBytes {
			maxUnitBytes = ub
		}
		if ub >= unlinkedSighupBytes {
			eligiblePids = append(eligiblePids, pid)
		}
	}
	if len(eligiblePids) == 0 {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: unlinked-open-files max-shipper-held=%d below %d — no SIGHUP (total=%d files=%d)",
			maxUnitBytes, unlinkedSighupBytes, total, count))
		c.d.CycleResult(wdeps.CheckUnlinkedOpenFiles, "ok")
		return
	}
	if c.d.CycleHoldLocalAction(ctx, e) {
		c.d.State.AppendLog(
			"cleanup: unlinked-open-files SIGHUP held - cluster maintenance in progress")
		c.d.CycleResult(wdeps.CheckUnlinkedOpenFiles, "ok")
		return
	}
	if !c.d.State.RateTrySpend("last-unlinked-fd-sighup", unlinkedSighupInterval) {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: unlinked-open-files max-shipper-held=%d files=%d - SIGHUP cooldown (<30m), skip",
			maxUnitBytes, count))
		c.d.CycleResult(wdeps.CheckUnlinkedOpenFiles, "ok")
		return
	}
	// Budget spent atomically BEFORE signalling (rate_spend parity —
	// a failed signal still consumed it).
	slices.Sort(eligiblePids) // deterministic signal order, same convention as dnsStale sort
	for _, pid := range eligiblePids {
		ident, ok := holderIdents[pid]
		if !ok || !ident.ok || ident.comm == "" {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: unlinked-open-files SIGHUP pid=%d skipped - stat identity unreadable", pid))
			continue
		}
		if err := c.d.KillPIDVerified(pid, syscall.SIGHUP, ident.comm, ident.startTime); err != nil {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: unlinked-open-files SIGHUP pid=%d failed: %v", pid, err))
			continue
		}
		c.d.State.AppendLog(fmt.Sprintf(
			"ACTION: unlinked-open-files SIGHUP pid=%d - %d deleted-but-open bytes held (unit-held %d, disk %.1f%%)",
			pid, holderBytes[pid], unitBytes[holderUnitKeys[pid]], used*100))
		c.d.Actions.WithLabelValues(wdeps.CheckUnlinkedOpenFiles, "sighup").Inc()
	}
	c.d.CycleResult(wdeps.CheckUnlinkedOpenFiles, "ok")
}

type procIdent struct {
	comm      string
	startTime string
	ok        bool
}

// k0sDataDirDev returns the st_dev of K0sDataDir so deleted-but-open files on
// unrelated filesystems/PVCs are ignored.
func (c *UnlinkedOpenFilesCheck) k0sDataDirDev() (uint64, bool) {
	if c.d.Cfg.K0sDataDir == "" {
		return 0, false
	}
	fi, err := os.Stat(c.d.Cfg.K0sDataDir)
	if err != nil {
		return 0, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Dev, true
}

// verifyLoggingShipper confirms pid belongs to either a host systemd unit
// (outside kubepods) OR a DaemonSet-owned pod (never an arbitrary tenant
// Deployment/StatefulSet workload or DB pod named `vector`/`fluent-bit`),
// returning a grouping key ("pod:<uid>" or "pid:<pid>") for per-unit threshold
// accounting.
func (c *UnlinkedOpenFilesCheck) verifyLoggingShipper(e *wdeps.CycleEnv, pid int) (unitKey string, ok bool) {
	uid, inPod := wdeps.PodUIDForPID(c.d, pid)
	if inPod {
		if e == nil || !e.APIOK {
			return "", false
		}
		pod := e.PodByUID()[uid]
		if pod == nil || !isLoggingShipperPod(pod) {
			return "", false
		}
		return "pod:" + uid, true
	}
	// Host process: verify its cgroup is readable and outside kubepods so a
	// container whose cgroup could not be parsed is never misclassified as host.
	cg, err := os.ReadFile(c.d.Proc.File(pid, "cgroup"))
	if err != nil || strings.Contains(string(cg), "kubepods") {
		return "", false
	}
	return fmt.Sprintf("pid:%d", pid), true
}

func isLoggingShipperPod(p *corev1.Pod) bool {
	if p == nil || p.DeletionTimestamp != nil {
		return false
	}
	if wdeps.CarriesDBQuorumLabel(p) {
		return false
	}
	return isDaemonSetPod(p)
}

// sweep walks <ProcRoot>/<pid>/fd and returns the deduped
// deleted-file bytes/count on K0sDataDir's filesystem plus the per-pid
// held bytes of verified log-shipper DaemonSet/host processes.
func (c *UnlinkedOpenFilesCheck) sweep(e *wdeps.CycleEnv) (total int64,
	count int, holderBytes map[int]int64, holderPids []int, holderIdents map[int]procIdent, holderUnitKeys map[int]string, unitBytes map[string]int64, sweepOK bool) {
	pids, pidsOK := c.d.CyclePIDs(e)
	if !pidsOK {
		return 0, 0, nil, nil, nil, nil, nil, false
	}
	dataDev, haveDataDev := c.k0sDataDirDev()
	type inodeKey struct{ dev, ino uint64 }
	seen := map[inodeKey]bool{}
	shipperSeen := map[int]map[inodeKey]bool{}
	unitSeen := map[string]map[inodeKey]bool{}
	holderBytes = map[int]int64{}
	holderIdents = map[int]procIdent{}
	holderUnitKeys = map[int]string{}
	unitBytes = map[string]int64{}
	verifiedShipper := map[int]bool{}
	checkedShipper := map[int]bool{}
	nonENOENT := 0
	var fdSnap wdeps.ProcFDSnapshot
	useSnap := e != nil && e.MemoPodCgroup
	if useSnap {
		fdSnap = c.d.CycleProcFDs(e)
		if !fdSnap.OK {
			return 0, 0, nil, nil, nil, nil, nil, false
		}
		if fdSnap.NonGone {
			nonENOENT++
		}
	}
	processFD := func(pid int, fdDir, fdName, target string) {
		if !strings.HasSuffix(target, " (deleted)") {
			return
		}
		// memfd/shm deleted files pin anonymous memory or tmpfs,
		// not the filesystem that is full — counting them would
		// inflate the metric and could attribute shipper-held
		// bytes no remedy can release.
		if strings.HasPrefix(target, "/memfd:") ||
			strings.HasPrefix(target, "/dev/shm/") ||
			strings.HasPrefix(target, "/run/shm/") {
			return
		}
		link := filepath.Join(fdDir, fdName)
		dev, ino, size, ok := c.d.Cfg.Seams.Host.DeletedFDStatFn(link)
		if !ok || size < unlinkedFDsMinBytes {
			return
		}
		if haveDataDev && dev != dataDev {
			return
		}
		k := inodeKey{dev: dev, ino: ino}
		if !seen[k] {
			seen[k] = true
			total += size
			count++
		}
		// Shipper attribution is per-(unitKey,inode), independent
		// of the global dedup — a file shared with a non-shipper
		// holder still counts toward the shipper's SIGHUP call,
		// while sibling PIDs in the same pod sharing one deleted
		// inode are deduped so they never double-count past 512MiB.
		if comm := c.procComm(pid); unlinkedSighupComms[comm] {
			if !checkedShipper[pid] {
				checkedShipper[pid] = true
				if ukey, valid := c.verifyLoggingShipper(e, pid); valid {
					verifiedShipper[pid] = true
					holderUnitKeys[pid] = ukey
				}
			}
			if !verifiedShipper[pid] {
				return
			}
			if shipperSeen[pid] == nil {
				shipperSeen[pid] = map[inodeKey]bool{}
				statComm, startTime, ok := c.d.Proc.Identity(pid)
				if ok && statComm != "" {
					holderIdents[pid] = procIdent{comm: statComm, startTime: startTime, ok: true}
				}
			}
			if !shipperSeen[pid][k] {
				shipperSeen[pid][k] = true
				holderBytes[pid] += size
			}
			ukey := holderUnitKeys[pid]
			if unitSeen[ukey] == nil {
				unitSeen[ukey] = map[inodeKey]bool{}
			}
			if !unitSeen[ukey][k] {
				unitSeen[ukey][k] = true
				unitBytes[ukey] += size
			}
		}
	}
	for _, pid := range pids {
		fdDir := c.d.Proc.File(pid, "fd")
		if useSnap {
			for _, ent := range fdSnap.ByPID[pid] {
				processFD(pid, fdDir, ent.FDName, ent.Target)
			}
			continue
		}
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			if !procfs.IsGone(err) {
				nonENOENT++
			}
			continue
		}
		for _, fd := range fds {
			link := filepath.Join(fdDir, fd.Name())
			target, err := os.Readlink(link)
			if err != nil {
				if !procfs.IsGone(err) {
					nonENOENT++
				}
				continue
			}
			processFD(pid, fdDir, fd.Name(), target)
		}
	}
	if nonENOENT > 0 {
		return 0, 0, nil, nil, nil, nil, nil, false
	}
	for pid := range holderBytes {
		holderPids = append(holderPids, pid)
	}
	return total, count, holderBytes, holderPids, holderIdents, holderUnitKeys, unitBytes, true
}

// procComm reads /proc/<pid>/comm trimmed — "" on a raced exit.
func (c *UnlinkedOpenFilesCheck) procComm(pid int) string {
	data, err := os.ReadFile(c.d.Proc.File(pid, "comm"))
	if err != nil {
		// comm file is absent in the fake-proc tests too — fall
		// back to the stat comm field so a fixture that only
		// writes stat still attributes.
		if st, ok := c.d.Proc.Stat(pid); ok && st.HasComm {
			return st.Comm
		}
		return ""
	}
	return strings.TrimSpace(string(data))
}
