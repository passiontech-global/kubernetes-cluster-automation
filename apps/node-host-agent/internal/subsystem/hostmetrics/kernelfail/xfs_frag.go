// xfs_frag.go — P2-1 XFS free-space fragmentation early warning
// (LatchXFSFragmentationPressure -> XFSFragmentationPressure NodeCondition).
//
// Polls at most once every 30m (rate-limited across hostmetrics' 30s ticks):
//   - Zero cost on ext4-only nodes: inspects MountinfoFile first and exits
//     immediately if no XFS mounts exist under /, /var/lib/k0s,
//     /var/lib/containerd, /var/log, or LocalPV roots.
//   - Executes strictly read-only `xfs_db -r -c 'freesp -s' <block-dev>` via
//     RunHostCmd with a 10s timeout; skips cleanly with zero error/noise when
//     the `xfs_db` binary is absent on the host.
//   - Latches LatchXFSFragmentationPressure and caches confirmed mounts for
//     node_host_agent_xfs_free_fragmentation_ratio{node,mount} when the
//     tiny-extent (<8 blocks) ratio >= 85% AND mount free space < 35% across
//     2 consecutive 30m samples; prunes cleanly on recovery. Never runs xfs_fsr.
package kernelfail

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
)

const (
	// DefaultXFSFragTinyRatio is the minimum fraction of XFS free blocks
	// fragmented into extents < 8 blocks before fragmentation pressure fires.
	DefaultXFSFragTinyRatio = 0.85
	// DefaultXFSFragFreeRatioCeiling is the statfs free-space ratio ceiling
	// below which XFS fragmentation risks phantom ENOSPC.
	DefaultXFSFragFreeRatioCeiling = 0.35

	xfsFragCheckInterval  = 30 * time.Minute
	xfsFragProbeTimeout   = 10 * time.Second
	xfsStatfsProbeTimeout = 2 * time.Second
	xfsFragConfirmSamples = 2
	xfsFragTinyMaxBlocks  = 8
)

// XFSFragStat holds one confirmed XFS mount's fragmentation sample.
type XFSFragStat struct {
	Mount           string
	Device          string
	TinyExtentRatio float64
	FreeRatio       float64
}

type xfsStatfsFlight struct {
	start time.Time
	done  chan struct{}
	st    unix.Statfs_t
	err   error
}

type xfsFragState struct {
	mu         sync.Mutex
	lastCheck  time.Time
	hasChecked bool
	streak     map[string]int
	confirmed  []XFSFragStat
	inflight   map[string]*xfsStatfsFlight
}

// LatestXFSFragmentation returns a snapshot of currently confirmed XFS
// mounts experiencing free-space fragmentation pressure (pruned on recovery).
func (r *Runner) LatestXFSFragmentation() []XFSFragStat {
	r.xfsFrag.mu.Lock()
	defer r.xfsFrag.mu.Unlock()
	if len(r.xfsFrag.confirmed) == 0 {
		return nil
	}
	out := make([]XFSFragStat, len(r.xfsFrag.confirmed))
	copy(out, r.xfsFrag.confirmed)
	return out
}

func (r *Runner) setXFSFragConfirmed(stats []XFSFragStat) {
	r.xfsFrag.mu.Lock()
	defer r.xfsFrag.mu.Unlock()
	if len(stats) == 0 {
		r.xfsFrag.confirmed = nil
		return
	}
	r.xfsFrag.confirmed = append([]XFSFragStat(nil), stats...)
}

func (r *Runner) updateXFSFragmentation(ctx context.Context) {
	now := r.deps.Clock.Now()
	if r.xfsFrag.hasChecked && !now.Before(r.xfsFrag.lastCheck) &&
		now.Sub(r.xfsFrag.lastCheck) < xfsFragCheckInterval {
		return
	}
	r.xfsFrag.lastCheck = now
	r.xfsFrag.hasChecked = true

	targets, mountsOK := r.targetXFSMounts()
	if !mountsOK {
		r.touchHeldLatch(latchdefs.LatchXFSFragmentationPressure)
		return
	}
	if len(targets) == 0 {
		r.xfsFrag.streak = nil
		r.setXFSFragConfirmed(nil)
		if r.deps.Store != nil {
			r.deps.Store.Exit(latchdefs.LatchXFSFragmentationPressure, nil)
		}
		return
	}

	if r.xfsFrag.streak == nil {
		r.xfsFrag.streak = map[string]int{}
	}
	prevConfirmed := map[string]XFSFragStat{}
	for _, s := range r.LatestXFSFragmentation() {
		prevConfirmed[s.Mount] = s
	}

	type devProbe struct {
		ratio      float64
		ok         bool
		binaryGone bool
	}
	devCache := map[string]devProbe{}
	activeMounts := make(map[string]bool, len(targets))
	var (
		confirmed       []XFSFragStat
		breaches        []string
		anyInconclusive bool
	)

	for _, t := range targets {
		activeMounts[t.mount] = true

		usage, statOK := r.statfsHostMount(ctx, t.mount)
		if !statOK {
			anyInconclusive = true
			if prev, wasConfirmed := prevConfirmed[t.mount]; wasConfirmed {
				confirmed = append(confirmed, prev)
			}
			continue
		}

		dp, cached := devCache[t.device]
		if !cached {
			pctx, cancel := context.WithTimeout(ctx, xfsFragProbeTimeout)
			out, err := r.deps.RunHostCmd(pctx, "xfs_db", "-r", "-c", "freesp -s", t.device)
			cancel()
			if err != nil {
				if isXFSDBBinaryAbsent(out, err) {
					dp = devProbe{binaryGone: true}
				} else {
					logger().Debug("hostmetrics: xfs_db freesp probe failed",
						"device", t.device, "mount", t.mount, "error", err)
				}
			} else if ratio, pok := parseXFSFreesp(out); pok {
				dp = devProbe{ratio: ratio, ok: true}
			} else {
				logger().Debug("hostmetrics: unparseable xfs_db freesp output",
					"device", t.device, "mount", t.mount)
			}
			devCache[t.device] = dp
		}
		if dp.binaryGone {
			// Host has no xfs_db binary — skip silently with zero noise.
			r.xfsFrag.streak = nil
			r.setXFSFragConfirmed(nil)
			return
		}
		if !dp.ok {
			anyInconclusive = true
			if prev, wasConfirmed := prevConfirmed[t.mount]; wasConfirmed {
				confirmed = append(confirmed, prev)
			}
			continue
		}

		if dp.ratio >= DefaultXFSFragTinyRatio && usage.FreeRatio < DefaultXFSFragFreeRatioCeiling {
			r.xfsFrag.streak[t.mount]++
			if r.xfsFrag.streak[t.mount] >= xfsFragConfirmSamples {
				stat := XFSFragStat{
					Mount:           t.mount,
					Device:          t.device,
					TinyExtentRatio: dp.ratio,
					FreeRatio:       usage.FreeRatio,
				}
				confirmed = append(confirmed, stat)
				breaches = append(breaches, fmt.Sprintf(
					"mount=%s(tiny_ratio=%.2f,free=%.2f)", t.mount, dp.ratio, usage.FreeRatio))
			}
		} else {
			delete(r.xfsFrag.streak, t.mount)
		}
	}

	for mp := range r.xfsFrag.streak {
		if !activeMounts[mp] {
			delete(r.xfsFrag.streak, mp)
		}
	}
	r.setXFSFragConfirmed(confirmed)

	if len(breaches) > 0 {
		if r.deps.Store != nil {
			latchName := latchdefs.LatchFilePrefix + latchdefs.LatchXFSFragmentationPressure
			latchPath := r.statePath(latchName)
			if r.deps.Store.Dir != "" {
				latchPath = r.deps.Store.Path(latchdefs.LatchXFSFragmentationPressure)
			}
			r.ensureStateLatch(latchPath, latchName, strings.Join(breaches, "; "))
		}
		return
	}
	if !anyInconclusive {
		if r.deps.Store != nil {
			r.deps.Store.Exit(latchdefs.LatchXFSFragmentationPressure, nil)
		}
		return
	}
	r.touchHeldLatch(latchdefs.LatchXFSFragmentationPressure)
}

type xfsMountTarget struct {
	mount  string
	device string
}

func (r *Runner) targetXFSMounts() ([]xfsMountTarget, bool) {
	if r.deps.MountinfoFile == "" {
		return nil, true
	}
	data, err := os.ReadFile(r.deps.MountinfoFile)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, true
		}
		return nil, false
	}

	byMount := map[string]xfsMountTarget{}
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
		fsType := f[sep+1]
		dev := procfs.UnescapeMountPath(f[sep+2])
		byMount[mp] = xfsMountTarget{
			mount:  mp,
			device: func() string { return fsType + "\x00" + dev }(),
		}
	}

	localRoots := r.xfsLocalPVRoots()
	var targets []xfsMountTarget
	for mp, raw := range byMount {
		fsType, dev, ok := strings.Cut(raw.device, "\x00")
		if !ok || fsType != "xfs" || !strings.HasPrefix(dev, "/dev/") {
			continue
		}
		if isXFSTargetMount(mp, localRoots) {
			targets = append(targets, xfsMountTarget{mount: mp, device: dev})
		}
	}
	slices.SortFunc(targets, func(a, b xfsMountTarget) int {
		return strings.Compare(a.mount, b.mount)
	})
	return targets, true
}

func (r *Runner) xfsLocalPVRoots() []string {
	var roots []string
	addRoot := func(p string) {
		if p == "" {
			return
		}
		if r.deps.HostRoot != "" && r.deps.HostRoot != "/" && strings.HasPrefix(p, r.deps.HostRoot+"/") {
			p = strings.TrimPrefix(p, r.deps.HostRoot)
		}
		p = filepath.Clean(p)
		if p != "/" && !slices.Contains(roots, p) {
			roots = append(roots, p)
		}
	}
	addRoot(r.deps.OpenEBSLocalDir)
	addRoot("/var/openebs/local")
	addRoot("/opt/local-path-provisioner")
	return roots
}

func isXFSTargetMount(mp string, localPVRoots []string) bool {
	if mp == "/" ||
		mp == "/var/lib/containerd" || strings.HasPrefix(mp, "/var/lib/containerd/") ||
		mp == "/var/log" || strings.HasPrefix(mp, "/var/log/") {
		return true
	}
	if mp == "/var/lib/k0s" {
		return true
	}
	if strings.HasPrefix(mp, "/var/lib/k0s/") {
		// Exclude ephemeral per-pod CSI/volume mounts under kubelet pods/plugins.
		if strings.HasPrefix(mp, "/var/lib/k0s/kubelet/pods/") ||
			strings.HasPrefix(mp, "/var/lib/k0s/kubelet/plugins/") {
			return false
		}
		return true
	}
	for _, root := range localPVRoots {
		if mp == root || strings.HasPrefix(mp, root+"/") {
			return true
		}
	}
	return false
}

func (r *Runner) statfsTimeout() time.Duration {
	if r.deps.StatfsTimeout > 0 {
		return r.deps.StatfsTimeout
	}
	return xfsStatfsProbeTimeout
}

func (r *Runner) statfsHostMount(ctx context.Context, mp string) (procfs.StatfsMetrics, bool) {
	if ctx != nil && ctx.Err() != nil {
		return procfs.StatfsMetrics{}, false
	}
	fn := r.deps.StatfsFn
	if fn == nil {
		fn = unix.Statfs
	}
	cpath := mp
	if r.deps.HostRoot != "" && r.deps.HostRoot != "/" {
		cpath = filepath.Join(r.deps.HostRoot, mp)
	}
	timeout := r.statfsTimeout()

	r.xfsFrag.mu.Lock()
	if r.xfsFrag.inflight == nil {
		r.xfsFrag.inflight = make(map[string]*xfsStatfsFlight)
	}
	flight, joined := r.xfsFrag.inflight[mp]
	if !joined {
		flight = &xfsStatfsFlight{
			start: r.deps.Clock.Now(),
			done:  make(chan struct{}),
		}
		r.xfsFrag.inflight[mp] = flight
	}
	r.xfsFrag.mu.Unlock()

	if !joined {
		go func() {
			var st unix.Statfs_t
			var err error
			defer func() {
				flight.st = st
				flight.err = err

				r.xfsFrag.mu.Lock()
				if r.xfsFrag.inflight[mp] == flight {
					delete(r.xfsFrag.inflight, mp)
				}
				r.xfsFrag.mu.Unlock()
				close(flight.done)
			}()
			err = fn(cpath, &st)
			if err != nil && cpath != mp {
				err = fn(mp, &st)
			}
		}()
	}

	wait := flight.start.Add(timeout).Sub(r.deps.Clock.Now())
	if wait > timeout {
		wait = timeout
	}
	if wait <= 0 {
		select {
		case <-flight.done:
			if flight.err != nil {
				return procfs.StatfsMetrics{}, false
			}
			return procfs.StatfsUsage(flight.st)
		default:
			return procfs.StatfsMetrics{}, false
		}
	}

	var ctxDone <-chan struct{}
	if ctx != nil {
		ctxDone = ctx.Done()
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()

	select {
	case <-flight.done:
		if flight.err != nil {
			return procfs.StatfsMetrics{}, false
		}
		return procfs.StatfsUsage(flight.st)
	case <-timer.C:
		return procfs.StatfsMetrics{}, false
	case <-ctxDone:
		return procfs.StatfsMetrics{}, false
	}
}

func isXFSDBBinaryAbsent(out string, err error) bool {
	if errors.Is(err, exec.ErrNotFound) || os.IsNotExist(err) {
		return true
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == 127 {
		return true
	}
	combined := strings.ToLower(err.Error() + " " + out)
	if strings.Contains(combined, "executable file not found") ||
		strings.Contains(combined, "failed to execute xfs_db") ||
		strings.Contains(combined, "xfs_db: not found") ||
		strings.Contains(combined, "xfs_db: command not found") {
		return true
	}
	return strings.Contains(combined, "xfs_db") && strings.Contains(combined, "no such file or directory")
}

// parseXFSFreesp parses `xfs_db -r -c 'freesp -s'` output and returns the
// fraction [0..1] of free blocks residing in extent buckets < 8 blocks.
// Returns (0, false) when the output contains neither valid histogram rows nor
// a `total free blocks` summary line.
func parseXFSFreesp(output string) (float64, bool) {
	var (
		tinyBlocks    uint64
		rowTotal      uint64
		summaryTotal  uint64
		sawRows       bool
		sawTotalField bool
	)

	for line := range strings.SplitSeq(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if rest, ok := strings.CutPrefix(trimmed, "total free blocks"); ok {
			fields := strings.Fields(rest)
			if len(fields) >= 1 {
				if n, err := strconv.ParseUint(fields[0], 10, 64); err == nil {
					summaryTotal = n
					sawTotalField = true
				}
			}
			continue
		}

		fields := strings.Fields(trimmed)
		if len(fields) != 5 {
			continue
		}
		fromBlk, err1 := strconv.ParseUint(fields[0], 10, 64)
		toBlk, err2 := strconv.ParseUint(fields[1], 10, 64)
		_, err3 := strconv.ParseUint(fields[2], 10, 64)
		blocks, err4 := strconv.ParseUint(fields[3], 10, 64)
		_, err5 := strconv.ParseFloat(fields[4], 64)
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil {
			continue
		}
		if fromBlk == 0 || toBlk < fromBlk {
			continue
		}
		sawRows = true
		rowTotal += blocks
		if toBlk < xfsFragTinyMaxBlocks {
			tinyBlocks += blocks
		}
	}

	if !sawRows && !sawTotalField {
		return 0, false
	}
	totalBlocks := rowTotal
	if sawTotalField && summaryTotal > totalBlocks {
		totalBlocks = summaryTotal
	}
	if totalBlocks == 0 {
		return 0, true
	}
	ratio := float64(tinyBlocks) / float64(totalBlocks)
	if ratio > 1 {
		ratio = 1
	}
	return ratio, true
}
