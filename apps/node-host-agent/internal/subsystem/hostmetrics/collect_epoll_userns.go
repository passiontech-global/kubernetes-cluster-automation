// collect_epoll_userns.go — Wave 3 P3 #7 (global #19) observe-only audit of
// Linux `fs.epoll.max_user_watches` and `user.max_user_namespaces` exhaustion.
//
// Reads `/proc/sys/fs/epoll/max_user_watches` vs highest per-UID active epoll
// watch count from `/proc/<pid>/fdinfo/*` (eventpoll fds with `tfd:` lines),
// and `/proc/sys/user/max_user_namespaces` vs unique `/proc/*/ns/user` inodes.
package hostmetrics

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

const (
	defaultEpollUserNSScanTTL = 60 * time.Second
	epollUserNSWarnRatio      = 0.80
	maxEpollUserNSPIDs        = 4096
	maxEpollScanFDs           = 65536
)

var (
	descEpollMaxWatches = prometheus.NewDesc(
		"node_host_agent_epoll_max_user_watches",
		"/proc/sys/fs/epoll/max_user_watches — kernel per-UID epoll watch ceiling (observe-only).",
		[]string{"node"}, nil)
	descEpollWatchesMaxUID = prometheus.NewDesc(
		"node_host_agent_epoll_watches_max_uid",
		"Highest per-UID active epoll watches across /proc/*/fdinfo/* (observe-only).",
		[]string{"node"}, nil)
	descEpollWatchesUsedRatio = prometheus.NewDesc(
		"node_host_agent_epoll_watches_used_ratio",
		"Highest per-UID active epoll watches divided by fs.epoll.max_user_watches (observe-only).",
		[]string{"node"}, nil)
	descUserNSActive = prometheus.NewDesc(
		"node_host_agent_user_namespaces_active",
		"Count of unique user namespaces observed across /proc/*/ns/user (observe-only).",
		[]string{"node"}, nil)
	descUserNSUsedRatio = prometheus.NewDesc(
		"node_host_agent_user_namespaces_used_ratio",
		"Active unique user namespaces divided by user.max_user_namespaces (observe-only).",
		[]string{"node"}, nil)
)

type epollUserNSSnapshot struct {
	epollMaxOK     bool
	epollMax       uint64
	epollUsedOK    bool
	epollTruncated bool
	epollMaxUID    uint64
	epollTopUID    uint32
	epollRatioOK   bool
	epollRatio     float64
	userNSActiveOK bool
	userNSActive   uint64
	userNSRatioOK  bool
	userNSRatio    float64
	userNSMax      uint64
}

type epollUserNSCache struct {
	mu           sync.Mutex
	at           time.Time
	snap         epollUserNSSnapshot
	warnedEpoll  bool
	warnedUserNS bool
}

func countEpollTFDLines(path string) (uint64, bool) {
	f, err := os.Open(path)
	if err != nil {
		return 0, false
	}
	defer func() { _ = f.Close() }()
	var count uint64
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), "tfd:") {
			count++
		}
	}
	return count, sc.Err() == nil
}

func readUserNSIdentity(nsPath string) (string, bool) {
	if target, err := os.Readlink(nsPath); err == nil && target != "" {
		return target, true
	}
	fi, err := os.Stat(nsPath)
	if err != nil {
		return "", false
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return fmt.Sprintf("ino:%d:%d", st.Dev, st.Ino), true
	}
	return "", false
}

func scanEpollAndUserNS(procRoot, epollMaxFile, userNSMaxFile string) epollUserNSSnapshot {
	return scanEpollAndUserNSWithCaps(procRoot, epollMaxFile, userNSMaxFile, maxEpollUserNSPIDs, maxEpollScanFDs)
}

func scanEpollAndUserNSWithCaps(procRoot, epollMaxFile, userNSMaxFile string, maxPIDs, maxFDs int) epollUserNSSnapshot {
	var snap epollUserNSSnapshot
	if v, ok := fsx.ReadUintFile(epollMaxFile); ok {
		snap.epollMaxOK = true
		snap.epollMax = v
	}
	maxUserNS, userNSMaxOK := fsx.ReadUintFile(userNSMaxFile)
	if userNSMaxOK {
		snap.userNSMax = maxUserNS
	}

	d, err := os.Open(procRoot)
	if err != nil {
		return snap
	}
	names, rerr := d.Readdirnames(-1)
	_ = d.Close()
	if rerr != nil {
		return snap
	}

	uniqueUserNS := make(map[string]struct{})
	perUIDWatches := make(map[uint32]uint64)
	var scannedPIDs, scannedFDs int
	var sawAnyPID bool
	var pidsTruncated, fdsTruncated bool

	for _, name := range names {
		if !isPidDir(name) {
			continue
		}
		if scannedPIDs >= maxPIDs {
			pidsTruncated = true
			break
		}
		scannedPIDs++
		sawAnyPID = true
		pidDir := filepath.Join(procRoot, name)

		if id, ok := readUserNSIdentity(filepath.Join(pidDir, "ns", "user")); ok {
			uniqueUserNS[id] = struct{}{}
		}

		if scannedFDs >= maxFDs {
			fdsTruncated = true
			continue
		}
		fdDir := filepath.Join(pidDir, "fd")
		fds, ferr := os.ReadDir(fdDir)
		if ferr != nil {
			continue
		}
		var uid uint32
		if pfi, perr := os.Stat(pidDir); perr == nil {
			if st, ok := pfi.Sys().(*syscall.Stat_t); ok {
				uid = st.Uid
			}
		}
		for _, fe := range fds {
			if scannedFDs >= maxFDs {
				fdsTruncated = true
				break
			}
			scannedFDs++
			target, lerr := os.Readlink(filepath.Join(fdDir, fe.Name()))
			if lerr != nil || target != "anon_inode:[eventpoll]" {
				continue
			}
			if n, ok := countEpollTFDLines(filepath.Join(pidDir, "fdinfo", fe.Name())); ok {
				perUIDWatches[uid] += n
			}
		}
	}

	snap.epollTruncated = pidsTruncated || fdsTruncated

	if len(uniqueUserNS) > 0 && !pidsTruncated {
		snap.userNSActiveOK = true
		snap.userNSActive = uint64(len(uniqueUserNS))
		if userNSMaxOK && maxUserNS > 0 {
			snap.userNSRatioOK = true
			snap.userNSRatio = float64(snap.userNSActive) / float64(maxUserNS)
		}
	}

	if sawAnyPID && snap.epollMaxOK && !pidsTruncated && !fdsTruncated {
		snap.epollUsedOK = true
		for uid, w := range perUIDWatches {
			if w > snap.epollMaxUID {
				snap.epollMaxUID = w
				snap.epollTopUID = uid
			}
		}
		if snap.epollMax > 0 {
			snap.epollRatioOK = true
			snap.epollRatio = float64(snap.epollMaxUID) / float64(snap.epollMax)
		}
	}

	return snap
}

func (c *Collector) refreshEpollUserNSSnapshot() epollUserNSSnapshot {
	now := c.cfg.Clock.Now()
	c.epollNS.mu.Lock()
	if c.cfg.collectCacheTTL >= 0 && !c.epollNS.at.IsZero() {
		if age := now.Sub(c.epollNS.at); age >= 0 && age < defaultEpollUserNSScanTTL {
			snap := c.epollNS.snap
			c.epollNS.mu.Unlock()
			c.epollNSCached.Store(&snap)
			return snap
		}
	}
	c.epollNS.mu.Unlock()

	snap := scanEpollAndUserNS(c.cfg.ProcRoot, c.cfg.epollMaxWatchesFile, c.cfg.maxUserNSFile)

	c.epollNS.mu.Lock()
	c.epollNS.at = now
	c.epollNS.snap = snap
	wasWarnEpoll := c.epollNS.warnedEpoll
	wasWarnUserNS := c.epollNS.warnedUserNS
	if snap.epollRatioOK {
		c.epollNS.warnedEpoll = snap.epollRatio >= epollUserNSWarnRatio
	}
	if snap.userNSRatioOK {
		c.epollNS.warnedUserNS = snap.userNSRatio >= epollUserNSWarnRatio
	}
	c.epollNS.mu.Unlock()

	if snap.epollRatioOK && snap.epollRatio >= epollUserNSWarnRatio && !wasWarnEpoll {
		logger().Warn("hostmetrics: fs.epoll.max_user_watches utilization high (observe-only)",
			"uid", snap.epollTopUID,
			"watches", snap.epollMaxUID,
			"maxWatches", snap.epollMax,
			"ratio", snap.epollRatio)
	}
	if snap.userNSRatioOK && snap.userNSRatio >= epollUserNSWarnRatio && !wasWarnUserNS {
		logger().Warn("hostmetrics: user.max_user_namespaces utilization high (observe-only)",
			"active", snap.userNSActive,
			"maxUserNS", snap.userNSMax,
			"ratio", snap.userNSRatio)
	}

	c.epollNSCached.Store(&snap)
	return snap
}

func (c *Collector) cachedEpollUserNSSnapshot() epollUserNSSnapshot {
	if snap := c.epollNSCached.Load(); snap != nil {
		return *snap
	}
	return epollUserNSSnapshot{}
}

func (c *Collector) collectEpollUserNS(ch chan<- prometheus.Metric, sc scrapeCtx) {
	snap := sc.epollNS
	if snap.epollMaxOK {
		emitConstMetric(ch, descEpollMaxWatches,
			prometheus.GaugeValue, float64(snap.epollMax), c.cfg.NodeName)
	}
	if snap.epollUsedOK {
		emitConstMetric(ch, descEpollWatchesMaxUID,
			prometheus.GaugeValue, float64(snap.epollMaxUID), c.cfg.NodeName)
	}
	if snap.epollRatioOK {
		emitConstMetric(ch, descEpollWatchesUsedRatio,
			prometheus.GaugeValue, snap.epollRatio, c.cfg.NodeName)
	}
	if snap.userNSActiveOK {
		emitConstMetric(ch, descUserNSActive,
			prometheus.GaugeValue, float64(snap.userNSActive), c.cfg.NodeName)
	}
	if snap.userNSRatioOK {
		emitConstMetric(ch, descUserNSUsedRatio,
			prometheus.GaugeValue, snap.userNSRatio, c.cfg.NodeName)
	}
}
