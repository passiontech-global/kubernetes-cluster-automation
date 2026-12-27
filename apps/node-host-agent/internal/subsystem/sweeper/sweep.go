// sweep.go — one cleanup cycle: the pvc-* candidate walk with every
// fail-closed belt (name check, min-age, MaxDelete cap, Released-PV
// claimRef/finalizer/delete chain, NotFound re-GET and the double
// mount-table guard) before any rm.
package sweeper

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
)

// Sweep executes one cleanup cycle. All fail-closed decisions are
// counted under skips{reason} and logged; the cycle result lands on
// cycles{result}.
func (s *Sweeper) Sweep(ctx context.Context) {
	log := logger()
	start := s.cfg.Clock.Now()
	defer func() { s.duration.Set(s.cfg.Clock.Now().Sub(start).Seconds()) }()

	baseDir, err := filepath.EvalSymlinks(s.cfg.BaseDir)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Error("ABORT: cannot stat base dir", "base", s.cfg.BaseDir, "error", err)
			s.cycles.WithLabelValues("abort").Inc()
			return
		}
		log.Info("skip cycle: base dir absent", "base", s.cfg.BaseDir)
		s.cycles.WithLabelValues("ok").Inc()
		return
	}
	if baseDir != "/" {
		baseDir = strings.TrimRight(baseDir, "/")
		if baseDir == "" {
			baseDir = "/"
		}
	}
	fi, err := os.Stat(baseDir)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Error("ABORT: cannot stat base dir", "base", baseDir, "error", err)
			s.cycles.WithLabelValues("abort").Inc()
			return
		}
		log.Info("skip cycle: base dir absent", "base", baseDir)
		s.cycles.WithLabelValues("ok").Inc()
		return
	}
	if !fi.IsDir() {
		log.Info("skip cycle: base dir absent", "base", baseDir)
		s.cycles.WithLabelValues("ok").Inc()
		return
	}

	uStart, err := s.cfg.statfsFn(baseDir)
	if err == nil {
		log.Info("nodefs used before sweep", "gib", float64(uStart)/(1<<30))
	} else {
		log.Debug("nodefs statfs failed — before/after usage unavailable",
			"base", baseDir, "error", err)
	}

	dirs, pvByName, ok := s.loadCycleInputs(ctx, log, baseDir)
	if !ok {
		return
	}

	// Host mount table parsed once per cycle — the rm
	// --one-file-system guard consulted per candidate below (was:
	// re-read + re-parsed for every dir). An unreadable table fails
	// closed on every candidate. The snapshot is only the first
	// belt: the table is re-read immediately before each rm — a
	// mount created inside a candidate dir mid-sweep is invisible
	// to this once-per-cycle read (see the pre-rm guard below).
	mounts, mountsErr := s.mountPoints()

	// L1↔L3 coordination: while the cluster holds the maintenance
	// mutex (upgrade / kured drain), L1 must not run the destructive
	// half — a Released-PV delete or dir rm mid-migration is exactly
	// the churn L3 then has to un-wedge. The hold is checked once
	// per cycle before the first delete; a Coord read failure
	// resolves to "not held" (the annotations are hints, never
	// mutexes — HoldLocalAction's own error path already treats an
	// unreadable verdict as no-hold).
	if s.cfg.Coord != nil && s.cfg.Coord.HoldLocalAction(ctx) {
		log.Info("sweep held: cluster maintenance in progress — "+
			"deletes skipped this cycle", "candidates", len(dirs))
		s.dirsExamined.Set(float64(len(dirs)))
		s.cycles.WithLabelValues("ok").Inc()
		return
	}

	ndel := 0
	ndir := 0
	for _, d := range dirs {
		if ctx.Err() != nil {
			// Record the interrupted cycle before bailing — the
			// plain return used to leave the cycle uncounted and
			// the examined gauge stale.
			log.Info("ABORT: context cancelled mid-sweep",
				"examined", ndir, "error", ctx.Err())
			s.dirsExamined.Set(float64(ndir))
			s.cycles.WithLabelValues("abort").Inc()
			return
		}
		ndir++
		if s.sweepCandidate(ctx, log, baseDir, d, pvByName, mounts, mountsErr, &ndel) {
			break
		}
	}

	s.dirsExamined.Set(float64(ndir))
	s.cycles.WithLabelValues("ok").Inc()
	uEnd, err := s.cfg.statfsFn(baseDir)
	if err == nil {
		log.Info("sweep done", "dirs", ndir, "deleted", ndel,
			"nodefsGiB_before", float64(uStart)/(1<<30),
			"nodefsGiB_after", float64(uEnd)/(1<<30))
		return
	}
	log.Info("sweep done", "dirs", ndir, "deleted", ndel)
}

func (s *Sweeper) loadCycleInputs(ctx context.Context, log *slog.Logger, baseDir string) ([]os.DirEntry, map[string]*corev1.PersistentVolume, bool) {
	// PV list once per cycle. An empty list while pvc-* dirs exist on
	// disk is abnormal → ABORT the whole cycle (fail closed).
	dirs, err := s.listPVDirsAt(baseDir)
	if err != nil {
		log.Error("ABORT: cannot list base dir", "error", err)
		s.cycles.WithLabelValues("abort").Inc()
		return nil, nil, false
	}
	if len(dirs) == 0 {
		// No pvc-* candidates on disk → nothing can match a PV, so
		// skip the whole-cluster PV list entirely (the common case:
		// orphan dirs are the exception, not the norm).
		s.dirsExamined.Set(0)
		s.cycles.WithLabelValues("ok").Inc()
		log.Info("sweep done", "dirs", 0, "deleted", 0)
		return nil, nil, false
	}
	apiCtx, cancel := s.apiCtx(ctx)
	pvList, err := s.cfg.Client.CoreV1().PersistentVolumes().
		List(apiCtx, metav1.ListOptions{ResourceVersion: "0"})
	cancel()
	if err != nil {
		log.Error("ABORT: cannot list PVs", "error", err)
		s.cycles.WithLabelValues("abort").Inc()
		return nil, nil, false
	}
	if len(pvList.Items) == 0 && len(dirs) > 0 {
		log.Error("ABORT: pvlist empty but pvc-* dirs exist — suspected API error",
			"dirs", len(dirs))
		s.cycles.WithLabelValues("abort").Inc()
		return nil, nil, false
	}
	pvByName := make(map[string]*corev1.PersistentVolume, len(pvList.Items))
	for i := range pvList.Items {
		pvByName[pvList.Items[i].Name] = &pvList.Items[i]
	}
	return dirs, pvByName, true
}

func (s *Sweeper) sweepCandidate(
	ctx context.Context,
	log *slog.Logger,
	baseDir string,
	d os.DirEntry,
	pvByName map[string]*corev1.PersistentVolume,
	mounts []string,
	mountsErr error,
	ndel *int,
) (stop bool) {
	name := d.Name()
	// Name must be exactly pvc-<uuid> — the last deletion belt.
	if !pvcNameRe.MatchString(name) {
		log.Info("SKIP: not a pvc-<uuid> name", "dir", name)
		s.skips.WithLabelValues(skipNameMismatch).Inc()
		return false
	}
	pv, pvPresent := pvByName[name]
	// Skip active Bound/Retain PVs at Debug before MinAge so live workloads
	// with fresh mtimes never emit misleading "younger than min age" INFO lines.
	if pvPresent && (pv.Status.Phase != corev1.VolumeReleased || pv.Spec.PersistentVolumeReclaimPolicy != corev1.PersistentVolumeReclaimDelete) {
		log.Debug("SKIP: PV in use or retained", "dir", name,
			"phase", pv.Status.Phase, "reclaimPolicy", pv.Spec.PersistentVolumeReclaimPolicy)
		s.skips.WithLabelValues(skipPVInUse).Inc()
		return false
	}

	// Dir must be older than MinAge — avoids racing PV provisioning.
	info, err := d.Info()
	if err != nil {
		log.Info("SKIP: stat failed", "dir", name, "error", err)
		s.skips.WithLabelValues(skipStatError).Inc()
		return false
	}
	if s.cfg.Clock.Now().Sub(info.ModTime()) <= s.cfg.MinAge {
		log.Info("SKIP: younger than min age", "dir", name,
			"minAge", s.cfg.MinAge.String())
		s.skips.WithLabelValues(skipTooYoung).Inc()
		return false
	}

	// MaxDelete bounds the destructive half of the cycle — EVERY
	// destructive op spends a slot: the Released-PV object
	// delete below AND the dir rm after the re-GET (a
	// Released-PV pair therefore costs 2). Checked before the
	// PV branch and re-checked before the rm, so a PV delete
	// that lands the cap can't get a free dir rm on top.
	if *ndel >= s.cfg.MaxDelete {
		log.Info("STOP: cap MAX_DELETE reached", "maxDelete", s.cfg.MaxDelete)
		return true
	}

	if pvPresent {
		if !s.releaseStalePV(ctx, log, name, pv) {
			return false
		}
		// The PV object delete is a destructive op too — it
		// spends a MaxDelete slot (the comment at the cap
		// check explains why both ops count).
		*ndel++
	}

	dirPath := filepath.Join(baseDir, name)
	if !s.pvGoneAndUnmounted(ctx, log, baseDir, name, dirPath, mounts, mountsErr) {
		return false
	}
	// The PV delete above may have just spent the last
	// MaxDelete slot — re-check so one candidate can't burn
	// two ops past the cap.
	if *ndel >= s.cfg.MaxDelete {
		log.Info("STOP: cap MAX_DELETE reached", "maxDelete", s.cfg.MaxDelete)
		return true
	}

	u0, _ := s.cfg.statfsFn(baseDir)
	log.Info("DELETE: PV absent, dir older than min age",
		"dir", dirPath, "pv", name)
	if err := removeDirOneFilesystemCtx(ctx, baseDir, name); err != nil {
		log.Error("rm dir failed", "dir", name, "error", err)
		return false
	}
	*ndel++
	s.dirsDeleted.Inc()
	u1, err := s.cfg.statfsFn(baseDir)
	if err == nil && u1 < u0 {
		freed := u0 - u1
		s.bytesFreed.Add(float64(freed))
		log.Info("dir removed", "dir", name, "freedGiB", float64(freed)/(1<<30))
	}
	return false
}

func (s *Sweeper) releaseStalePV(
	ctx context.Context,
	log *slog.Logger,
	name string,
	pv *corev1.PersistentVolume,
) bool {
	// PV object still exists — only Released+Delete is an
	// orphan (provisioner died mid-flight, incident 2026-10-29).
	// Bound/Available/Retain → dir in use or owned data, skip.
	if pv.Status.Phase != corev1.VolumeReleased ||
		pv.Spec.PersistentVolumeReclaimPolicy != corev1.PersistentVolumeReclaimDelete {
		// The steady state for every dir bound to a live PV —
		// Debug, not Info, or a healthy node would log every
		// pvc-* dir every cycle.
		log.Debug("SKIP: PV exists, not Released+Delete — dir in use",
			"dir", name, "pv", name,
			"phase", pv.Status.Phase,
			"reclaimPolicy", pv.Spec.PersistentVolumeReclaimPolicy)
		s.skips.WithLabelValues(skipPVInUse).Inc()
		return false
	}
	// The cluster-wide PV List uses ResourceVersion="0" (watch-cache),
	// so it can lag behind live etcd. Before taking ANY mutating action
	// (Patch/Delete), re-fetch the live PV via a consistent quorum
	// GET (RV="") and re-verify UID, Released+Delete state, and ClaimRef.
	apiCtx, cancel := s.apiCtx(ctx)
	livePV, err := s.cfg.Client.CoreV1().PersistentVolumes().
		Get(apiCtx, name, metav1.GetOptions{})
	cancel()
	if err != nil {
		if apierrors.IsNotFound(err) {
			log.Info("SKIP: PV disappeared before release check",
				"dir", name, "pv", name)
		} else {
			log.Info("SKIP: quorum get pv failed",
				"dir", name, "pv", name, "error", err)
		}
		s.skips.WithLabelValues(skipPVGetError).Inc()
		return false
	}
	if livePV.UID != pv.UID {
		log.Info("SKIP: live PV UID changed since list",
			"dir", name, "pv", name,
			"listUID", pv.UID, "liveUID", livePV.UID)
		s.skips.WithLabelValues(skipPVInUse).Inc()
		return false
	}
	if livePV.Status.Phase != corev1.VolumeReleased ||
		livePV.Spec.PersistentVolumeReclaimPolicy != corev1.PersistentVolumeReclaimDelete {
		log.Info("SKIP: live PV no longer Released+Delete — dir kept",
			"dir", name, "pv", name,
			"phase", livePV.Status.Phase,
			"reclaimPolicy", livePV.Spec.PersistentVolumeReclaimPolicy)
		s.skips.WithLabelValues(skipPVInUse).Inc()
		return false
	}
	if livePV.Spec.ClaimRef == nil ||
		livePV.Spec.ClaimRef.Namespace == "" ||
		livePV.Spec.ClaimRef.Name == "" ||
		!claimRefEqual(pv.Spec.ClaimRef, livePV.Spec.ClaimRef) {
		log.Info("SKIP: live PV claimRef missing or changed since list",
			"dir", name, "pv", name)
		s.skips.WithLabelValues(skipClaimRefUnclear).Inc()
		return false
	}

	// Released = PVC deleted — verify claimRef PVC is
	// explicitly NotFound before acting (any API error → skip).
	cns := livePV.Spec.ClaimRef.Namespace
	cname := livePV.Spec.ClaimRef.Name
	apiCtx, cancel = s.apiCtx(ctx)
	_, err = s.cfg.Client.CoreV1().PersistentVolumeClaims(cns).
		Get(apiCtx, cname, metav1.GetOptions{})
	cancel()
	switch {
	case apierrors.IsNotFound(err):
		// claimRef clearly gone — proceed.
	case err == nil:
		log.Info("SKIP: PV Released but claimRef PVC still exists",
			"dir", name, "pvc", cns+"/"+cname)
		s.skips.WithLabelValues(skipClaimRefUnclear).Inc()
		return false
	default:
		log.Info("SKIP: PV Released but claimRef PVC not clearly gone",
			"dir", name, "pvc", cns+"/"+cname, "error", err)
		s.skips.WithLabelValues(skipClaimRefUnclear).Inc()
		return false
	}
	// Issue Delete BEFORE stripping finalizers so we never remove
	// pv-protection from a live non-deleting PV if Delete fails or
	// conflicts. If the PV already carries DeletionTimestamp, skip the
	// redundant Delete and strip its remaining finalizers directly.
	log.Info("PV Released+Delete, claimRef gone — deleting PV object",
		"pv", name, "pvc", orDash(cns)+"/"+orDash(cname))

	stripFinalizers := func(target *corev1.PersistentVolume) bool {
		if len(target.Finalizers) == 0 {
			return true
		}
		if target.DeletionTimestamp == nil {
			log.Info("SKIP: refusing to strip finalizers without DeletionTimestamp",
				"dir", name, "pv", name)
			s.skips.WithLabelValues(skipPVPatchFailed).Inc()
			return false
		}
		fpatch, _ := json.Marshal([]map[string]any{
			{"op": "test", "path": "/metadata/uid",
				"value": string(target.UID)},
			{"op": "test", "path": "/metadata/resourceVersion",
				"value": target.ResourceVersion},
			{"op": "replace", "path": "/metadata/finalizers",
				"value": []any{}},
		})
		apiCtx, cancel := s.apiCtx(ctx)
		_, patchErr := s.cfg.Client.CoreV1().PersistentVolumes().Patch(apiCtx, name,
			types.JSONPatchType, fpatch,
			metav1.PatchOptions{})
		cancel()
		if patchErr != nil && !apierrors.IsNotFound(patchErr) {
			log.Info("SKIP: patch finalizers failed", "dir", name, "error", patchErr)
			s.skips.WithLabelValues(skipPVPatchFailed).Inc()
			return false
		}
		return true
	}

	if livePV.DeletionTimestamp != nil {
		return stripFinalizers(livePV)
	}

	// UID + ResourceVersion precondition: between the quorum GET
	// and this delete the PV could be recreated or rebound/updated
	// with the same UID — the preconditions refuse to kill the
	// changed object.
	rv := livePV.ResourceVersion
	delOpts := kubeutil.UIDDeleteOptions(livePV.UID, "")
	if rv != "" {
		delOpts.Preconditions.ResourceVersion = &rv
	}
	apiCtx, cancel = s.apiCtx(ctx)
	err = s.cfg.Client.CoreV1().PersistentVolumes().
		Delete(apiCtx, name, delOpts)
	cancel()
	if err != nil {
		if apierrors.IsNotFound(err) {
			return true
		}
		log.Info("SKIP: delete pv failed", "dir", name, "error", err)
		s.skips.WithLabelValues(skipPVDeleteFailed).Inc()
		return false
	}
	if len(livePV.Finalizers) == 0 {
		return true
	}

	// Re-fetch after Delete: in real Kubernetes a PV with finalizers now
	// carries DeletionTimestamp and a bumped ResourceVersion; strip its
	// finalizers only after verifying UID and DeletionTimestamp.
	apiCtx, cancel = s.apiCtx(ctx)
	postDelPV, getErr := s.cfg.Client.CoreV1().PersistentVolumes().
		Get(apiCtx, name, metav1.GetOptions{})
	cancel()
	if getErr != nil {
		if apierrors.IsNotFound(getErr) {
			return true
		}
		log.Info("SKIP: post-delete quorum get pv failed",
			"dir", name, "pv", name, "error", getErr)
		s.skips.WithLabelValues(skipPVGetError).Inc()
		return false
	}
	if postDelPV.UID != livePV.UID {
		log.Info("SKIP: post-delete PV UID changed",
			"dir", name, "pv", name,
			"expectedUID", livePV.UID, "liveUID", postDelPV.UID)
		s.skips.WithLabelValues(skipPVInUse).Inc()
		return false
	}
	return stripFinalizers(postDelPV)
}

func claimRefEqual(a, b *corev1.ObjectReference) bool {
	if a == nil || b == nil {
		return false
	}
	return a.Namespace == b.Namespace && a.Name == b.Name && a.UID == b.UID
}

func (s *Sweeper) pvGoneAndUnmounted(
	ctx context.Context,
	log *slog.Logger,
	baseDir, name, dirPath string,
	mounts []string,
	mountsErr error,
) bool {
	// Re-check: delete only on an explicit NotFound — a PV that
	// reappeared or ANY other API error → skip.
	apiCtx, cancel := s.apiCtx(ctx)
	_, err := s.cfg.Client.CoreV1().PersistentVolumes().
		Get(apiCtx, name, metav1.GetOptions{})
	cancel()
	if err == nil {
		log.Info("SKIP: PV still present on re-GET — dir kept",
			"dir", name, "pv", name)
		s.skips.WithLabelValues(skipPVStillPresent).Inc()
		return false
	}
	if !apierrors.IsNotFound(err) {
		log.Info("SKIP: get pv error, not a clear NotFound",
			"dir", name, "error", err)
		s.skips.WithLabelValues(skipPVGetError).Inc()
		return false
	}

	// Mount-boundary guard: any mount point at or inside the dir →
	// never remove. An unreadable mount table fails closed too.
	if mountsErr != nil {
		log.Info("SKIP: cannot read host mount table",
			"dir", name, "error", mountsErr)
		s.skips.WithLabelValues(skipMountsUnread).Inc()
		return false
	}
	if mountedInside(dirPath, mounts) {
		log.Info("SKIP: mount found inside dir", "dir", name)
		s.skips.WithLabelValues(skipMounted).Inc()
		return false
	}

	// Last-belt re-verify: `mounts` is a cycle-start snapshot —
	// a mount created inside this dir mid-sweep (a pod volume
	// attaching between the snapshot and now) is invisible to
	// it. Re-read the table immediately before the destructive
	// rm: one read+parse per delete candidate, cheap against
	// rm -rf'ing a live mount's contents. Unreadable fails
	// closed, same as the snapshot path.
	fresh, ferr := s.mountPoints()
	if ferr != nil {
		log.Info("SKIP: cannot re-read host mount table before rm",
			"dir", name, "error", ferr)
		s.skips.WithLabelValues(skipMountsUnread).Inc()
		return false
	}
	if mountedInside(dirPath, fresh) {
		log.Info("SKIP: mount appeared inside dir mid-sweep",
			"dir", name)
		s.skips.WithLabelValues(skipMounted).Inc()
		return false
	}
	var baseSt, dirSt unix.Stat_t
	if err := unix.Lstat(baseDir, &baseSt); err != nil {
		log.Info("SKIP: cannot lstat base dir before rm",
			"dir", name, "error", err)
		s.skips.WithLabelValues(skipStatError).Inc()
		return false
	}
	if err := unix.Lstat(dirPath, &dirSt); err != nil {
		log.Info("SKIP: cannot lstat dir before rm",
			"dir", name, "error", err)
		s.skips.WithLabelValues(skipStatError).Inc()
		return false
	}
	if dirSt.Mode&unix.S_IFMT == unix.S_IFLNK || dirSt.Mode&unix.S_IFMT != unix.S_IFDIR {
		log.Info("SKIP: candidate is not a real directory",
			"dir", name)
		s.skips.WithLabelValues(skipStatError).Inc()
		return false
	}
	if dirSt.Dev != baseSt.Dev {
		log.Info("SKIP: dir device differs from base dir (mountpoint)",
			"dir", name, "baseDev", baseSt.Dev, "dirDev", dirSt.Dev)
		s.skips.WithLabelValues(skipMounted).Inc()
		return false
	}
	return true
}

// removeDirOneFilesystem removes baseDir/name without following symlinks
// (O_NOFOLLOW) and without crossing filesystem device boundaries (st_dev
// must match baseDir on every directory visited), preventing a raced
// mountpoint or symlink swap from unlinking files inside another mount.
func removeDirOneFilesystem(baseDir, name string) error {
	return removeDirOneFilesystemCtx(context.Background(), baseDir, name)
}

func removeDirOneFilesystemCtx(ctx context.Context, baseDir, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	baseFD, err := unix.Open(baseDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(baseFD) }()

	var baseSt unix.Stat_t
	if err := unix.Fstat(baseFD, &baseSt); err != nil {
		return err
	}
	return removeDirWithDev(ctx, baseFD, name, baseSt.Dev)
}

const maxOpenRemoveDirFDs = 64

type removeDirFrame struct {
	name            string
	fd              int
	pendingChildren []string
}

func closeRemoveDirStackFDs(stack []removeDirFrame) {
	for i := range stack {
		if stack[i].fd >= 0 {
			_ = unix.Close(stack[i].fd)
			stack[i].fd = -1
		}
	}
}

func openCheckedDirFD(parentFD int, name string, expectedDev uint64) (int, error) {
	fd, err := unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	if st.Dev != expectedDev {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("cross-device mount detected at %q (dev=%d expected=%d)", name, st.Dev, expectedDev)
	}
	return fd, nil
}

func ensureRemoveDirFD(baseFD int, stack []removeDirFrame, idx int, expectedDev uint64) (int, error) {
	if stack[idx].fd >= 0 {
		return stack[idx].fd, nil
	}
	start := idx
	for start > 0 && stack[start-1].fd < 0 {
		start--
	}
	parentFD := baseFD
	if start > 0 {
		parentFD = stack[start-1].fd
	}
	openCount := 0
	for i := range stack {
		if stack[i].fd >= 0 {
			openCount++
		}
	}
	for k := start; k <= idx; k++ {
		fd, err := openCheckedDirFD(parentFD, stack[k].name, expectedDev)
		if err != nil {
			return -1, err
		}
		// Keep open FDs bounded at maxOpenRemoveDirFDs regardless of tree depth.
		for openCount >= maxOpenRemoveDirFDs {
			evicted := false
			for j := 0; j < k; j++ {
				if stack[j].fd >= 0 {
					_ = unix.Close(stack[j].fd)
					stack[j].fd = -1
					openCount--
					evicted = true
					break
				}
			}
			if !evicted {
				break
			}
		}
		stack[k].fd = fd
		openCount++
		parentFD = fd
	}
	return stack[idx].fd, nil
}

func removeDirWithDev(ctx context.Context, parentFD int, name string, expectedDev uint64) error {
	stack := []removeDirFrame{{name: name, fd: -1}}
	defer func() { closeRemoveDirStackFDs(stack) }()

	for len(stack) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		top := len(stack) - 1
		if len(stack[top].pendingChildren) > 0 {
			n := len(stack[top].pendingChildren) - 1
			child := stack[top].pendingChildren[n]
			stack[top].pendingChildren[n] = ""
			stack[top].pendingChildren = stack[top].pendingChildren[:n]
			stack = append(stack, removeDirFrame{name: child, fd: -1})
			continue
		}

		curFD, err := ensureRemoveDirFD(parentFD, stack, top, expectedDev)
		if err != nil {
			return err
		}
		dupFD, err := unix.FcntlInt(uintptr(curFD), unix.F_DUPFD_CLOEXEC, 0)
		if err != nil {
			return err
		}
		if _, serr := unix.Seek(dupFD, 0, io.SeekStart); serr != nil {
			_ = unix.Close(dupFD)
			return serr
		}
		f := os.NewFile(uintptr(dupFD), stack[top].name)
		names, rerr := f.Readdirnames(256)
		_ = f.Close()
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			return rerr
		}

		processed := 0
		var childDirs []string
		for _, ename := range names {
			if err := ctx.Err(); err != nil {
				return err
			}
			if ename == "." || ename == ".." {
				continue
			}
			processed++
			var est unix.Stat_t
			if err := unix.Fstatat(curFD, ename, &est, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				if errors.Is(err, unix.ENOENT) {
					continue
				}
				return err
			}
			if est.Mode&unix.S_IFMT == unix.S_IFDIR {
				if est.Dev != expectedDev {
					return fmt.Errorf("cross-device mount detected at %q (dev=%d expected=%d)", ename, est.Dev, expectedDev)
				}
				childDirs = append(childDirs, ename)
				continue
			}
			if err := unix.Unlinkat(curFD, ename, 0); err != nil && !errors.Is(err, unix.ENOENT) {
				return err
			}
		}

		if len(childDirs) > 0 {
			stack[top].pendingChildren = childDirs
			continue
		}
		if processed == 0 {
			frame := stack[top]
			stack = stack[:top]
			if frame.fd >= 0 {
				_ = unix.Close(frame.fd)
			}
			rmParentFD := parentFD
			if len(stack) > 0 {
				rmParentFD, err = ensureRemoveDirFD(parentFD, stack, len(stack)-1, expectedDev)
				if err != nil {
					return err
				}
			}
			if err := unix.Unlinkat(rmParentFD, frame.name, unix.AT_REMOVEDIR); err != nil {
				return err
			}
		}
	}
	return nil
}

func orDash(s string) string {
	if s == "" {
		return "?"
	}
	return s
}
