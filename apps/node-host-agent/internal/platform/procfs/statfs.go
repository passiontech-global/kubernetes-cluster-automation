// statfs.go — shared clamped statfs usage calculation.
package procfs

import "golang.org/x/sys/unix"

// StatfsMetrics holds clamped block and inode usage metrics derived from unix.Statfs_t.
type StatfsMetrics struct {
	TotalBytes     uint64
	FreeBytes      uint64
	UsedBytes      uint64
	UsedRatio      float64
	FreeRatio      float64
	InodeUsedRatio float64
	MaxUsedRatio   float64
}

// StatfsUsage computes block and inode usage metrics from st, clamping
// Bfree <= Blocks, Bavail <= Blocks, and Ffree <= Files so synthetic or
// btrfs/XFS filesystems never underflow uint64 or yield negative ratios.
// Returns ok=false when st.Blocks == 0.
func StatfsUsage(st unix.Statfs_t) (StatfsMetrics, bool) {
	if st.Blocks == 0 {
		return StatfsMetrics{}, false
	}
	bfree := min(st.Bfree, st.Blocks)
	bavail := min(st.Bavail, st.Blocks)
	var bsize uint64
	if st.Bsize > 0 {
		bsize = uint64(st.Bsize)
	}
	usedRatio := float64(st.Blocks-bavail) / float64(st.Blocks)
	freeRatio := float64(bavail) / float64(st.Blocks)
	var inodeRatio float64
	if st.Files > 0 {
		ffree := min(st.Ffree, st.Files)
		inodeRatio = float64(st.Files-ffree) / float64(st.Files)
	}
	return StatfsMetrics{
		TotalBytes:     st.Blocks * bsize,
		FreeBytes:      bfree * bsize,
		UsedBytes:      (st.Blocks - bfree) * bsize,
		UsedRatio:      usedRatio,
		FreeRatio:      freeRatio,
		InodeUsedRatio: inodeRatio,
		MaxUsedRatio:   max(usedRatio, inodeRatio),
	}, true
}
