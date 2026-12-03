//go:build !linux

// cgroup_reclaim_other.go — non-Linux stub so unit tests and cross-builds
// compile cleanly off Linux.
package hostexec

const (
	DefaultSelfSlabThreshold int64 = 128 << 20
	DefaultSelfSlabKeep      int64 = 32 << 20
)

// ReclaimSelfCgroupSlab is a no-op off Linux.
func ReclaimSelfCgroupSlab(_, _ int64) (int64, bool) { return 0, false }
