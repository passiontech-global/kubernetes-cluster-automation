//go:build unix

package etcdmaint

import (
	"fmt"
	"os"
	"syscall"
)

var chownPathFn = os.Chown

func chownFromStat(path string, info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return nil
	}
	if err := chownPathFn(path, int(st.Uid), int(st.Gid)); err != nil {
		return fmt.Errorf("chown compacted bbolt %s (%d:%d): %w", path, st.Uid, st.Gid, err)
	}
	return nil
}
