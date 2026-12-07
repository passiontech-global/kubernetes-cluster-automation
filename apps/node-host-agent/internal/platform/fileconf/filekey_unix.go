//go:build unix

package fileconf

import (
	"fmt"
	"os"
	"syscall"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

func fileStatKeyFromInfo(path string, fi os.FileInfo) (string, error) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return fmt.Sprintf("%d:%d:%d:%d",
			st.Dev, st.Ino, fi.Size(), fi.ModTime().UnixNano()), nil
	}
	return fsx.FileStatKey(path)
}
