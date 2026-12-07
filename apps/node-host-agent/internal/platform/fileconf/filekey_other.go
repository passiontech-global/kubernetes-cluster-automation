//go:build !unix

package fileconf

import (
	"os"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

func fileStatKeyFromInfo(path string, _ os.FileInfo) (string, error) {
	return fsx.FileStatKey(path)
}
