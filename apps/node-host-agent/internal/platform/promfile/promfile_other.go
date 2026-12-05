//go:build !unix

package promfile

import (
	"os"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

func fileStatKey(path string, _ os.FileInfo) (string, error) {
	return fsx.FileStatKey(path)
}
