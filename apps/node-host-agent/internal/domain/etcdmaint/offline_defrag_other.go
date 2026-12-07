//go:build !unix

package etcdmaint

import "os"

func chownFromStat(string, os.FileInfo) error {
	return nil
}
