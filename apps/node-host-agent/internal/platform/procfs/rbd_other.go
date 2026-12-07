//go:build !linux

package procfs

func statBlockRdev(string) (uint32, uint32, bool) {
	return 0, 0, false
}
