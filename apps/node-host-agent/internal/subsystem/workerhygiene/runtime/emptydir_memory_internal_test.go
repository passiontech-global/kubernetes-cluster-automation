package runtime

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestTmpfsUsedBytesRequiresTmpfsMagic(t *testing.T) {
	cases := []struct {
		name     string
		st       unix.Statfs_t
		wantUsed int64
		wantOK   bool
	}{
		{
			name:     "tmpfs_used",
			st:       unix.Statfs_t{Type: unix.TMPFS_MAGIC, Bsize: 4096, Blocks: 1024, Bfree: 256},
			wantUsed: 768 * 4096,
			wantOK:   true,
		},
		{
			name:     "tmpfs_empty",
			st:       unix.Statfs_t{Type: unix.TMPFS_MAGIC, Bsize: 4096, Blocks: 100, Bfree: 100},
			wantUsed: 0,
			wantOK:   true,
		},
		{
			name:     "ext4_skipped",
			st:       unix.Statfs_t{Type: unix.EXT4_SUPER_MAGIC, Bsize: 4096, Blocks: 50_000_000, Bfree: 35_000_000},
			wantUsed: 0,
			wantOK:   false,
		},
		{
			name:     "xfs_skipped",
			st:       unix.Statfs_t{Type: 0x58465342, Bsize: 4096, Blocks: 50_000_000, Bfree: 35_000_000},
			wantUsed: 0,
			wantOK:   false,
		},
		{
			name:     "zero_magic_skipped",
			st:       unix.Statfs_t{Bsize: 4096, Blocks: 100, Bfree: 10},
			wantUsed: 0,
			wantOK:   false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotUsed, gotOK := tmpfsUsedBytes(tc.st)
			if gotOK != tc.wantOK || gotUsed != tc.wantUsed {
				t.Fatalf("tmpfsUsedBytes(%+v) = (%d, %v), want (%d, %v)",
					tc.st, gotUsed, gotOK, tc.wantUsed, tc.wantOK)
			}
		})
	}
}
