// patterns.go — shared compiled kernel-message regexes consumed by both
// hostmetrics/kernelfail and nodereporter/npd so neither subsystem
// duplicates or drifts on kernel ABI spellings.
package kmsg

import "regexp"

const (
	// Ext4ErrorPattern matches ext4 filesystem error lines.
	Ext4ErrorPattern = `EXT4-fs error`
	// BufferIOErrorPattern matches block buffer I/O errors.
	BufferIOErrorPattern = `Buffer I/O error on dev`

	// PCIeAERFatalPattern matches fatal/uncorrectable PCIe Bus Error and AER lines.
	PCIeAERFatalPattern = `PCIe Bus Error: severity=Uncorrect(?:ed|able)(?:\s*\(Fatal\)|,\s*type=Fatal)|AER: (?:Uncorrect(?:ed|able)\s*\(Fatal\)|Fatal)`
	// NVMeResetPattern matches NVMe I/O timeout controller resets (pre/post-5.18 spellings).
	NVMeResetPattern = `nvme nvme\d+: I/O (?:tag )?\d+.* timeout, reset(?:ting)? controller`

	gpuXidPrefix = `NVRM: Xid \(PCI:[^)]+\): `
)

var (
	// SoftLockupRe matches watchdog soft lockup kernel messages.
	SoftLockupRe = regexp.MustCompile(`watchdog: BUG: soft lockup - CPU#\d+ stuck for \d+s!`)
	// RCUStallRe matches kernel RCU CPU stall signatures.
	RCUStallRe = regexp.MustCompile(`INFO: rcu_(?:sched|preempt|bh) (?:self-)?detected stall on CPU`)
	// TaskHungRe matches kernel hung-task blocked-thread warnings.
	TaskHungRe = regexp.MustCompile(`task [\S ]+:\w+ blocked for more than \w+ seconds`)

	// Ext4ErrorRe matches ext4 error lines.
	Ext4ErrorRe = regexp.MustCompile(Ext4ErrorPattern)
	// FSErrorRe matches kernelfail's full filesystem/block I/O error family.
	FSErrorRe = regexp.MustCompile(
		`blk_update_request: I/O error|` + BufferIOErrorPattern + `|` +
			Ext4ErrorPattern + `|XFS \([^)]*\): Metadata I/O error|XFS_ERROR|` +
			`XFS \([^)]*\): (?:Metadata corruption detected|Internal error|` +
			`Corruption of in-memory data|Shutting down filesystem)|` +
			`xfs_force_shutdown|BTRFS: error`)
	// FilesystemIOErrorRe matches NPD's temporary FilesystemIOError rule.
	FilesystemIOErrorRe = regexp.MustCompile(BufferIOErrorPattern + `|XFS.*[Mm]etadata I/O error`)

	// ConntrackFullRe matches kernelfail's nf_conntrack table full line.
	ConntrackFullRe = regexp.MustCompile(`nf_conntrack: table full`)
	// ConntrackTableFullRe matches NPD's ConntrackTableFull rule.
	ConntrackTableFullRe = regexp.MustCompile(`nf_conntrack.*table full`)

	// PageAllocFailRe matches higher-order buddy-allocator page allocation failures (order >= 1).
	PageAllocFailRe = regexp.MustCompile(`page allocation failure: order:[1-9]`)
	// NeighOverflowRe matches kernel arp/ndisc neighbor table overflow lines (submatch 1 = family).
	NeighOverflowRe = regexp.MustCompile(`neighbour: (arp|ndisc)_cache: neighbor table overflow`)
	// NetdevTxTimeoutRe matches NETDEV WATCHDOG TX timeout lines across legacy and >=6.3 formats.
	NetdevTxTimeoutRe = regexp.MustCompile(`NETDEV WATCHDOG:.*transmit queue \d+ timed out`)
	// HWCorruptRe matches fatal MCE / uncorrectable EDAC / failed memory-poisoning lines.
	HWCorruptRe = regexp.MustCompile(
		`mce: \[Hardware Error\].*(?:Uncorrected|Fatal|PCC=1)|` +
			`EDAC MC\d+: [1-9]\d* UE|` +
			`Memory failure: 0x[0-9a-f]+: (?:Sending SIGBUS|recovery action .* Failed)`)
	// PCIeAERFatalRe matches fatal/uncorrectable PCIe AER/Bus errors.
	PCIeAERFatalRe = regexp.MustCompile(PCIeAERFatalPattern)
	// NVMeResetRe matches NVMe controller resets.
	NVMeResetRe = regexp.MustCompile(NVMeResetPattern)
	// PCIeNVMeResetRe combines fatal PCIe AER and NVMe controller resets.
	PCIeNVMeResetRe = regexp.MustCompile(PCIeAERFatalPattern + `|` + NVMeResetPattern)
	// GPUFatalXidRe matches latch-grade fatal NVIDIA Xids (48/64/74/79/94/95/119/120).
	GPUFatalXidRe = regexp.MustCompile(gpuXidPrefix + `(48|64|74|79|94|95|119|120),`)
	// GPURowRemapPendingXidRe matches NVIDIA Xid 63 (ECC page retirement /
	// row-remapping pending reboot — does NOT latch GPUHardwareError).
	GPURowRemapPendingXidRe = regexp.MustCompile(gpuXidPrefix + `(63),`)
	// GPUXidRe matches NPD's NVIDIA Xid set (includes non-fatal 31/43 warning Xids and 63/64).
	GPUXidRe = regexp.MustCompile(gpuXidPrefix + `(?:31|43|48|63|64|74|79|94|95|119|120),`)
	// GPUUVHangRe matches nvidia-uvm channel / global fatal errors.
	GPUUVHangRe = regexp.MustCompile(`uvm[^\n]*(?:global fatal error|channel error)`)
)
