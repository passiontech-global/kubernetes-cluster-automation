package npd

import (
	"context"
	"testing"
)

func TestKernelMonitorsXid63And64(t *testing.T) {
	e := fixture(t)
	e.appendKmsg(t,
		"4,10,3600000000,-;NVRM: Xid (PCI:0000:01:00): 63, pid=100, row-remapping pending\n"+
			"3,11,3600000001,-;NVRM: Xid (PCI:0000:01:00): 64, pid=101, row-remapping error")
	if err := e.m.SyncKernelMonitor(context.Background(), e.sink); err != nil {
		t.Fatal(err)
	}
	if len(e.sink.events) == 0 {
		t.Fatal("expected NPD events for Xid 63 and 64")
	}
	var xidCount, remapCount int
	for _, ev := range e.sink.events {
		switch ev.reason {
		case "GPUXidError":
			xidCount++
		case "GPURowRemapPending":
			remapCount++
		}
	}
	if xidCount != 2 {
		t.Fatalf("GPUXidError events=%d want 2 (Xid 63 and 64)", xidCount)
	}
	if remapCount != 1 {
		t.Fatalf("GPURowRemapPending events=%d want 1 (Xid 63 only)", remapCount)
	}
}
