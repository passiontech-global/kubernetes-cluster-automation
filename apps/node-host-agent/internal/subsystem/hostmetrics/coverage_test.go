package hostmetrics

import (
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/hostmetrics/kernelfail"
)

func TestDefaultKmsgDevicePaths(t *testing.T) {
	paths := kernelfail.DefaultKmsgDevicePaths("/host")
	if len(paths) == 0 {
		t.Fatal("expected non-empty default kmsg device paths")
	}
	pathsEmpty := kernelfail.DefaultKmsgDevicePaths("")
	if len(pathsEmpty) == 0 {
		t.Fatal("expected non-empty default kmsg device paths for empty hostRoot")
	}
}
