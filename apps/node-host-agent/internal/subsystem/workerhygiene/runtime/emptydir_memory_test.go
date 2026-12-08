package runtime_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	"golang.org/x/sys/unix"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/runtime"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

func TestEmptyDirMemoryBoundedAndUnboundedTop10Cap(t *testing.T) {
	var pods []corev1.Pod
	var miLines []string
	statMap := map[string]unix.Statfs_t{}

	// 12 pressured bounded pods (>10 to verify top-10 cardinality cap),
	// plus 1 healthy bounded pod (50%) and 1 pressured unbounded pod (>1GiB).
	for i := range 12 {
		uid := fmt.Sprintf("uid-%02d", i)
		pName := fmt.Sprintf("pod-%02d", i)
		pods = append(pods, corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns-a", Name: pName, UID: types.UID(uid)},
			Spec: corev1.PodSpec{
				Volumes: []corev1.Volume{{
					Name: "shm-cache",
					VolumeSource: corev1.VolumeSource{
						EmptyDir: &corev1.EmptyDirVolumeSource{
							Medium:    corev1.StorageMediumMemory,
							SizeLimit: resource.NewQuantity(100<<20, resource.BinarySI),
						},
					},
				}},
			},
		})
		mp := fmt.Sprintf("/var/lib/kubelet/pods/%s/volumes/kubernetes.io~empty-dir/shm-cache", uid)
		miLines = append(miLines, fmt.Sprintf("10%d 1 0:50 / %s rw,relatime shared:1 - tmpfs tmpfs rw", i, mp))
		// Used = (85 + i) MiB (>=85% of 100MiB).
		usedMiB := uint64(85 + i)
		statMap[uid] = unix.Statfs_t{
			Type:   unix.TMPFS_MAGIC,
			Bsize:  1 << 20,
			Blocks: 100,
			Bfree:  100 - usedMiB,
		}
	}

	// Healthy pod at 50% — must NOT be flagged.
	pods = append(pods, corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns-a", Name: "healthy", UID: "uid-ok"},
		Spec: corev1.PodSpec{
			Volumes: []corev1.Volume{{
				Name: "scratch",
				VolumeSource: corev1.VolumeSource{
					EmptyDir: &corev1.EmptyDirVolumeSource{
						Medium:    corev1.StorageMediumMemory,
						SizeLimit: resource.NewQuantity(100<<20, resource.BinarySI),
					},
				},
			}},
		},
	})
	miLines = append(miLines, "200 1 0:51 / /var/lib/kubelet/pods/uid-ok/volumes/kubernetes.io~empty-dir/scratch rw - tmpfs tmpfs rw")
	statMap["uid-ok"] = unix.Statfs_t{Type: unix.TMPFS_MAGIC, Bsize: 1 << 20, Blocks: 100, Bfree: 50}

	// Unbounded pod at 1.5 GiB (> 1 GiB) — MUST be top offender!
	pods = append(pods, corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns-b", Name: "unbounded-hog", UID: "uid-unb"},
		Spec: corev1.PodSpec{
			Volumes: []corev1.Volume{{
				Name:         "tmp-ram",
				VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{Medium: corev1.StorageMediumMemory}},
			}},
		},
	})
	miLines = append(miLines, "201 1 0:52 / /var/lib/kubelet/pods/uid-unb/volumes/kubernetes.io~empty-dir/tmp-ram rw - tmpfs tmpfs rw")
	statMap["uid-unb"] = unix.Statfs_t{Type: unix.TMPFS_MAGIC, Bsize: 1 << 20, Blocks: 4096, Bfree: 4096 - 1536}

	// Non-tmpfs emptyDir must be ignored.
	miLines = append(miLines, "202 1 8:1 / /var/lib/kubelet/pods/uid-disk/volumes/kubernetes.io~empty-dir/d rw - ext4 /dev/sda1 rw")

	objs := make([]any, 0, len(pods))
	for i := range pods {
		p := pods[i]
		objs = append(objs, &p)
	}
	_ = objs
	f := wdepstest.New(t, &pods[0], &pods[1], &pods[len(pods)-1])
	reg := prometheus.NewRegistry()
	h, err := workerhygiene.New(f.Cfg, reg)
	if err != nil {
		t.Fatal(err)
	}
	f.Bind(h.Deps)
	e := &env{Fixture: f, H: h}
	mountOnceCalled := 0
	miData := []byte(strings.Join(miLines, "\n") + "\n")
	e.H.Cfg.Seams.Host.StatfsFn = func(p string, st *unix.Statfs_t) error {
		for uid, v := range statMap {
			if strings.Contains(p, "/"+uid+"/") {
				*st = v
				return nil
			}
		}
		return fmt.Errorf("unexpected statfs path %s", p)
	}

	chk := wdepstest.Check[*runtime.EmptyDirMemoryCheck](e.H, wdeps.CheckEmptyDirMemory)
	ce := &wdeps.CycleEnv{
		WorkerActive: true,
		Pods:         pods,
		MountinfoOnce: func() ([]byte, error) {
			mountOnceCalled++
			return miData, nil
		},
	}
	chk.Run(context.Background(), ce)

	if mountOnceCalled != 1 {
		t.Fatalf("MountinfoOnce called %d times, want 1", mountOnceCalled)
	}

	// Top-10 cardinality cap on node_host_agent_pod_emptydir_memory_bytes.
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var seriesCount int
	var topSeen bool
	for _, mf := range mfs {
		if mf.GetName() != "node_host_agent_pod_emptydir_memory_bytes" {
			continue
		}
		seriesCount = len(mf.GetMetric())
		for _, m := range mf.GetMetric() {
			for _, lp := range m.GetLabel() {
				if lp.GetName() == "pod" && lp.GetValue() == "unbounded-hog" {
					topSeen = true
					if got := m.GetGauge().GetValue(); got != float64(1536<<20) {
						t.Fatalf("unbounded-hog bytes=%v want %v", got, float64(1536<<20))
					}
				}
			}
		}
	}
	if seriesCount != 10 {
		t.Fatalf("metric cardinality=%d want 10 (top-10 cap)", seriesCount)
	}
	if !topSeen {
		t.Fatal("expected unbounded-hog (1.5GiB) in top-10 series")
	}

	// Verify EmptyDirMemoryPressure warning log + K8s Event emitted.
	if logs := e.LogLines(t); !strings.Contains(logs, "EmptyDirMemoryPressure") {
		t.Fatalf("expected EmptyDirMemoryPressure log line, got:\n%s", logs)
	}
	evs, err := e.CS.EventsV1().Events("ns-b").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 1 || evs.Items[0].Reason != "EmptyDirMemoryPressure" {
		t.Fatalf("expected EmptyDirMemoryPressure event in ns-b, got %+v", evs.Items)
	}
	if got := promtestutil.ToFloat64(e.H.Actions.WithLabelValues(wdeps.CheckEmptyDirMemory, "detect")); got == 0 {
		t.Fatal("expected detect action counter > 0")
	}
	_ = prometheus.NewRegistry()
}

func TestEmptyDirMemorySkipsNonTmpfsStatfs(t *testing.T) {
	// Reproduce missing mountPropagation: mountinfo reports tmpfs, but StatfsFn
	// lands on the underlying host ext4/xfs rootfs (~54.6 GiB used on a 100 MiB
	// limit = ~54598%). Both ext4 and xfs must be skipped completely.
	pods := []corev1.Pod{
		{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns-a", Name: "ext4-bleed", UID: "uid-ext4"},
			Spec: corev1.PodSpec{
				Volumes: []corev1.Volume{{
					Name: "shm",
					VolumeSource: corev1.VolumeSource{
						EmptyDir: &corev1.EmptyDirVolumeSource{
							Medium:    corev1.StorageMediumMemory,
							SizeLimit: resource.NewQuantity(100<<20, resource.BinarySI),
						},
					},
				}},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns-a", Name: "xfs-bleed", UID: "uid-xfs"},
			Spec: corev1.PodSpec{
				Volumes: []corev1.Volume{{
					Name: "shm",
					VolumeSource: corev1.VolumeSource{
						EmptyDir: &corev1.EmptyDirVolumeSource{
							Medium:    corev1.StorageMediumMemory,
							SizeLimit: resource.NewQuantity(100<<20, resource.BinarySI),
						},
					},
				}},
			},
		},
	}
	miData := []byte(strings.Join([]string{
		"300 1 0:60 / /var/lib/kubelet/pods/uid-ext4/volumes/kubernetes.io~empty-dir/shm rw - tmpfs tmpfs rw",
		"301 1 0:61 / /var/lib/kubelet/pods/uid-xfs/volumes/kubernetes.io~empty-dir/shm rw - tmpfs tmpfs rw",
	}, "\n") + "\n")

	f := wdepstest.New(t, &pods[0], &pods[1])
	reg := prometheus.NewRegistry()
	h, err := workerhygiene.New(f.Cfg, reg)
	if err != nil {
		t.Fatal(err)
	}
	f.Bind(h.Deps)
	e := &env{Fixture: f, H: h}
	e.H.Cfg.Seams.Host.StatfsFn = func(p string, st *unix.Statfs_t) error {
		switch {
		case strings.Contains(p, "/uid-ext4/"):
			*st = unix.Statfs_t{
				Type:   unix.EXT4_SUPER_MAGIC,
				Bsize:  4096,
				Blocks: 50_000_000,
				Bfree:  35_650_000, // ~54.6 GiB used
			}
			return nil
		case strings.Contains(p, "/uid-xfs/"):
			*st = unix.Statfs_t{
				Type:   0x58465342, // XFS_SUPER_MAGIC
				Bsize:  4096,
				Blocks: 50_000_000,
				Bfree:  35_650_000,
			}
			return nil
		default:
			return fmt.Errorf("unexpected statfs path %s", p)
		}
	}

	chk := wdepstest.Check[*runtime.EmptyDirMemoryCheck](e.H, wdeps.CheckEmptyDirMemory)
	chk.Run(context.Background(), &wdeps.CycleEnv{
		WorkerActive: true,
		Pods:         pods,
		MountinfoOnce: func() ([]byte, error) {
			return miData, nil
		},
	})

	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() == "node_host_agent_pod_emptydir_memory_bytes" && len(mf.GetMetric()) != 0 {
			t.Fatalf("expected 0 pod_emptydir_memory_bytes series for non-tmpfs statfs, got %d", len(mf.GetMetric()))
		}
	}
	if logs := e.LogLines(t); strings.Contains(logs, "EmptyDirMemoryPressure") {
		t.Fatalf("expected no EmptyDirMemoryPressure log for non-tmpfs statfs, got:\n%s", logs)
	}
	evs, err := e.CS.EventsV1().Events("ns-a").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 0 {
		t.Fatalf("expected 0 events for non-tmpfs statfs, got %+v", evs.Items)
	}
	if got := promtestutil.ToFloat64(e.H.Actions.WithLabelValues(wdeps.CheckEmptyDirMemory, "detect")); got != 0 {
		t.Fatalf("expected 0 detect actions for non-tmpfs statfs, got %v", got)
	}
}
