package kernelfail

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/escalate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/logx"
)

const (
	hungTaskMaxPIDs       = 5
	hungTaskStackMaxBytes = 1500
)

type hungTaskState struct {
	escalated    bool
	kmsgRecorded bool
}

func (r *Runner) procFS() procfs.FS {
	root := r.deps.ProcRoot
	if root == "" {
		root = "/proc"
	}
	return procfs.New(root)
}

func (r *Runner) noteHungTaskKmsg(st *kernelScanState, msg string) {
	if st != nil && st.batch != nil && st.batch.hungTaskLine == "" {
		st.batch.hungTaskLine = strings.TrimSpace(msg)
	}
}

func (r *Runner) updateHungTasks(ctx context.Context) {
	dstateActive := r.deps.Store != nil && r.deps.Store.Exists(latchdefs.LatchDStateStorm)
	seenKmsg := r.hungTasks.kmsgRecorded
	r.hungTasks.kmsgRecorded = false
	if dstateActive {
		if !r.hungTasks.escalated {
			r.hungTasks.escalated = true
			r.captureAndEscalateHungTasks(ctx, "")
		} else {
			_, _, _ = r.persistHungTaskWchanMeta()
		}
		return
	}
	if !seenKmsg {
		r.hungTasks.escalated = false
	}
}

func (r *Runner) classifyDStateTasks() (procfs.DStateWchanReport, string, error) {
	pfs := r.procFS()
	pids, err := pfs.PIDs()
	if err != nil {
		return procfs.DStateWchanReport{}, procfs.WchanClassKernelOther, err
	}
	sort.Ints(pids)
	rep := pfs.ClassifyDStateWchan(pids)
	wchanClass := rep.DominantClass
	if wchanClass == "" {
		wchanClass = procfs.WchanClassKernelOther
	}
	return rep, wchanClass, nil
}

func (r *Runner) persistHungTaskWchanMeta() (procfs.DStateWchanReport, string, error) {
	rep, wchanClass, err := r.classifyDStateTasks()
	if r.deps.Store != nil && r.deps.Store.Exists(latchdefs.LatchDStateStorm) {
		if len(rep.Tasks) > 0 || r.deps.Store.LatchMeta(latchdefs.LatchDStateStorm) == "" {
			r.deps.Store.SetLatchMeta(latchdefs.LatchDStateStorm, "wchan_class="+wchanClass)
		}
	}
	return rep, wchanClass, err
}

func (r *Runner) captureAndEscalateHungTasks(ctx context.Context, kmsgEvidence string) {
	rep, wchanClass, pidErr := r.persistHungTaskWchanMeta()
	if r.deps.Escalate == nil || !r.deps.Escalate.Enabled() {
		return
	}
	pfs := r.procFS()
	now := time.Now()
	if r.deps.Clock != nil {
		now = r.deps.Clock.Now()
	}
	bundle := escalate.CaptureForensics(ctx, "KernelHungTasks", r.deps.NodeName, r.deps.NodeName, now,
		func(_ context.Context, fb *httpx.ForensicBundle) {
			if kmsgEvidence != "" {
				fb.AddSnippet("kmsg", escalate.RedactMultiline(logx.TruncateUTF8(kmsgEvidence, 1024)))
			}
			if pidErr != nil {
				fb.AddSnippet("proc-error", escalate.RedactMultiline(pidErr.Error()))
				return
			}
			limit := len(rep.Tasks)
			if limit > hungTaskMaxPIDs {
				limit = hungTaskMaxPIDs
			}
			for i := 0; i < limit; i++ {
				task := rep.Tasks[i]
				stack := pfs.ReadStack(task.PID, hungTaskStackMaxBytes)
				if stack == "" {
					stack = "<unavailable>"
				}
				snippet := fmt.Sprintf("pid=%d comm=%s wchan=%s wchan_class=%s\nstack:\n%s",
					task.PID, task.Comm, task.Wchan, task.Class, stack)
				fb.AddSnippet(fmt.Sprintf("pid-%d-%s", task.PID, task.Comm), escalate.RedactMultiline(snippet))
			}
		})
	evidence := fmt.Sprintf("wchan_class=%s d_state_count=%d", wchanClass, len(rep.Tasks))
	if kmsgEvidence != "" {
		evidence = fmt.Sprintf("%s kmsg=%s", evidence, logx.TruncateUTF8(escalate.Redact(kmsgEvidence), 160))
	}
	r.deps.Escalate.ReportLatchWithForensics(
		"hostmetrics",
		"KernelHungTasks",
		r.deps.NodeName,
		evidence,
		"Inspect D-state task wchans and kernel stacks; correlate wchan_class (remote_storage vs local_block) before node remediation.",
		bundle,
	)
}
