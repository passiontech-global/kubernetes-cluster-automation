// kubelet_forensics.go — P03 best-effort pre-restart forensic capture for
// containerd/k0sworker restarts (SIGUSR1 goroutine dump path + bounded last-30-line
// dmesg tail shipped in httpx.ForensicBundle on escalation).
package kubelet

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/escalate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const preRestartDmesgTailLines = 30

// captureAndEscalatePreRestart captures best-effort pre-restart forensics
// (SIGUSR1 to containerd recording its stack dump path + bounded last-30-line
// dmesg tail) under a hard 2s timeout and attaches them to any enabled
// /webhook/selfheal escalation. Never blocks an authorized emergency restart.
func captureAndEscalatePreRestart(ctx context.Context, d *wdeps.Deps, check, detail string) {
	if d == nil {
		return
	}
	now := d.Cfg.Seams.Host.Clock.Now()
	bundle := escalate.CaptureForensics(ctx, "pre_restart", d.Cfg.NodeName, d.Cfg.NodeName, now,
		func(cctx context.Context, b *httpx.ForensicBundle) {
			if check != "" || detail != "" {
				b.AddSnippet("restart_context", fmt.Sprintf("check=%s detail=%s", check, detail))
			}
			if line := signalContainerdSIGUSR1(d); line != "" {
				b.AddSnippet("containerd_sigusr1", line)
			}
			if tail := captureDmesgTail(cctx, d, preRestartDmesgTailLines); tail != "" {
				b.AddSnippet("dmesg_tail", tail)
			}
		})
	if d.Cfg.Escalate != nil && d.Cfg.Escalate.Enabled() {
		reason := "K0sworkerRestart"
		if check != "" {
			reason = "K0sworkerRestart:" + check
		}
		summary := detail
		if summary == "" {
			summary = "k0sworker pre-restart forensic capture"
		}
		d.Cfg.Escalate.ReportLatchWithForensics(
			"workerhygiene",
			reason,
			d.Cfg.NodeName,
			summary,
			"Inspect containerd SIGUSR1 goroutine dump path and dmesg tail before clearing k0sworker stall.",
			bundle,
		)
	}
}

// signalContainerdSIGUSR1 finds the containerd process, sends SIGUSR1 (verified
// against PID-reuse TOCTOU via /proc/<pid>/stat), and returns a summary
// recording the dump path (/tmp/containerd.<pid>.stacks.log).
func signalContainerdSIGUSR1(d *wdeps.Deps) string {
	pid := findContainerdPID(d)
	if pid <= 0 {
		return "containerd pid not found in procfs"
	}
	comm, startTime, ok := d.Proc.Identity(pid)
	if !ok {
		return fmt.Sprintf("pid=%d status=stat_unreadable", pid)
	}
	if comm != "containerd" {
		return fmt.Sprintf("pid=%d status=comm_mismatch (%s)", pid, comm)
	}
	dumpPath := fmt.Sprintf("/tmp/containerd.%d.stacks.log", pid)
	if err := d.KillPIDVerified(pid, syscall.SIGUSR1, "containerd", startTime); err != nil {
		return fmt.Sprintf("pid=%d signal=SIGUSR1 dump_path=%s error=%v", pid, dumpPath, err)
	}
	status := "sent"
	hostDumpPath := dumpPath
	if d.Cfg.HostRoot != "" && d.Cfg.HostRoot != "/" {
		hostDumpPath = filepath.Join(d.Cfg.HostRoot, strings.TrimPrefix(dumpPath, "/"))
	}
	if fi, err := os.Stat(hostDumpPath); err == nil {
		status = fmt.Sprintf("sent dump_bytes=%d", fi.Size())
	}
	return fmt.Sprintf("pid=%d signal=SIGUSR1 dump_path=%s status=%s", pid, dumpPath, status)
}

func findContainerdPID(d *wdeps.Deps) int {
	pids, err := d.Proc.PIDs()
	if err != nil {
		return 0
	}
	slices.Sort(pids)
	fallback := 0
	for _, pid := range pids {
		st, ok := d.Proc.Stat(pid)
		if !ok || !st.HasComm || st.Comm != "containerd" {
			continue
		}
		ruid, euid, uerr := d.Proc.StatusUIDs(pid)
		if uerr != nil || ruid != 0 || euid != 0 {
			continue
		}
		cg, cerr := os.ReadFile(d.Proc.File(pid, "cgroup"))
		if cerr != nil {
			continue
		}
		cgStr := string(cg)
		if strings.Contains(cgStr, "kubepods") {
			continue
		}
		if strings.Contains(cgStr, "k0sworker.service") || strings.Contains(cgStr, "containerd.service") {
			return pid
		}
		if fallback == 0 {
			fallback = pid
		}
	}
	return fallback
}

func captureDmesgTail(ctx context.Context, d *wdeps.Deps, maxLines int) string {
	if d.Cfg.Seams.Host.HostExecFn == nil {
		return ""
	}
	out, err := d.Cfg.Seams.Host.HostExecFn(ctx, escalate.DefaultCaptureTimeout, "dmesg", "-T")
	if err != nil && ctx.Err() == nil {
		out, err = d.Cfg.Seams.Host.HostExecFn(ctx, escalate.DefaultCaptureTimeout, "dmesg")
	}
	if err != nil || strings.TrimSpace(out) == "" {
		return ""
	}
	return tailNonEmptyLines(out, maxLines)
}

func tailNonEmptyLines(s string, maxLines int) string {
	if maxLines <= 0 {
		return ""
	}
	var lines []string
	for ln := range strings.SplitSeq(s, "\n") {
		ln = strings.TrimRight(ln, "\r")
		if strings.TrimSpace(ln) == "" {
			continue
		}
		lines = append(lines, ln)
	}
	if len(lines) == 0 {
		return ""
	}
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	return strings.Join(lines, "\n")
}
