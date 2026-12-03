// cmd.go — thin CLI wrapper for `concourse-worker-init` and
// `concourse-runc-wrapper`, delegating orchestration to internal/domain/concourse.
package concourseinit

import (
	"context"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/concourse"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/ops/opsx"
)

// Cmd is the `concourse-worker-init` subcommand entrypoint: flag parsing +
// dispatch, returning the process exit code (0 clean, 1 runtime failure,
// 2 usage error).
func Cmd(ctx context.Context, args []string) int {
	fs := opsx.FlagSet("concourse-worker-init")
	workDir := fs.String("work-dir", "",
		"concourse work dir to soft-reset (default "+concourse.DefaultWorkDir+")")
	runcDir := fs.String("runc-dir", "",
		"emptyDir shared with the worker holding runc + runc.real (default "+
			concourse.DefaultRuncDir+")")
	runcSource := fs.String("runc-source", "",
		"the image's real runc, copied to <runc-dir>/runc.real (default "+
			concourse.DefaultRuncSource+")")
	wrapperSource := fs.String("wrapper-source", "",
		"binary installed as <runc-dir>/runc — the multi-call agent "+
			"(default: os.Executable)")
	if code, ok := opsx.Parse(fs, args); !ok {
		return code
	}
	return opsx.Run("concourse-worker-init", func() error {
		return concourse.WorkerInit(ctx, concourse.Config{
			WorkDir:       *workDir,
			RuncDir:       *runcDir,
			RuncSource:    *runcSource,
			WrapperSource: *wrapperSource,
		})
	})
}

// RunRuncWrapper delegates the multi-call `concourse-runc-wrapper`
// entrypoint to domain/concourse.
func RunRuncWrapper(argv, env []string) int {
	return concourse.RunRuncWrapper(argv, env)
}
