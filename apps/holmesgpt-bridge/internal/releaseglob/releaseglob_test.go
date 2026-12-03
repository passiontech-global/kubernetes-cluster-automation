// Package releaseglob guards release-holmesgpt-bridge.yml and Dockerfile hostkit COPY lines.
package releaseglob

import (
	"testing"

	hkreleaseglob "github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/releaseglob"
)

func TestReleaseWorkflowGlobsMatchCmdDeps(t *testing.T) {
	hkreleaseglob.CheckReleaseWorkflowGlobs(t, "holmesgpt-bridge")
}

func TestDockerfileHostkitCopiesMatchCmdDeps(t *testing.T) {
	hkreleaseglob.CheckDockerfileHostkitCopies(t, "holmesgpt-bridge")
}
