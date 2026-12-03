// Package releaseglob guards release-fence-agents.yml and Dockerfile hostkit COPY lines.
package releaseglob

import (
	"testing"

	hkreleaseglob "github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/releaseglob"
)

func TestReleaseWorkflowGlobsMatchCmdDeps(t *testing.T) {
	hkreleaseglob.CheckReleaseWorkflowGlobs(t, "fence-agents")
}

func TestDockerfileHostkitCopiesMatchCmdDeps(t *testing.T) {
	hkreleaseglob.CheckDockerfileHostkitCopies(t, "fence-agents")
}
