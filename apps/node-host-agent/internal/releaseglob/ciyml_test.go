// ciyml_test.go — guards ci.yml's docker-detect consumers() mapping for
// node-host-agent against release-node-host-agent.yml (which
// TestReleaseWorkflowGlobsMatchCmdDeps pins to GOWORK=off go list -deps)
// and verifies mise.toml consumers without duplicating repo-wide go list calls.
package releaseglob

import (
	"testing"

	hkreleaseglob "github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/releaseglob"
)

const thisApp = "node-host-agent"

func TestDockerDetectMappingMatchesDeps(t *testing.T) {
	hkreleaseglob.CheckAppDockerDetectAgainstWorkflow(t, thisApp)
}

func TestMiseTomlConsumers(t *testing.T) {
	hkreleaseglob.CheckMiseTomlConsumers(t)
}
