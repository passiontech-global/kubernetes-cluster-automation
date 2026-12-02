// ciyml_test.go — guards ci.yml's docker-detect consumers(), mise.toml
// consumers, and ko-detect rules for node-automation-controller against
// release-node-automation-controller.yml (pinned by releaseglob_test.go)
// without duplicating repo-wide go list -deps invocations.
package releaseglob

import (
	"testing"

	hkreleaseglob "github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/releaseglob"
)

const thisApp = "node-automation-controller"

func TestDockerDetectMappingMatchesDeps(t *testing.T) {
	hkreleaseglob.CheckAppDockerDetectAgainstWorkflow(t, thisApp)
}

func TestMiseTomlConsumers(t *testing.T) {
	hkreleaseglob.CheckMiseTomlConsumers(t)
}

func TestKoDetectMatchesCmdDeps(t *testing.T) {
	hkreleaseglob.CheckAppKoDetectAgainstWorkflow(t, thisApp)
}
