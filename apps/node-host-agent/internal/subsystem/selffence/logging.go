// logging.go — shared subsystem logger for selffence.
package selffence

import (
	"log/slog"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/logx"
)

func logger() *slog.Logger { return logx.For("selffence") }
