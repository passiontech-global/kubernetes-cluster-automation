// Package nebulasign owns the `nebula-sign` subcommand's flag layer,
// delegating PKI signing and SSH host.pub fetch to internal/domain/nebulapki.
//
// cmd/agent wires this as the `nebula-sign` subcommand via Cmd.
package nebulasign

import (
	"context"
	"fmt"
	"os"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/nebulapki"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/ops/opsx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

// Cmd is the `nebula-sign` subcommand entrypoint: flag parsing +
// dispatch, returning the process exit code (0 clean, 1 runtime
// failure, 2 usage error — same contract as the other ops subcommands).
func Cmd(ctx context.Context, args []string) int {
	fs := opsx.FlagSet("nebula-sign")
	varsDir := opsx.VarsDirFlag(fs)
	caDir := fs.String("ca-dir", "",
		"directory holding ca.crt + ca.key (required — backup/nebula-ca)")
	only := fs.String("node", "",
		"sign only this registry node (interdc_nodes.yaml key)")
	duration := fs.String("duration", "8760h", "cert validity (1y; CA renews at 10y)")
	sshKey := fs.String("ssh-key",
		envx.String(envnames.EnvConvergeSSHKey, "~/.ssh/id_ed25519"),
		"SSH private key for the host.pub fetch fallback")
	insecure := fs.Bool("insecure-ignore-host-key", false,
		"dial without host-key verification when no known_hosts "+
			"exists next to --ssh-key (known_hosts, when present, "+
			"is always enforced)")
	if code, ok := opsx.Parse(fs, args); !ok {
		return code
	}
	if *caDir == "" {
		fmt.Fprintln(os.Stderr, "nebula-sign: --ca-dir is required")
		fs.Usage()
		return opsx.ExitUsage
	}
	return opsx.Run("nebula-sign", func() error {
		return nebulapki.Sign(ctx, nebulapki.SignConfig{
			VarsDir:               *varsDir,
			CaDir:                 *caDir,
			Node:                  *only,
			Duration:              *duration,
			SSHKey:                *sshKey,
			InsecureIgnoreHostKey: *insecure,
		})
	})
}
