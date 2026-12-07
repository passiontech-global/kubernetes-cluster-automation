// envnames_rebootexec.go — P13 host-side coordinated reboot executor env contract.
package envnames

const (
	// EnvRebootExecEnabled opts into the P13 host-side coordinated reboot
	// executor (default false).
	EnvRebootExecEnabled = "NODE_HOST_AGENT_REBOOT_EXEC_ENABLED"
	// EnvRebootExecAllowCP permits reboot execution on control-plane nodes when
	// set to true (default false — control-plane nodes refuse reboot).
	EnvRebootExecAllowCP = "NODE_HOST_AGENT_REBOOT_EXEC_ALLOW_CP"
	// EnvRebootExecDryRun logs "[dry-run] would execute systemctl reboot"
	// without executing a host reboot (default false).
	EnvRebootExecDryRun = "NODE_HOST_AGENT_REBOOT_EXEC_DRY_RUN"
	// EnvRebootExecInterval sets the polling cadence for rebootexec.
	EnvRebootExecInterval = "NODE_HOST_AGENT_REBOOT_EXEC_INTERVAL"
)
