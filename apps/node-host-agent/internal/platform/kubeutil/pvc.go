package kubeutil

import "regexp"

// PVCNameRe matches OpenEBS localpv-provisioner directory and PV names
// formatted as pvc-<uuid>.
var PVCNameRe = regexp.MustCompile(
	`^pvc-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
