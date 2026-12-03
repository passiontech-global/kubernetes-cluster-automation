// apt.go — dpkg-query missing-package detection and noninteractive
// apt-get install helpers shared across hostconfig converge groups.
package converge

import (
	"context"
	"strings"
)

// DpkgQueryFunc runs `dpkg-query <args...>` and returns its trimmed output.
type DpkgQueryFunc func(ctx context.Context, args ...string) (string, error)

// AptRunFunc runs a slow-egress apt command under the caller's long budget.
type AptRunFunc func(ctx context.Context, name string, args ...string) (string, error)

// DpkgMissing reports which of pkgs are not fully installed
// ("install ok installed") via a single batched dpkg-query invocation.
func DpkgMissing(ctx context.Context, query DpkgQueryFunc, pkgs ...string) []string {
	if len(pkgs) == 0 {
		return nil
	}
	args := append([]string{"-W", "-f=${binary:Package}\t${Status}\n"}, pkgs...)
	out, _ := query(ctx, args...)
	seen := map[string]bool{}
	for ln := range strings.SplitSeq(out, "\n") {
		f := strings.Split(ln, "\t")
		if len(f) != 2 {
			continue
		}
		// binary:Package includes the arch qualifier when multi-arch
		// is active (e.g. "libc6:amd64") — strip it.
		name := f[0]
		if i := strings.IndexByte(name, ':'); i >= 0 {
			name = name[:i]
		}
		seen[name] = strings.Contains(f[1], "install ok installed")
	}
	var missing []string
	for _, p := range pkgs {
		if !seen[p] {
			missing = append(missing, p)
		}
	}
	return missing
}

// AptInstall executes `env DEBIAN_FRONTEND=noninteractive apt-get install -y <targets...>`
// through runLong.
func AptInstall(ctx context.Context, runLong AptRunFunc, targets ...string) error {
	if len(targets) == 0 {
		return nil
	}
	argv := make([]string, 0, 4+len(targets))
	argv = append(argv, "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y")
	argv = append(argv, targets...)
	_, err := runLong(ctx, "env", argv...)
	return err
}

// EnsureAptPackages installs any pkgs not reported as "install ok installed"
// by dpkg-query. Returns installed=true when apt-get install ran and succeeded.
func EnsureAptPackages(ctx context.Context, query DpkgQueryFunc, runLong AptRunFunc, pkgs ...string) (installed bool, err error) {
	missing := DpkgMissing(ctx, query, pkgs...)
	if len(missing) == 0 {
		return false, nil
	}
	if err := AptInstall(ctx, runLong, missing...); err != nil {
		return false, err
	}
	return true, nil
}
