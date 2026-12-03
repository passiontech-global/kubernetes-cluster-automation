package converge

import (
	"context"
	"errors"
	"slices"
	"testing"
)

func TestDpkgMissingStripsArchAndFiltersInstalled(t *testing.T) {
	query := func(_ context.Context, args ...string) (string, error) {
		return "socat:amd64\tinstall ok installed\ncurl\tdeinstall ok config-files\n", nil
	}
	missing := DpkgMissing(context.Background(), query, "socat", "curl", "nftables")
	if !slices.Equal(missing, []string{"curl", "nftables"}) {
		t.Fatalf("missing = %v, want [curl nftables]", missing)
	}
}

func TestEnsureAptPackagesSkipsWhenAllInstalled(t *testing.T) {
	query := func(_ context.Context, args ...string) (string, error) {
		return "socat\tinstall ok installed\ncurl\tinstall ok installed\n", nil
	}
	ran := false
	runLong := func(context.Context, string, ...string) (string, error) {
		ran = true
		return "", nil
	}
	installed, err := EnsureAptPackages(context.Background(), query, runLong, "socat", "curl")
	if err != nil || installed || ran {
		t.Fatalf("installed=%v err=%v ran=%v, want false/nil/false", installed, err, ran)
	}
}

func TestEnsureAptPackagesInstallsMissingAndSurfacesError(t *testing.T) {
	query := func(_ context.Context, args ...string) (string, error) {
		return "socat\tinstall ok installed\n", nil
	}
	var gotName string
	var gotArgs []string
	runLong := func(_ context.Context, name string, args ...string) (string, error) {
		gotName = name
		gotArgs = args
		return "", nil
	}
	installed, err := EnsureAptPackages(context.Background(), query, runLong, "socat", "curl")
	if err != nil || !installed {
		t.Fatalf("installed=%v err=%v, want true/nil", installed, err)
	}
	if gotName != "env" || !slices.Equal(gotArgs, []string{"DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "curl"}) {
		t.Fatalf("got %s %v", gotName, gotArgs)
	}

	failRun := func(context.Context, string, ...string) (string, error) {
		return "", errors.New("apt boom")
	}
	installed, err = EnsureAptPackages(context.Background(), query, failRun, "curl")
	if err == nil || installed {
		t.Fatalf("installed=%v err=%v, want false/non-nil", installed, err)
	}
}
