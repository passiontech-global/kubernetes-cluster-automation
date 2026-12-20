package fencing

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

func TestUnknownCLIFlagsFailClosedAndStdinPermissive(t *testing.T) {
	spec := testSpec(&fakeSession{state: PowerOn})

	for _, badArgs := range [][]string{
		{"--power-timout=60"},
		{"--off-comfirm-count=3"},
		{"--delayy=10"},
		{"--unknown-flag"},
		{"-z", "val"},
		{"-xfoo"},
	} {
		if _, err := ParseArgs(spec, badArgs, nil); err == nil || !strings.Contains(err.Error(), "unknown option") {
			t.Fatalf("expected unknown option error for %v, got %v", badArgs, err)
		}
		var out, errBuf bytes.Buffer
		if code := Run(t.Context(), spec, append([]string{"--api-key=k", "-o", "monitor"}, badArgs...), "v1.0.0", nil, &out, &errBuf); code != ExitError {
			t.Fatalf("expected ExitError for %v, got %d (stderr=%q)", badArgs, code, errBuf.String())
		}
	}

	// Stdin stays permissive for ClusterLabs/Pacemaker compatibility.
	var out, errBuf bytes.Buffer
	stdin := strings.NewReader("api_key=k\naction=monitor\nfuture_clusterlabs_param=1\n")
	if code := Run(t.Context(), spec, nil, "v1.0.0", stdin, &out, &errBuf); code != ExitOK {
		t.Fatalf("expected ExitOK for permissive stdin key, got %d (stderr=%q)", code, errBuf.String())
	}
}

func TestValidateAllRunsValidateOptionsAndCAFileClearsDefaultInsecure(t *testing.T) {
	spec := AgentSpec{
		Name: "fence_test_ca",
		Params: []ParamSpec{
			{Name: "api_key", LongOpt: "api-key", Required: true},
			{Name: "insecure", LongOpt: "insecure", Default: "true", ContentType: "boolean"},
			{Name: "ca_file", LongOpt: "ca-file"},
		},
		Connect: func(_ context.Context, _ map[string]string) (Session, error) {
			return &fakeSession{state: PowerOn}, nil
		},
		ValidateOptions: func(opts map[string]string) error {
			if opts["ca-file"] == "bad" {
				return errors.New("bad ca file")
			}
			return nil
		},
	}

	// validate-all fails when ValidateOptions returns error.
	var out, errBuf bytes.Buffer
	if code := Run(t.Context(), spec, []string{"--api-key=k", "--ca-file=bad", "-o", "validate-all"}, "v1.0.0", nil, &out, &errBuf); code != ExitError {
		t.Fatalf("expected ExitError from validate-all, got %d", code)
	}

	// --ca-file without explicit --insecure clears default "true".
	opts, err := ParseArgs(spec, []string{"--api-key=k", "--ca-file=/tmp/ca.pem"}, nil)
	if err != nil {
		t.Fatalf("ParseArgs with --ca-file: %v", err)
	}
	if opts.Values["insecure"] != "" {
		t.Fatalf("expected insecure cleared when --ca-file set without explicit --insecure, got %q", opts.Values["insecure"])
	}

	// Explicit --insecure=true is preserved even with --ca-file.
	opts, err = ParseArgs(spec, []string{"--api-key=k", "--ca-file=/tmp/ca.pem", "--insecure=true"}, nil)
	if err != nil {
		t.Fatalf("ParseArgs with --ca-file and --insecure=true: %v", err)
	}
	if opts.Values["insecure"] != "true" {
		t.Fatalf("expected explicit insecure=true preserved, got %q", opts.Values["insecure"])
	}
}
