package fencing

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type fakeSession struct {
	state       PowerState
	setActions  []string
	statusCalls int
}

func (f *fakeSession) GetPowerStatus(_ context.Context, _ string) (PowerState, error) {
	f.statusCalls++
	return f.state, nil
}

func (f *fakeSession) SetPowerStatus(_ context.Context, _ string, action string) error {
	f.setActions = append(f.setActions, action)
	if action == "off" {
		f.state = PowerOff
	} else {
		f.state = PowerOn
	}
	return nil
}

func (f *fakeSession) List(_ context.Context) ([]Outlet, error) {
	return []Outlet{{ID: "101", Alias: "node-1", Status: f.state}}, nil
}

func (f *fakeSession) Close() error { return nil }

func testSpec(sess *fakeSession) AgentSpec {
	return AgentSpec{
		Name:      "fence_test",
		ShortDesc: "Test agent",
		LongDesc:  "Test agent long",
		VendorURL: "https://example.com",
		Params: []ParamSpec{
			{Name: "api_key", LongOpt: "api-key", Required: true, ShortDesc: "API key"},
		},
		Connect: func(_ context.Context, _ map[string]string) (Session, error) {
			return sess, nil
		},
	}
}

type deadlineSession struct {
	fakeSession
	sawDeadline bool
}

func (d *deadlineSession) GetPowerStatus(ctx context.Context, _ string) (PowerState, error) {
	d.statusCalls++
	if _, ok := ctx.Deadline(); ok {
		d.sawDeadline = true
	}
	<-ctx.Done()
	return "", ctx.Err()
}

func TestParseStdinAndCLIOverride(t *testing.T) {
	sess := &fakeSession{state: PowerOn}
	spec := testSpec(sess)

	stdin := strings.NewReader("api_key=from-stdin\n--plug=node-1\naction=off\npower_wait=0\n")
	var out, errBuf bytes.Buffer
	code := Run(t.Context(), spec, []string{"--action=status"}, "v1.0.0", stdin, &out, &errBuf)
	if code != ExitOK || !strings.Contains(out.String(), "Status: ON") {
		t.Fatalf("status on = (%d, %q, %q)", code, out.String(), errBuf.String())
	}

	sess.state = PowerOff
	out.Reset()
	code = Run(t.Context(), spec, []string{"--api-key=k", "--plug=n1", "-o", "status"}, "v1.0.0", nil, &out, &errBuf)
	if code != ExitStatusOff || !strings.Contains(out.String(), "Status: OFF") {
		t.Fatalf("status off = (%d, %q)", code, out.String())
	}
}

func TestMetadataListMonitorReboot(t *testing.T) {
	sess := &fakeSession{state: PowerOn}
	spec := testSpec(sess)
	var out, errBuf bytes.Buffer

	if code := Run(t.Context(), spec, []string{"-o", "metadata"}, "v1.0.0", nil, &out, &errBuf); code != ExitOK ||
		!strings.Contains(out.String(), `<resource-agent name="fence_test"`) ||
		!strings.Contains(out.String(), `name="api-key"`) {
		t.Fatalf("metadata failed: code=%d out=%s", code, out.String())
	}

	out.Reset()
	if code := Run(t.Context(), spec, []string{"--api-key=k", "-o", "list"}, "v1.0.0", nil, &out, &errBuf); code != ExitOK ||
		!strings.Contains(out.String(), "101,node-1") {
		t.Fatalf("list failed: code=%d out=%s", code, out.String())
	}

	out.Reset()
	if code := Run(t.Context(), spec, []string{"--api-key=k", "--plug=101", "--power-wait=0", "-o", "reboot"}, "v1.0.0", nil, &out, &errBuf); code != ExitOK ||
		strings.Join(sess.setActions, ",") != "off,on" {
		t.Fatalf("reboot failed: code=%d actions=%v err=%s", code, sess.setActions, errBuf.String())
	}
}

func TestParseArgsInsecureShortFlagsStdinAndDurations(t *testing.T) {
	spec := testSpec(&fakeSession{state: PowerOn})

	for _, val := range []string{"false", "0", "no", "true", "1"} {
		opts, err := ParseArgs(spec, []string{"--insecure", val, "--plug", "n1"}, nil)
		if err != nil {
			t.Fatalf("--insecure %s failed: %v", val, err)
		}
		if opts.Values["insecure"] != val || opts.Plug != "n1" {
			t.Fatalf("--insecure %s parsed (%q, plug=%q)", val, opts.Values["insecure"], opts.Plug)
		}
	}

	opts, err := ParseArgs(spec, []string{"--insecure", "-o=off", "-n=node=1"}, nil)
	if err != nil {
		t.Fatalf("short flags with = failed: %v", err)
	}
	if opts.Values["insecure"] != "true" || opts.Action != "off" || opts.Plug != "node=1" {
		t.Fatalf("unexpected parsed opts: %+v", opts)
	}

	opts, err = ParseArgs(spec, nil, strings.NewReader("verbose=1\nquiet\n"))
	if err != nil {
		t.Fatalf("stdin verbose/quiet failed: %v", err)
	}
	if !opts.Verbose || !opts.Quiet {
		t.Fatalf("expected Verbose=true Quiet=true from stdin, got %+v", opts)
	}

	var out, errBuf bytes.Buffer
	code := Run(t.Context(), testSpec(&fakeSession{state: PowerOn}), []string{"--api-key=k", "--plug=n1"}, "v1.0.0", strings.NewReader("action=status\nquiet=true\n"), &out, &errBuf)
	if code != ExitOK || out.Len() != 0 {
		t.Fatalf("expected ExitOK and empty stdout with stdin quiet=true, got code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	for _, badArgs := range [][]string{
		{"--delay=-5"},
		{"--power-timeout=abc"},
		{"--power-wait=NaN"},
		{"--shell-timeout=Inf"},
	} {
		if _, err := ParseArgs(spec, badArgs, nil); err == nil {
			t.Fatalf("expected error for %v", badArgs)
		}
		out.Reset()
		errBuf.Reset()
		if code := Run(t.Context(), spec, append([]string{"--api-key=k", "-o", "monitor"}, badArgs...), "v1.0.0", nil, &out, &errBuf); code != ExitError {
			t.Fatalf("expected ExitError for %v, got %d", badArgs, code)
		}
	}
}

func TestWaitAndPollBoundsGetPowerStatusWithDeadline(t *testing.T) {
	sess := &deadlineSession{fakeSession: fakeSession{state: PowerOn}}
	spec := AgentSpec{
		Name:    "fence_test",
		Params:  []ParamSpec{{Name: "api_key", LongOpt: "api-key", Required: true}},
		Connect: func(_ context.Context, _ map[string]string) (Session, error) { return sess, nil },
	}
	var out, errBuf bytes.Buffer
	start := time.Now()
	code := Run(t.Context(), spec, []string{"--api-key=k", "--plug=1", "-o", "off", "--power-wait=0", "--power-timeout=0.05"}, "v1.0.0", nil, &out, &errBuf)
	elapsed := time.Since(start)
	if code != ExitError {
		t.Fatalf("expected ExitError, got %d (err=%s)", code, errBuf.String())
	}
	if !sess.sawDeadline {
		t.Fatal("expected GetPowerStatus ctx to carry deadline")
	}
	if !strings.Contains(errBuf.String(), context.DeadlineExceeded.Error()) && !errors.Is(nil, context.DeadlineExceeded) {
		t.Fatalf("expected deadline exceeded in stderr, got %q", errBuf.String())
	}
	if elapsed > 2*time.Second {
		t.Fatalf("waitAndPoll took too long: %v", elapsed)
	}
}
