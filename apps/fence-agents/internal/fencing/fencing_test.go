package fencing

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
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

func testSpec(sess Session) AgentSpec {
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

type fakeFileInfo struct {
	mode fs.FileMode
}

func (f fakeFileInfo) Name() string       { return "stdin" }
func (f fakeFileInfo) Size() int64        { return 0 }
func (f fakeFileInfo) Mode() fs.FileMode  { return f.mode }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return false }
func (f fakeFileInfo) Sys() any           { return nil }

type statStdin struct {
	io.Reader
	mode fs.FileMode
	err  error
}

func (s statStdin) Stat() (fs.FileInfo, error) {
	if s.err != nil {
		return nil, s.err
	}
	return fakeFileInfo{mode: s.mode}, nil
}

func TestRunSkipsCharDeviceStdinReadsPipeStdin(t *testing.T) {
	sess := &fakeSession{state: PowerOn}
	spec := testSpec(sess)

	// Character device stdin (interactive TTY) must not be read.
	var out, errBuf bytes.Buffer
	ttyStdin := statStdin{
		Reader: strings.NewReader("api_key=from-tty\nplug=node-1\naction=status\n"),
		mode:   fs.ModeCharDevice,
	}
	if code := Run(t.Context(), spec, []string{"-o", "metadata"}, "v1.0.0", ttyStdin, &out, &errBuf); code != ExitOK {
		t.Fatalf("metadata with tty stdin failed: code=%d err=%s", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	// Without CLI --api-key, tty stdin is ignored so validate fails with missing --api-key.
	if code := Run(t.Context(), spec, []string{"-o", "monitor"}, "v1.0.0", ttyStdin, &out, &errBuf); code != ExitError ||
		!strings.Contains(errBuf.String(), "--api-key") {
		t.Fatalf("expected missing --api-key when stdin is char device, got code=%d err=%q", code, errBuf.String())
	}

	// Non-char-device stdin (pipe/file) IS read.
	out.Reset()
	errBuf.Reset()
	pipeStdin := statStdin{
		Reader: strings.NewReader("api_key=from-pipe\nplug=node-1\naction=status\n"),
		mode:   fs.ModeNamedPipe,
	}
	if code := Run(t.Context(), spec, nil, "v1.0.0", pipeStdin, &out, &errBuf); code != ExitOK ||
		!strings.Contains(out.String(), "Status: ON") {
		t.Fatalf("expected pipe stdin to be read, got code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
}

type sequenceStatusSession struct {
	fakeSession
	states      []PowerState
	idx         int
	keepUnknown bool
}

func (s *sequenceStatusSession) SetPowerStatus(_ context.Context, _ string, action string) error {
	s.setActions = append(s.setActions, action)
	return nil
}

func (s *sequenceStatusSession) GetPowerStatus(_ context.Context, _ string) (PowerState, error) {
	s.statusCalls++
	if s.keepUnknown {
		return PowerUnknown, nil
	}
	if s.idx >= len(s.states) {
		return s.states[len(s.states)-1], nil
	}
	st := s.states[s.idx]
	s.idx++
	return st, nil
}

func TestPowerUnknownStatusFailsClosedAndWaitAndPollRetries(t *testing.T) {
	// 1. action=status returning PowerUnknown must fail closed (ExitError), never ExitOK.
	unknownSess := &fakeSession{state: PowerUnknown}
	var out, errBuf bytes.Buffer
	code := Run(t.Context(), testSpec(unknownSess), []string{"--api-key=k", "--plug=n1", "-o", "status"}, "v1.0.0", nil, &out, &errBuf)
	if code != ExitError || out.Len() != 0 {
		t.Fatalf("expected ExitError and empty stdout on PowerUnknown status, got code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// 2. waitAndPoll retries through PowerUnknown and succeeds once PowerOff arrives.
	seqSess := &sequenceStatusSession{
		fakeSession: fakeSession{state: PowerOn},
		states:      []PowerState{PowerUnknown, PowerUnknown, PowerOff},
	}
	out.Reset()
	errBuf.Reset()
	code = Run(t.Context(), testSpec(seqSess), []string{
		"--api-key=k", "--plug=n1", "-o", "off",
		"--power-wait=0", "--power-timeout=3",
	}, "v1.0.0", nil, &out, &errBuf)
	if code != ExitOK || seqSess.statusCalls != 3 {
		t.Fatalf("expected waitAndPoll to retry PowerUnknown until PowerOff, got code=%d calls=%d err=%q", code, seqSess.statusCalls, errBuf.String())
	}

	// 3. waitAndPoll times out fail-closed when state remains PowerUnknown.
	stuckUnknown := &sequenceStatusSession{keepUnknown: true}
	out.Reset()
	errBuf.Reset()
	code = Run(t.Context(), testSpec(stuckUnknown), []string{
		"--api-key=k", "--plug=n1", "-o", "on",
		"--power-wait=0", "--power-timeout=0.05",
	}, "v1.0.0", nil, &out, &errBuf)
	if code != ExitError || !strings.Contains(errBuf.String(), "last=unknown") {
		t.Fatalf("expected ExitError with last=unknown on timeout, got code=%d err=%q", code, errBuf.String())
	}
}

type failingReader struct {
	prefix string
	sent   bool
}

func (r *failingReader) Read(p []byte) (int, error) {
	if !r.sent {
		r.sent = true
		n := copy(p, r.prefix)
		return n, nil
	}
	return 0, context.Canceled
}

type slowThenOffSession struct {
	fakeSession
	delay  time.Duration
	states []PowerState
	calls  int
}

func (s *slowThenOffSession) GetPowerStatus(ctx context.Context, _ string) (PowerState, error) {
	if s.delay > 0 && s.calls == 0 {
		time.Sleep(s.delay)
	}
	idx := s.calls
	if idx >= len(s.states) {
		idx = len(s.states) - 1
	}
	s.calls++
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return s.states[idx], nil
}

func TestRegressionFA1AndFA2(t *testing.T) {
	// FA-1: --power-timeout=0 performs one bounded poll instead of failing immediately.
	zeroTimeoutSess := &fakeSession{state: PowerOff}
	var out, errBuf bytes.Buffer
	code := Run(t.Context(), testSpec(zeroTimeoutSess), []string{
		"--api-key=k", "--plug=n1", "-o", "off",
		"--power-wait=0", "--power-timeout=0", "--shell-timeout=2",
	}, "v1.0.0", nil, &out, &errBuf)
	if code != ExitOK || zeroTimeoutSess.statusCalls != 1 {
		t.Fatalf("FA-1 power-timeout=0 got code=%d calls=%d err=%q", code, zeroTimeoutSess.statusCalls, errBuf.String())
	}

	// FA-1: when first poll leaves <1s (>250ms), waitAndPoll runs one final poll before deadline.
	finalPollSess := &slowThenOffSession{
		fakeSession: fakeSession{state: PowerOn},
		delay:       400 * time.Millisecond,
		states:      []PowerState{PowerOn, PowerOff},
	}
	out.Reset()
	errBuf.Reset()
	code = Run(t.Context(), testSpec(finalPollSess), []string{
		"--api-key=k", "--plug=n1", "-o", "off",
		"--power-wait=0", "--power-timeout=1.1",
	}, "v1.0.0", nil, &out, &errBuf)
	if code != ExitOK || finalPollSess.calls != 2 {
		t.Fatalf("FA-1 final <1s poll got code=%d calls=%d err=%q", code, finalPollSess.calls, errBuf.String())
	}

	// FA-2: ParseStdin propagates scanner errors (e.g. read error or >64KiB line).
	if _, err := ParseStdin(&failingReader{prefix: "api_key=k\n"}); err == nil {
		t.Fatal("FA-2 expected ParseStdin error on failing reader")
	}
	oversize := "api_key=" + strings.Repeat("x", 70*1024) + "\naction=off\n"
	out.Reset()
	errBuf.Reset()
	code = Run(t.Context(), testSpec(&fakeSession{state: PowerOn}), nil, "v1.0.0", strings.NewReader(oversize), &out, &errBuf)
	if code != ExitError {
		t.Fatalf("FA-2 expected ExitError on oversized stdin line, got code=%d", code)
	}
}

type deadlineRecordingSession struct {
	fakeSession
	states      []PowerState
	pollMargins []time.Duration
}

func (s *deadlineRecordingSession) GetPowerStatus(ctx context.Context, _ string) (PowerState, error) {
	if dl, ok := ctx.Deadline(); ok {
		s.pollMargins = append(s.pollMargins, time.Until(dl))
	}
	idx := len(s.pollMargins) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(s.states) {
		idx = len(s.states) - 1
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return s.states[idx], nil
}

func TestWaitAndPollReservesPollGraceWhenRemainingInOneToOnePointTwoFiveSeconds(t *testing.T) {
	// BUG-FA-1: with --power-timeout=1.1, first poll leaves ~1.1s remaining (in (1s, 1.25s]).
	// waitAndPoll must sleep rem-pollGrace (~0.85s), NOT a full 1s, leaving ~250ms for final poll.
	sess := &deadlineRecordingSession{
		fakeSession: fakeSession{state: PowerOn},
		states:      []PowerState{PowerOn, PowerOff},
	}
	var out, errBuf bytes.Buffer
	code := Run(t.Context(), testSpec(sess), []string{
		"--api-key=k", "--plug=n1", "-o", "off",
		"--power-wait=0", "--power-timeout=1.1",
	}, "v1.0.0", nil, &out, &errBuf)
	if code != ExitOK || len(sess.pollMargins) != 2 {
		t.Fatalf("got code=%d polls=%d margins=%v err=%q", code, len(sess.pollMargins), sess.pollMargins, errBuf.String())
	}
	if sess.pollMargins[1] < 150*time.Millisecond {
		t.Fatalf("2nd poll margin = %v, want >= 150ms (pollGrace=250ms not reserved)", sess.pollMargins[1])
	}
}
