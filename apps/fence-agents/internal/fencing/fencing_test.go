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
	insecureSpec := testSpec(&fakeSession{state: PowerOn})
	insecureSpec.Params = append(insecureSpec.Params, ParamSpec{
		Name: "insecure", LongOpt: "insecure", Default: "false", ContentType: "boolean",
	})

	// --insecure must be rejected on specs that do not declare it.
	if _, err := ParseArgs(spec, []string{"--insecure=true", "--plug", "n1"}, nil); err == nil || !strings.Contains(err.Error(), "unknown option") {
		t.Fatalf("expected unknown option for --insecure on spec without insecure param, got %v", err)
	}

	for _, val := range []string{"false", "0", "no", "true", "1"} {
		opts, err := ParseArgs(insecureSpec, []string{"--insecure", val, "--plug", "n1"}, nil)
		if err != nil {
			t.Fatalf("--insecure %s failed: %v", val, err)
		}
		if opts.Values["insecure"] != val || opts.Plug != "n1" {
			t.Fatalf("--insecure %s parsed (%q, plug=%q)", val, opts.Values["insecure"], opts.Plug)
		}
	}

	opts, err := ParseArgs(insecureSpec, []string{"--insecure", "-o=off", "-n=node=1"}, nil)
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

type idempotentRejectSession struct {
	state      PowerState
	rejectSame bool
	setErr     error
	setCalls   []string
	flipOnOn   bool
}

func (s *idempotentRejectSession) GetPowerStatus(_ context.Context, _ string) (PowerState, error) {
	return s.state, nil
}

func (s *idempotentRejectSession) SetPowerStatus(_ context.Context, _ string, action string) error {
	s.setCalls = append(s.setCalls, action)
	if s.setErr != nil {
		return s.setErr
	}
	if s.rejectSame {
		if action == "off" && s.state == PowerOff {
			return errors.New("HTTP 409: instance already stopped")
		}
		if action == "on" && s.state == PowerOn {
			return errors.New("HTTP 409: instance already running")
		}
	}
	if action == "off" {
		s.state = PowerOff
	} else if action == "on" && (s.flipOnOn || !s.rejectSame) {
		s.state = PowerOn
	}
	return nil
}

func (s *idempotentRejectSession) List(_ context.Context) ([]Outlet, error) {
	return nil, nil
}

func (s *idempotentRejectSession) Close() error { return nil }

type deadlineCaptureSession struct {
	connectHasDeadline bool
	listHasDeadline    bool
	statusHasDeadline  bool
	setHasDeadline     bool
}

func (s *deadlineCaptureSession) GetPowerStatus(ctx context.Context, _ string) (PowerState, error) {
	_, s.statusHasDeadline = ctx.Deadline()
	return PowerOff, nil
}

func (s *deadlineCaptureSession) SetPowerStatus(ctx context.Context, _ string, _ string) error {
	_, s.setHasDeadline = ctx.Deadline()
	return nil
}

func (s *deadlineCaptureSession) List(ctx context.Context) ([]Outlet, error) {
	_, s.listHasDeadline = ctx.Deadline()
	return []Outlet{{ID: "1", Alias: "n1", Status: PowerOn}}, nil
}

func (s *deadlineCaptureSession) Close() error { return nil }

func TestRegressionFA2FA3FA4FA5(t *testing.T) {
	t.Run("FA-2_idempotent_off_on_reboot_and_fail_on_wrong_state", func(t *testing.T) {
		// off on already-stopped target succeeds idempotently.
		offSess := &idempotentRejectSession{state: PowerOff, rejectSame: true}
		var out, errBuf bytes.Buffer
		if code := Run(t.Context(), testSpec(offSess), []string{"--api-key=k", "--plug=n1", "-o", "off", "--power-wait=0"}, "v1.0.0", nil, &out, &errBuf); code != ExitOK {
			t.Fatalf("idempotent off failed: code=%d err=%s", code, errBuf.String())
		}

		// on on already-running target succeeds idempotently.
		onSess := &idempotentRejectSession{state: PowerOn, rejectSame: true}
		out.Reset()
		errBuf.Reset()
		if code := Run(t.Context(), testSpec(onSess), []string{"--api-key=k", "--plug=n1", "-o", "on", "--power-wait=0"}, "v1.0.0", nil, &out, &errBuf); code != ExitOK {
			t.Fatalf("idempotent on failed: code=%d err=%s", code, errBuf.String())
		}

		// reboot starting from already-stopped tolerates 409 on off phase and powers on.
		rebootSess := &idempotentRejectSession{state: PowerOff, rejectSame: true, flipOnOn: true}
		out.Reset()
		errBuf.Reset()
		if code := Run(t.Context(), testSpec(rebootSess), []string{"--api-key=k", "--plug=n1", "-o", "reboot", "--power-wait=0"}, "v1.0.0", nil, &out, &errBuf); code != ExitOK || rebootSess.state != PowerOn {
			t.Fatalf("idempotent reboot failed: code=%d state=%q err=%s", code, rebootSess.state, errBuf.String())
		}

		// SetPowerStatus error when still in opposite state must fail closed.
		failSess := &idempotentRejectSession{state: PowerOn, setErr: errors.New("HTTP 409: conflict")}
		out.Reset()
		errBuf.Reset()
		if code := Run(t.Context(), testSpec(failSess), []string{"--api-key=k", "--plug=n1", "-o", "off", "--power-wait=0"}, "v1.0.0", nil, &out, &errBuf); code != ExitError {
			t.Fatalf("expected ExitError when off fails and target is still PowerOn, got %d", code)
		}

		// WithCallerIdempotencyCheck context helper marks SetPowerStatus ctx (not GetPowerStatus ctx).
		if CallerChecksIdempotency(t.Context()) {
			t.Fatal("expected plain context to have CallerChecksIdempotency=false")
		}
		if !CallerChecksIdempotency(WithCallerIdempotencyCheck(t.Context())) {
			t.Fatal("expected WithCallerIdempotencyCheck context to return true")
		}
	})

	t.Run("FA-3_shell_timeout_bounds_non_poll_ops", func(t *testing.T) {
		capSess := &deadlineCaptureSession{}
		spec := AgentSpec{
			Name:   "fence_test",
			Params: []ParamSpec{{Name: "api_key", LongOpt: "api-key", Required: true}},
			Connect: func(ctx context.Context, _ map[string]string) (Session, error) {
				_, capSess.connectHasDeadline = ctx.Deadline()
				return capSess, nil
			},
		}
		var out, errBuf bytes.Buffer
		if code := Run(t.Context(), spec, []string{"--api-key=k", "-o", "list", "--shell-timeout=3"}, "v1.0.0", nil, &out, &errBuf); code != ExitOK {
			t.Fatalf("list failed: code=%d err=%s", code, errBuf.String())
		}
		if code := Run(t.Context(), spec, []string{"--api-key=k", "--plug=1", "-o", "off", "--power-wait=0", "--shell-timeout=3"}, "v1.0.0", nil, &out, &errBuf); code != ExitOK {
			t.Fatalf("off failed: code=%d err=%s", code, errBuf.String())
		}
		if !capSess.connectHasDeadline || !capSess.listHasDeadline || !capSess.statusHasDeadline || !capSess.setHasDeadline {
			t.Fatalf("missing ShellTimeout deadline: %+v", capSess)
		}
	})

	t.Run("FA-4_power_timeout_zero_fails_closed_on_wrong_state", func(t *testing.T) {
		// Use sequenceStatusSession so SetPowerStatus doesn't overwrite state to PowerOff.
		wrongSess := &sequenceStatusSession{
			fakeSession: fakeSession{state: PowerOn},
			states:      []PowerState{PowerOn},
		}
		var out, errBuf bytes.Buffer
		code := Run(t.Context(), testSpec(wrongSess), []string{
			"--api-key=k", "--plug=n1", "-o", "off",
			"--power-wait=0", "--power-timeout=0", "--shell-timeout=2",
		}, "v1.0.0", nil, &out, &errBuf)
		if code != ExitError || wrongSess.statusCalls != 1 || !strings.Contains(errBuf.String(), "last=on") {
			t.Fatalf("FA-4 power-timeout=0 wrong state: code=%d calls=%d err=%q", code, wrongSess.statusCalls, errBuf.String())
		}
	})

	t.Run("FA-5_open_stdin_pipe_does_not_block_help_version_or_metadata", func(t *testing.T) {
		spec := testSpec(&fakeSession{state: PowerOn})
		for _, tc := range []struct {
			name string
			args []string
		}{
			{"help", []string{"--help"}},
			{"version", []string{"--version"}},
			{"metadata_short", []string{"-o", "metadata"}},
			{"metadata_long", []string{"--action=metadata"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				pr, pw := io.Pipe()
				t.Cleanup(func() {
					_ = pw.Close()
					_ = pr.Close()
				})
				done := make(chan int, 1)
				var out, errBuf bytes.Buffer
				go func() {
					done <- Run(t.Context(), spec, tc.args, "v1.2.3", pr, &out, &errBuf)
				}()
				select {
				case code := <-done:
					if code != ExitOK {
						t.Fatalf("%s returned code=%d err=%q", tc.name, code, errBuf.String())
					}
				case <-time.After(time.Second):
					t.Fatalf("%s blocked waiting on open stdin pipe", tc.name)
				}
			})
		}
	})
}

type orderedConfirmSession struct {
	events       []string
	statusStates []PowerState
	statusErrs   []error
	statusIdx    int
	setErrs      map[string]error
}

func (s *orderedConfirmSession) GetPowerStatus(_ context.Context, _ string) (PowerState, error) {
	idx := s.statusIdx
	s.statusIdx++
	st := PowerOff
	if len(s.statusStates) > 0 {
		if idx < len(s.statusStates) {
			st = s.statusStates[idx]
		} else {
			st = s.statusStates[len(s.statusStates)-1]
		}
	}
	var err error
	if idx < len(s.statusErrs) {
		err = s.statusErrs[idx]
	}
	s.events = append(s.events, "status:"+string(st))
	return st, err
}

func (s *orderedConfirmSession) SetPowerStatus(_ context.Context, _ string, action string) error {
	s.events = append(s.events, "set:"+action)
	if s.setErrs != nil {
		return s.setErrs[action]
	}
	return nil
}

func (s *orderedConfirmSession) List(_ context.Context) ([]Outlet, error) { return nil, nil }
func (s *orderedConfirmSession) Close() error                             { return nil }

func TestOffConfirmCountAndRebootOffDwellOptionsAndMetadata(t *testing.T) {
	spec := testSpec(&fakeSession{state: PowerOn})

	// Defaults match ClusterLabs parity.
	opts, err := ParseArgs(spec, []string{"--api-key=k", "--plug=n1"}, nil)
	if err != nil {
		t.Fatalf("default ParseArgs failed: %v", err)
	}
	if opts.OffConfirmCount != 1 || opts.RebootOffDwell != 0 {
		t.Fatalf("defaults = (%d, %v), want (1, 0s)", opts.OffConfirmCount, opts.RebootOffDwell)
	}

	// Stdin + CLI override for both options.
	stdin := strings.NewReader("api_key=k\nplug=n1\noff_confirm_count=3\nreboot_off_dwell=10\n")
	opts, err = ParseArgs(spec, []string{"--off-confirm-count=2", "--reboot-off-dwell=5s"}, stdin)
	if err != nil {
		t.Fatalf("ParseArgs stdin/CLI failed: %v", err)
	}
	if opts.OffConfirmCount != 2 || opts.RebootOffDwell != 5*time.Second {
		t.Fatalf("parsed = (%d, %v), want (2, 5s)", opts.OffConfirmCount, opts.RebootOffDwell)
	}

	// Bounds validation rejects negative/invalid values.
	for _, badArgs := range [][]string{
		{"--off-confirm-count=0"},
		{"--off-confirm-count=-1"},
		{"--off-confirm-count=abc"},
		{"--reboot-off-dwell=-1"},
		{"--reboot-off-dwell=-5s"},
		{"--reboot-off-dwell=NaN"},
	} {
		if _, err := ParseArgs(spec, badArgs, nil); err == nil {
			t.Fatalf("expected error for %v", badArgs)
		}
	}

	// Metadata XML exposes both parameters.
	meta := MetadataXML(spec)
	for _, needle := range []string{
		`name="off-confirm-count"`,
		`name="reboot-off-dwell"`,
		`getopt="--off-confirm-count"`,
		`getopt="--reboot-off-dwell"`,
	} {
		if !strings.Contains(meta, needle) {
			t.Fatalf("MetadataXML missing %q:\n%s", needle, meta)
		}
	}
}

func TestOffConfirmCountTwoCatchesTransientOffAndFailsClosed(t *testing.T) {
	t.Run("2nd read PowerOn fails closed", func(t *testing.T) {
		sess := &orderedConfirmSession{statusStates: []PowerState{PowerOff, PowerOn}}
		var sleeps []time.Duration
		var out, errBuf bytes.Buffer
		code := runWithHooks(t.Context(), testSpec(sess), []string{
			"--api-key=k", "--plug=n1", "-o", "off",
			"--power-wait=0", "--off-confirm-count=2",
		}, "v1.0.0", nil, &out, &errBuf, func(_ context.Context, d time.Duration) error {
			sleeps = append(sleeps, d)
			return nil
		}, time.Second)
		if code != ExitError || len(sleeps) != 1 || sleeps[0] != time.Second {
			t.Fatalf("expected ExitError with 1s confirm sleep, got code=%d sleeps=%v err=%q", code, sleeps, errBuf.String())
		}
	})

	t.Run("2nd read PowerUnknown fails closed", func(t *testing.T) {
		sess := &orderedConfirmSession{statusStates: []PowerState{PowerOff, PowerUnknown}}
		var out, errBuf bytes.Buffer
		code := runWithHooks(t.Context(), testSpec(sess), []string{
			"--api-key=k", "--plug=n1", "-o", "off",
			"--power-wait=0", "--off-confirm-count=2",
		}, "v1.0.0", nil, &out, &errBuf, func(context.Context, time.Duration) error { return nil }, time.Second)
		if code != ExitError || !strings.Contains(errBuf.String(), "expected off") {
			t.Fatalf("expected ExitError on PowerUnknown confirm read, got code=%d err=%q", code, errBuf.String())
		}
	})

	t.Run("2nd read persistent 429 API error fails closed", func(t *testing.T) {
		sess := &orderedConfirmSession{
			statusStates: []PowerState{PowerOff, PowerOff, PowerOff},
			statusErrs:   []error{nil, errors.New("HTTP 429 Too Many Requests"), errors.New("HTTP 429 Too Many Requests")},
		}
		var out, errBuf bytes.Buffer
		code := runWithHooks(t.Context(), testSpec(sess), []string{
			"--api-key=k", "--plug=n1", "-o", "off",
			"--power-wait=0", "--off-confirm-count=2",
		}, "v1.0.0", nil, &out, &errBuf, func(context.Context, time.Duration) error { return nil }, time.Second)
		if code != ExitError || !strings.Contains(errBuf.String(), "HTTP 429") {
			t.Fatalf("expected ExitError on persistent 429 confirm read, got code=%d err=%q", code, errBuf.String())
		}
	})

	t.Run("2nd read transient 429 with rem <= confirmInterval surfaces HTTP error immediately", func(t *testing.T) {
		sess := &orderedConfirmSession{
			statusStates: []PowerState{PowerOff, PowerOff, PowerOff},
			statusErrs:   []error{nil, errors.New("HTTP 429 Too Many Requests"), errors.New("HTTP 429 Too Many Requests")},
		}
		var sleeps []time.Duration
		var out, errBuf bytes.Buffer
		// power-timeout=1s < confirmInterval=2s so rem <= confirmInterval on read 2.
		code := runWithHooks(t.Context(), testSpec(sess), []string{
			"--api-key=k", "--plug=n1", "-o", "off",
			"--power-wait=0", "--power-timeout=1", "--off-confirm-count=2",
		}, "v1.0.0", nil, &out, &errBuf, func(_ context.Context, d time.Duration) error {
			sleeps = append(sleeps, d)
			return nil
		}, 2*time.Second)
		if code != ExitError {
			t.Fatalf("expected ExitError, got %d err=%q", code, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "HTTP 429") {
			t.Fatalf("expected upstream HTTP 429 error surfaced, got %q", errBuf.String())
		}
		if strings.Contains(errBuf.String(), "timed out before deadline") {
			t.Fatalf("upstream HTTP 429 masked as timeout: %q", errBuf.String())
		}
		if len(sleeps) != 1 || sess.statusIdx != 2 {
			t.Fatalf("expected no retry sleep when rem <= confirmInterval, got sleeps=%v statusIdx=%d", sleeps, sess.statusIdx)
		}
	})

	t.Run("2 consecutive PowerOff reads succeed", func(t *testing.T) {
		sess := &orderedConfirmSession{statusStates: []PowerState{PowerOff, PowerOff}}
		var sleeps []time.Duration
		var out, errBuf bytes.Buffer
		code := runWithHooks(t.Context(), testSpec(sess), []string{
			"--api-key=k", "--plug=n1", "-o", "off",
			"--power-wait=0", "--off-confirm-count=2",
		}, "v1.0.0", nil, &out, &errBuf, func(_ context.Context, d time.Duration) error {
			sleeps = append(sleeps, d)
			return nil
		}, time.Second)
		if code != ExitOK || len(sleeps) != 1 || sess.statusIdx != 2 {
			t.Fatalf("expected ExitOK with 2 status reads, got code=%d idx=%d sleeps=%v err=%q", code, sess.statusIdx, sleeps, errBuf.String())
		}
	})
}

func TestRebootOffConfirmAndDwellOrderingAndCancel(t *testing.T) {
	t.Run("reboot enforces 2-read off confirm then off-dwell before on", func(t *testing.T) {
		sess := &orderedConfirmSession{
			statusStates: []PowerState{PowerOff, PowerOff, PowerOn},
		}
		var sleeps []time.Duration
		var out, errBuf bytes.Buffer
		code := runWithHooks(t.Context(), testSpec(sess), []string{
			"--api-key=k", "--plug=n1", "-o", "reboot",
			"--power-wait=0", "--off-confirm-count=2", "--reboot-off-dwell=7",
		}, "v1.0.0", nil, &out, &errBuf, func(_ context.Context, d time.Duration) error {
			sess.events = append(sess.events, "sleep:"+d.String())
			sleeps = append(sleeps, d)
			return nil
		}, time.Second)
		if code != ExitOK {
			t.Fatalf("reboot failed: code=%d err=%q", code, errBuf.String())
		}
		wantEvents := "set:off,status:off,sleep:1s,status:off,sleep:7s,set:on,status:on"
		if got := strings.Join(sess.events, ","); got != wantEvents {
			t.Fatalf("events = %q, want %q", got, wantEvents)
		}
		if len(sleeps) != 2 || sleeps[0] != time.Second || sleeps[1] != 7*time.Second {
			t.Fatalf("sleeps = %v, want [1s 7s]", sleeps)
		}
	})

	t.Run("reboot aborted on failed 2nd confirm read never issues on", func(t *testing.T) {
		sess := &orderedConfirmSession{
			statusStates: []PowerState{PowerOff, PowerOn},
		}
		var out, errBuf bytes.Buffer
		code := runWithHooks(t.Context(), testSpec(sess), []string{
			"--api-key=k", "--plug=n1", "-o", "reboot",
			"--power-wait=0", "--off-confirm-count=2", "--reboot-off-dwell=5",
		}, "v1.0.0", nil, &out, &errBuf, func(context.Context, time.Duration) error { return nil }, time.Second)
		if code != ExitError {
			t.Fatalf("expected ExitError, got %d", code)
		}
		if strings.Contains(strings.Join(sess.events, ","), "set:on") {
			t.Fatalf("set:on must NOT be issued after failed off confirm: %v", sess.events)
		}
	})

	t.Run("reboot cancelled during off-dwell never issues on", func(t *testing.T) {
		sess := &orderedConfirmSession{
			statusStates: []PowerState{PowerOff, PowerOff, PowerOn},
		}
		ctx, cancel := context.WithCancel(t.Context())
		var out, errBuf bytes.Buffer
		code := runWithHooks(ctx, testSpec(sess), []string{
			"--api-key=k", "--plug=n1", "-o", "reboot",
			"--power-wait=0", "--off-confirm-count=2", "--reboot-off-dwell=5",
		}, "v1.0.0", nil, &out, &errBuf, func(c context.Context, d time.Duration) error {
			if d == 5*time.Second {
				cancel()
				return c.Err()
			}
			return nil
		}, time.Second)
		if code != ExitError {
			t.Fatalf("expected ExitError on ctx cancel during dwell, got %d", code)
		}
		if strings.Contains(strings.Join(sess.events, ","), "set:on") {
			t.Fatalf("set:on must NOT be issued after dwell cancellation: %v", sess.events)
		}
	})
}
