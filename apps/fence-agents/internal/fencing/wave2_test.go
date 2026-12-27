package fencing

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fenceprobe"
)

type httpStatusError struct {
	code int
	msg  string
}

func (e httpStatusError) Error() string {
	if e.msg != "" {
		return e.msg
	}
	return "HTTP status error"
}

func (e httpStatusError) HTTPStatus() int { return e.code }

type sequenceSession struct {
	fakeSession
	results   []statusResult
	deadlines []time.Duration
}

type statusResult struct {
	state PowerState
	err   error
}

func (s *sequenceSession) GetPowerStatus(ctx context.Context, _ string) (PowerState, error) {
	if dl, ok := ctx.Deadline(); ok {
		s.deadlines = append(s.deadlines, time.Until(dl))
	}
	idx := s.statusCalls
	s.statusCalls++
	if idx < len(s.results) {
		return s.results[idx].state, s.results[idx].err
	}
	return s.state, nil
}

func TestConfirmOffReadsBoundedByPowerTimeout(t *testing.T) {
	sess := &sequenceSession{
		fakeSession: fakeSession{state: PowerOff},
		results: []statusResult{
			{state: PowerOff}, // initial poll succeeds
			{state: PowerOff}, // confirm read 2/3
			{state: PowerOff}, // confirm read 3/3
		},
	}
	spec := testSpec(sess)
	var out, errBuf bytes.Buffer
	code := runWithHooks(
		t.Context(),
		spec,
		[]string{
			"--api-key=k", "--plug=n1", "-o", "off",
			"--power-wait=0", "--power-timeout=1", "--shell-timeout=20",
			"--off-confirm-count=3",
		},
		"v1.0.0",
		nil, &out, &errBuf,
		func(_ context.Context, _ time.Duration) error { return nil },
		10*time.Millisecond,
	)
	if code != ExitOK {
		t.Fatalf("expected ExitOK, got %d (stderr=%q)", code, errBuf.String())
	}
	if len(sess.deadlines) != 3 {
		t.Fatalf("expected 3 deadline observations, got %d", len(sess.deadlines))
	}
	for i, rem := range sess.deadlines {
		if rem > 1500*time.Millisecond {
			t.Fatalf("confirm read %d deadline %v exceeded power-timeout (1s)", i+1, rem)
		}
	}
}

func TestConfirmOffReadsToleratesSingleTransientRetry(t *testing.T) {
	for _, tc := range []struct {
		name     string
		results  []statusResult
		wantCode int
	}{
		{
			name: "single 429 retried and succeeds",
			results: []statusResult{
				{state: PowerOff},
				{err: httpStatusError{code: 429, msg: "HTTP 429"}},
				{state: PowerOff},
			},
			wantCode: ExitOK,
		},
		{
			name: "single 503 retried and succeeds",
			results: []statusResult{
				{state: PowerOff},
				{err: httpStatusError{code: 503, msg: "HTTP 503: service unavailable"}},
				{state: PowerOff},
			},
			wantCode: ExitOK,
		},
		{
			name: "two consecutive 502 fail",
			results: []statusResult{
				{state: PowerOff},
				{err: httpStatusError{code: 502, msg: "HTTP 502"}},
				{err: httpStatusError{code: 502, msg: "HTTP 502"}},
			},
			wantCode: ExitError,
		},
		{
			name: "non-transient 401 fails immediately without retry",
			results: []statusResult{
				{state: PowerOff},
				{err: httpStatusError{code: 401, msg: "HTTP 401"}},
				{state: PowerOff},
			},
			wantCode: ExitError,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sess := &sequenceSession{fakeSession: fakeSession{state: PowerOff}, results: tc.results}
			spec := testSpec(sess)
			var out, errBuf bytes.Buffer
			code := runWithHooks(
				t.Context(),
				spec,
				[]string{
					"--api-key=k", "--plug=n1", "-o", "off",
					"--power-wait=0", "--power-timeout=5", "--shell-timeout=5",
					"--off-confirm-count=2",
				},
				"v1.0.0",
				nil, &out, &errBuf,
				func(_ context.Context, _ time.Duration) error { return nil },
				time.Millisecond,
			)
			if code != tc.wantCode {
				t.Fatalf("got code=%d want=%d (stderr=%q)", code, tc.wantCode, errBuf.String())
			}
			if tc.name == "non-transient 401 fails immediately without retry" && sess.statusCalls != 2 {
				t.Fatalf("expected no retry on 401 (2 calls), got %d", sess.statusCalls)
			}
		})
	}
}

func TestWaitAndPollCapsProbeToShellTimeout(t *testing.T) {
	sess := &sequenceSession{
		fakeSession: fakeSession{state: PowerOff},
		results: []statusResult{
			{state: PowerOff},
		},
	}
	spec := testSpec(sess)
	var out, errBuf bytes.Buffer
	code := runWithHooks(
		t.Context(),
		spec,
		[]string{
			"--api-key=k", "--plug=n1", "-o", "off",
			"--power-wait=0", "--power-timeout=60", "--shell-timeout=2",
		},
		"v1.0.0",
		nil, &out, &errBuf,
		func(_ context.Context, _ time.Duration) error { return nil },
		time.Millisecond,
	)
	if code != ExitOK {
		t.Fatalf("expected ExitOK, got %d (stderr=%q)", code, errBuf.String())
	}
	if len(sess.deadlines) != 1 {
		t.Fatalf("expected 1 probe deadline, got %d", len(sess.deadlines))
	}
	if sess.deadlines[0] > 2500*time.Millisecond {
		t.Fatalf("probe deadline %v was not capped to shell-timeout (2s)", sess.deadlines[0])
	}
}

func TestMetadataExportsDelayVerboseQuietAndValidateAllChecksURLs(t *testing.T) {
	spec := AgentSpec{
		Name: "fence_test_urls",
		Params: []ParamSpec{
			{Name: "api_url", LongOpt: "api-url", Default: "https://api.example.com"},
			{Name: "auth_url", LongOpt: "auth-url", Default: "https://auth.example.com/token"},
			{Name: "api_key", LongOpt: "api-key", Required: true},
		},
		Connect: func(_ context.Context, _ map[string]string) (Session, error) {
			return &fakeSession{state: PowerOn}, nil
		},
	}

	meta := MetadataXML(spec)
	for _, want := range []string{`name="delay"`, `name="verbose"`, `name="quiet"`} {
		if !strings.Contains(meta, want) {
			t.Fatalf("MetadataXML missing %s:\n%s", want, meta)
		}
	}

	var out, errBuf bytes.Buffer
	if code := Run(t.Context(), spec, []string{"--api-key=k", "-o", "validate-all"}, "v1.0.0", nil, &out, &errBuf); code != ExitOK {
		t.Fatalf("expected ExitOK for valid URLs, got %d (stderr=%q)", code, errBuf.String())
	}
	for _, bad := range [][]string{
		{"--api-url=ftp://invalid.example.com"},
		{"--api-url=not-a-url"},
		{"--auth-url=https://auth.example.com/token?leak=1"},
	} {
		errBuf.Reset()
		args := append([]string{"--api-key=k", "-o", "validate-all"}, bad...)
		if code := Run(t.Context(), spec, args, "v1.0.0", nil, &out, &errBuf); code != ExitError {
			t.Fatalf("expected ExitError for %v, got %d (stderr=%q)", bad, code, errBuf.String())
		}
	}
}

func TestIsTransientStatusErrorTypedOnly(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"fenceprobe 429", &fenceprobe.HTTPError{StatusCode: 429}, true},
		{"fenceprobe 500", &fenceprobe.HTTPError{StatusCode: 500}, true},
		{"fenceprobe 502", &fenceprobe.HTTPError{StatusCode: 502}, true},
		{"fenceprobe 503", &fenceprobe.HTTPError{StatusCode: 503}, true},
		{"fenceprobe 504", &fenceprobe.HTTPError{StatusCode: 504}, true},
		{"fenceprobe 401", &fenceprobe.HTTPError{StatusCode: 401}, false},
		{"fenceprobe 403", &fenceprobe.HTTPError{StatusCode: 403}, false},
		{"fenceprobe 404", &fenceprobe.HTTPError{StatusCode: 404}, false},
		{"untyped substring HTTP 500", errors.New("provider echoed HTTP 500 in body"), false},
		{"untyped substring HTTP 429", errors.New("HTTP 429"), false},
		{"custom HTTPStatus 503", httpStatusError{code: 503}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isTransientStatusError(tc.err); got != tc.want {
				t.Fatalf("isTransientStatusError(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestConfirmOffReadsDoesNotMultiplyFenceprobeRetries(t *testing.T) {
	for _, code := range []int{429, 502, 503} {
		sess := &sequenceSession{
			fakeSession: fakeSession{state: PowerOff},
			results: []statusResult{
				{state: PowerOff},
				{err: &fenceprobe.HTTPError{StatusCode: code}},
				{state: PowerOff},
			},
		}
		var out, errBuf bytes.Buffer
		exit := runWithHooks(
			t.Context(),
			testSpec(sess),
			[]string{
				"--api-key=k", "--plug=n1", "-o", "off",
				"--power-wait=0", "--power-timeout=5", "--shell-timeout=5",
				"--off-confirm-count=2",
			},
			"v1.0.0",
			nil, &out, &errBuf,
			func(_ context.Context, _ time.Duration) error { return nil },
			time.Millisecond,
		)
		if exit != ExitError {
			t.Fatalf("code %d: expected ExitError without stacked retry, got %d", code, exit)
		}
		if sess.statusCalls != 2 {
			t.Fatalf("code %d: statusCalls = %d, want 2 (no stacked retry on fenceprobe HTTPError)", code, sess.statusCalls)
		}
	}
}

func TestSetPowerDoesNotSuppressAuthErrors(t *testing.T) {
	for _, authCode := range []int{401, 403} {
		sess := &idempotentRejectSession{
			state:  PowerOff,
			setErr: &fenceprobe.HTTPError{StatusCode: authCode},
		}
		var out, errBuf bytes.Buffer
		code := Run(t.Context(), testSpec(sess), []string{
			"--api-key=k", "--plug=n1", "-o", "off", "--power-wait=0",
		}, "v1.0.0", nil, &out, &errBuf)
		if code != ExitError {
			t.Fatalf("HTTP %d: expected ExitError even when target reads PowerOff, got %d (stderr=%q)", authCode, code, errBuf.String())
		}
	}
}

func TestShellTimeoutRejectsZeroAndNegative(t *testing.T) {
	spec := testSpec(&fakeSession{state: PowerOn})
	for _, arg := range []string{"--shell-timeout=0", "--shell-timeout=-5"} {
		if _, err := ParseArgs(spec, []string{arg}, nil); err == nil {
			t.Fatalf("expected error for %s", arg)
		}
		var out, errBuf bytes.Buffer
		if code := Run(t.Context(), spec, []string{"--api-key=k", "-o", "monitor", arg}, "v1.0.0", nil, &out, &errBuf); code != ExitError {
			t.Fatalf("expected ExitError for %s, got %d", arg, code)
		}
	}
}

func TestCleartextURLWarnings(t *testing.T) {
	spec := AgentSpec{
		Name: "fence_warn_test",
		Params: []ParamSpec{
			{Name: "api_url", LongOpt: "api-url", Required: true},
			{Name: "auth_url", LongOpt: "auth-url"},
		},
		Connect: func(_ context.Context, _ map[string]string) (Session, error) {
			return &fakeSession{state: PowerOn}, nil
		},
	}

	var out, errBuf bytes.Buffer
	// Non-loopback http:// warns in validate-all and monitor (Connect).
	for _, action := range []string{"validate-all", "monitor"} {
		errBuf.Reset()
		code := Run(t.Context(), spec, []string{
			"--api-url=http://bmc.example.com",
			"--auth-url=http://10.0.0.5",
			"-o", action,
		}, "v1.0.0", nil, &out, &errBuf)
		if code != ExitOK {
			t.Fatalf("%s failed: code=%d err=%q", action, code, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "--api-url uses cleartext http://") ||
			!strings.Contains(errBuf.String(), "--auth-url uses cleartext http://") {
			t.Fatalf("%s missing cleartext warnings: %q", action, errBuf.String())
		}
	}

	// Loopback and https:// do NOT warn.
	for _, urls := range [][]string{
		{"--api-url=http://127.0.0.1:8080", "--auth-url=http://localhost:8081"},
		{"--api-url=https://bmc.example.com", "--auth-url=https://auth.example.com"},
	} {
		errBuf.Reset()
		args := append(append([]string{}, urls...), "-o", "validate-all")
		if code := Run(t.Context(), spec, args, "v1.0.0", nil, &out, &errBuf); code != ExitOK {
			t.Fatalf("%v failed: code=%d err=%q", urls, code, errBuf.String())
		}
		if errBuf.Len() != 0 {
			t.Fatalf("%v emitted unexpected warning: %q", urls, errBuf.String())
		}
	}
}
