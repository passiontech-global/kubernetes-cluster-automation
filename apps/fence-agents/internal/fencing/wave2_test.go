package fencing

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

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
				{err: errors.New("HTTP 429")},
				{state: PowerOff},
			},
			wantCode: ExitOK,
		},
		{
			name: "single 503 retried and succeeds",
			results: []statusResult{
				{state: PowerOff},
				{err: errors.New("HTTP 503: service unavailable")},
				{state: PowerOff},
			},
			wantCode: ExitOK,
		},
		{
			name: "two consecutive 502 fail",
			results: []statusResult{
				{state: PowerOff},
				{err: errors.New("HTTP 502")},
				{err: errors.New("HTTP 502")},
			},
			wantCode: ExitError,
		},
		{
			name: "non-transient 401 fails immediately without retry",
			results: []statusResult{
				{state: PowerOff},
				{err: errors.New("HTTP 401")},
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
