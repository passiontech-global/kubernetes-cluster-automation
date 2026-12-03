package fencing

import (
	"bytes"
	"context"
	"strings"
	"testing"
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
