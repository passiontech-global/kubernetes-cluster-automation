// client_test.go — unit tests for the shared HAProxy admin-socket client.
package haproxy

import (
	"context"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseShowStatAndDiscover(t *testing.T) {
	csv := "#pxname,svname,status,addr\n" +
		"api_local_back,FRONTEND,OPEN,\n" +
		"api_local_back,api_ctrl_1,UP,10.0.0.1:6443\n" +
		"api_local_back,api_ctrl_2,MAINT,10.0.0.2:6443\n" +
		"api_local_back,BACKEND,UP,\n" +
		"other_back,other1,UP,10.0.0.3:6443\n"

	c := Client{
		DialSocket: func(_ context.Context, _ string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			go func() {
				defer func() { _ = c2.Close() }()
				buf := make([]byte, 128)
				_, _ = c2.Read(buf)
				_, _ = io.WriteString(c2, csv)
			}()
			return c1, nil
		},
		Timeout: time.Second,
	}
	rows, err := c.Discover(context.Background(), "api_local_back", nil, false)
	if err != nil {
		t.Fatalf("Discover err=%v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("rows=%+v want 2", rows)
	}
	if rows[0].Name != "api_ctrl_1" || rows[0].Status != "UP" || rows[0].Addr != "10.0.0.1:6443" {
		t.Fatalf("row[0]=%+v", rows[0])
	}
	if rows[1].Name != "api_ctrl_2" || rows[1].Status != "MAINT" {
		t.Fatalf("row[1]=%+v", rows[1])
	}
}

func TestServerActionDisablesAndShutsDownAllLanes(t *testing.T) {
	var mu sync.Mutex
	var cmds []string
	c := Client{
		DialSocket: func(_ context.Context, _ string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			go func() {
				defer func() { _ = c2.Close() }()
				buf := make([]byte, 256)
				n, _ := c2.Read(buf)
				cmd := strings.TrimSpace(string(buf[:n]))
				mu.Lock()
				cmds = append(cmds, cmd)
				mu.Unlock()
				if strings.Contains(cmd, "k0sjoin_local_back") {
					_, _ = io.WriteString(c2, "No such server\n")
				}
			}()
			return c1, nil
		},
		Timeout: time.Second,
	}
	if err := c.ServerAction(context.Background(),
		"api_local_back",
		[]string{"konnectivity_local_back", "k0sjoin_local_back"},
		"disable", "api_ctrl_1", false); err != nil {
		t.Fatalf("ServerAction err=%v", err)
	}
	want := []string{
		"disable server api_local_back/api_ctrl_1",
		"shutdown sessions server api_local_back/api_ctrl_1",
		"disable server konnectivity_local_back/api_ctrl_1",
		"shutdown sessions server konnectivity_local_back/api_ctrl_1",
		"disable server k0sjoin_local_back/api_ctrl_1",
	}
	mu.Lock()
	got := append([]string(nil), cmds...)
	mu.Unlock()
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("cmds=%v want %v", got, want)
	}
}

func TestServerActionAppliedReturnsOnlyAcceptedBackends(t *testing.T) {
	c := Client{
		DialSocket: func(_ context.Context, _ string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			go func() {
				defer func() { _ = c2.Close() }()
				buf := make([]byte, 256)
				n, _ := c2.Read(buf)
				if strings.Contains(string(buf[:n]), "k0sjoin_local_back") {
					_, _ = io.WriteString(c2, "No such server\n")
				}
			}()
			return c1, nil
		},
		Timeout: time.Second,
	}
	applied, err := c.ServerActionApplied(context.Background(),
		"api_local_back",
		[]string{"konnectivity_local_back", "k0sjoin_local_back"},
		"disable", "api_ctrl_1", false)
	if err != nil {
		t.Fatalf("ServerActionApplied err=%v", err)
	}
	want := "api_local_back,konnectivity_local_back"
	if got := strings.Join(applied, ","); got != want {
		t.Fatalf("applied=%q want %q", got, want)
	}
}

func TestServerActionBackendToleratesNoSuchBackend(t *testing.T) {
	c := Client{
		DialSocket: func(_ context.Context, _ string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			go func() {
				defer func() { _ = c2.Close() }()
				buf := make([]byte, 256)
				_, _ = c2.Read(buf)
				_, _ = io.WriteString(c2, "No such backend.\n")
			}()
			return c1, nil
		},
		Timeout: time.Second,
	}
	ok, err := c.ServerActionBackend(context.Background(), "konnectivity_local_back", "enable", "ctl-01", true)
	if err != nil {
		t.Fatalf("ServerActionBackend(tolerateMissing=true) unexpected err=%v", err)
	}
	if ok {
		t.Fatal("expected accepted=false on 'No such backend.'")
	}

	ok, err = c.ServerActionBackend(context.Background(), "api_local_back", "enable", "ctl-01", false)
	if err == nil || !strings.Contains(err.Error(), "No such backend") {
		t.Fatalf("ServerActionBackend(tolerateMissing=false) err=%v want 'No such backend'", err)
	}
	if ok {
		t.Fatal("expected accepted=false on rejected primary")
	}

	if _, err := c.ServerActionBackend(context.Background(), "api\nquit", "enable", "srv", false); err == nil {
		t.Fatal("expected injection guard error for newline in backend name")
	}
	if rows, err := ParseShowStat("# pxname,svname,status,addr\napi_back,srv1,UP,1.2.3.4:6443\n", "api_back", nil, false, nil); err != nil || len(rows) != 1 || rows[0].Name != "srv1" {
		t.Fatalf("ParseShowStat = (%+v, %v)", rows, err)
	}
}
