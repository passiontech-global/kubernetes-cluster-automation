// client.go — shared HAProxy admin-socket client (show stat CSV
// discovery, server enable/disable, and shutdown sessions). Extracted
// from apiprober so both apiprober and controllerhygiene (ccm-lease-loss)
// share one bounded, context-aware runtime-socket implementation without
// cross-importing sibling subsystems.
package haproxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"time"
)

// ReplyMaxBytes caps one admin-socket reply read — `show stat` CSV is
// the big one, and a wedged HAProxy answering garbage forever must not
// slurp unbounded bytes into the agent's heap.
const ReplyMaxBytes = 4 << 20

const defaultTimeout = 5 * time.Second

// StatRow is one server row parsed from HAProxy `show stat` CSV.
type StatRow struct {
	Name   string
	Addr   string
	Status string
}

// Client talks to a HAProxy admin UNIX socket.
type Client struct {
	SocketPath string
	Timeout    time.Duration
	DialSocket func(ctx context.Context, path string) (net.Conn, error)
	Log        *slog.Logger
}

func (c Client) log() *slog.Logger {
	if c.Log != nil {
		return c.Log
	}
	return slog.Default()
}

func (c Client) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return defaultTimeout
}

// Dial connects to the HAProxy admin socket.
func (c Client) Dial(ctx context.Context) (net.Conn, error) {
	if c.DialSocket != nil {
		return c.DialSocket(ctx, c.SocketPath)
	}
	d := net.Dialer{Timeout: c.timeout()}
	return d.DialContext(ctx, "unix", c.SocketPath)
}

// SocketCmd sends one admin command and returns the response body.
// HAProxy runtime commands are newline-terminated and the server closes
// the connection after answering.
func (c Client) SocketCmd(ctx context.Context, cmd string) (string, error) {
	conn, err := c.Dial(ctx)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	dl := time.Now().Add(c.timeout())
	if cdl, ok := ctx.Deadline(); ok && cdl.Before(dl) {
		dl = cdl
	}
	_ = conn.SetDeadline(dl)
	cbDone := make(chan struct{})
	stopCancel := context.AfterFunc(ctx, func() {
		defer close(cbDone)
		_ = conn.Close()
	})
	defer func() {
		if !stopCancel() {
			<-cbDone
		}
	}()
	if _, err := io.WriteString(conn, cmd+"\n"); err != nil {
		return "", err
	}
	out, err := io.ReadAll(io.LimitReader(conn, ReplyMaxBytes+1))
	if err != nil {
		return "", err
	}
	if len(out) > ReplyMaxBytes {
		return "", fmt.Errorf("haproxy: reply exceeded %d bytes", ReplyMaxBytes)
	}
	return string(out), nil
}

// Discover lists servers of backendName via `show stat` CSV. When a row
// has no addr column value and resolveAddr != nil, resolveAddr(svname)
// supplies the fallback; rows with no resolved addr are skipped (logged
// via c.Log) unless keepEmptyAddr is true.
func (c Client) Discover(ctx context.Context, backendName string,
	resolveAddr func(svname string) string, keepEmptyAddr bool) ([]StatRow, error) {
	out, err := c.SocketCmd(ctx, "show stat")
	if err != nil {
		return nil, fmt.Errorf("show stat: %w", err)
	}
	return ParseShowStat(out, backendName, resolveAddr, keepEmptyAddr, c.log())
}

// ParseShowStat parses `show stat` CSV output for backendName.
func ParseShowStat(out, backendName string, resolveAddr func(string) string,
	keepEmptyAddr bool, log *slog.Logger) ([]StatRow, error) {
	var header map[string]int
	var rows []StatRow
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			cols := strings.Split(
				strings.TrimSpace(strings.TrimPrefix(line, "#")), ",")
			header = make(map[string]int, len(cols))
			for i, col := range cols {
				header[strings.TrimSpace(col)] = i
			}
			for _, req := range []string{"pxname", "svname", "status"} {
				if _, ok := header[req]; !ok {
					return nil, fmt.Errorf("show stat: header missing %q column", req)
				}
			}
			continue
		}
		if header == nil {
			return nil, errors.New("show stat: data row before header")
		}
		fields := strings.Split(line, ",")
		get := func(col string) string {
			i, ok := header[col]
			if !ok || i >= len(fields) {
				return ""
			}
			return fields[i]
		}
		if get("pxname") != backendName {
			continue
		}
		svname := get("svname")
		if svname == "" || svname == "BACKEND" || svname == "FRONTEND" {
			continue
		}
		addr := get("addr")
		if addr == "" && resolveAddr != nil {
			addr = resolveAddr(svname)
		}
		if addr == "" && !keepEmptyAddr {
			if log != nil {
				log.Warn("show stat: server has no addr column value and no API_BACKENDS match — skipping it",
					"server", svname, "backend", backendName)
			}
			continue
		}
		rows = append(rows, StatRow{
			Name:   strings.Clone(svname),
			Addr:   strings.Clone(addr),
			Status: strings.Clone(get("status")),
		})
	}
	if header == nil {
		return nil, errors.New("show stat: no CSV header found")
	}
	return rows, nil
}

// ServerAction issues "<action> server <be>/<name>" on the admin socket
// for every backend in [primary]+companions. Only primary's result
// propagates as an error; companion errors and "No such server"/"No such
// backend" replies are tolerated. When action == "disable", active long-lived
// sessions are terminated via ShutdownSessions.
func (c Client) ServerAction(ctx context.Context, primary string,
	companions []string, action, name string, tolerateMissingPrimary bool) error {
	_, err := c.ServerActionApplied(ctx, primary, companions, action, name, tolerateMissingPrimary)
	return err
}

// ServerActionApplied issues "<action> server <be>/<name>" on the admin
// socket for every backend in [primary]+companions and returns the
// backends where the command was accepted (omitting companions/primary
// that returned "No such server"/"No such backend" when tolerated).
func (c Client) ServerActionApplied(ctx context.Context, primary string,
	companions []string, action, name string, tolerateMissingPrimary bool) ([]string, error) {
	backends := make([]string, 0, 1+len(companions))
	if primary != "" {
		backends = append(backends, primary)
	}
	for _, comp := range companions {
		if comp != "" {
			backends = append(backends, comp)
		}
	}
	var applied []string
	var lastErr error
	for i, be := range backends {
		isPrimary := primary != "" && i == 0
		ok, err := c.ServerActionBackend(ctx, be, action, name, !isPrimary || tolerateMissingPrimary)
		if err != nil {
			if isPrimary {
				return applied, err
			}
			lastErr = err
			c.log().Warn("haproxy companion backend command failed — tolerated",
				"command", action, "backend", be, "server", name, "error", err)
			continue
		}
		if ok {
			applied = append(applied, be)
		}
	}
	if primary == "" && len(applied) == 0 && lastErr != nil {
		return nil, lastErr
	}
	return applied, nil
}

func isValidHAProxyIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '.' && c != '_' && c != ':' && c != '-' {
			return false
		}
	}
	return true
}

// ServerActionBackend issues "<action> server <be>/<name>" on a single
// HAProxy backend and reports whether the command was accepted (false
// when "No such server" or "No such backend" was returned and tolerated).
func (c Client) ServerActionBackend(ctx context.Context, be, action, name string, tolerateMissing bool) (bool, error) {
	if !isValidHAProxyIdent(be) || !isValidHAProxyIdent(name) || !isValidHAProxyIdent(action) {
		return false, fmt.Errorf("haproxy: invalid identifier in %q server %q/%q", action, be, name)
	}
	out, err := c.SocketCmd(ctx, fmt.Sprintf("%s server %s/%s", action, be, name))
	if err != nil {
		return false, err
	}
	s := strings.TrimSpace(out)
	missing := strings.Contains(s, "No such server") || strings.Contains(s, "No such backend")
	switch {
	case s == "":
		// Command accepted.
	case missing && tolerateMissing:
		return false, nil
	default:
		return false, fmt.Errorf("%s server %s/%s: %s", action, be, name, s)
	}
	if action == "disable" && !missing {
		c.ShutdownSessions(ctx, be, name)
	}
	return true, nil
}

// ShutdownSessions issues `shutdown sessions server <be>/<name>` on the
// admin socket so long-lived HTTP/2 watch streams detach immediately.
func (c Client) ShutdownSessions(ctx context.Context, be, name string) {
	if !isValidHAProxyIdent(be) || !isValidHAProxyIdent(name) {
		c.log().Warn("haproxy shutdown sessions skipped — invalid identifier",
			"backend", be, "server", name)
		return
	}
	out, err := c.SocketCmd(ctx, fmt.Sprintf("shutdown sessions server %s/%s", be, name))
	if err != nil {
		c.log().Warn("haproxy shutdown sessions failed — tolerated",
			"backend", be, "server", name, "error", err)
		return
	}
	if s := strings.TrimSpace(out); s != "" &&
		!strings.Contains(s, "No such server") &&
		!strings.Contains(s, "No such backend") {
		c.log().Warn("haproxy shutdown sessions rejected — tolerated",
			"backend", be, "server", name, "reply", s)
	}
}
