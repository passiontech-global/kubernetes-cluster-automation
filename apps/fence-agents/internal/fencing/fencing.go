// fencing.go — ClusterLabs fence-agents CLI, stdin key=value parser, XML
// metadata generator, and power-control state machine (on/off/reboot/status/
// list/monitor/validate-all). Replaces /usr/share/fence/fencing.py without
// pycurl's sticky-POST bug.
package fencing

import (
	"bufio"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fenceprobe"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

// Exit codes matching ClusterLabs fence-agents fencing.py.
const (
	ExitOK        = 0
	ExitError     = 1
	ExitStatusOff = 2
)

// PowerState is "on", "off", or "unknown".
type PowerState string

const (
	PowerOn      PowerState = "on"
	PowerOff     PowerState = "off"
	PowerUnknown PowerState = "unknown"
)

// Outlet represents one fenceable target returned by List().
type Outlet struct {
	ID     string
	Alias  string
	Status PowerState
}

// ParamSpec describes one metadata parameter for ClusterLabs XML output.
type ParamSpec struct {
	Name        string
	LongOpt     string
	Required    bool
	Default     string
	ShortDesc   string
	ContentType string // "string" | "boolean" | "integer" | "second"
}

// AgentSpec describes a concrete fence agent provider.
type AgentSpec struct {
	Name            string
	ShortDesc       string
	LongDesc        string
	VendorURL       string
	PlugOptional    bool
	Params          []ParamSpec
	Connect         func(ctx context.Context, opts map[string]string) (Session, error)
	ValidateOptions func(opts map[string]string) error
}

// Session is an authenticated provider connection.
type Session interface {
	GetPowerStatus(ctx context.Context, plug string) (PowerState, error)
	SetPowerStatus(ctx context.Context, plug string, action string) error
	List(ctx context.Context) ([]Outlet, error)
	Close() error
}

const (
	defaultShellTimeout       = 20 * time.Second
	defaultOffConfirmCount    = 1
	defaultOffConfirmInterval = 1 * time.Second
)

// Options holds parsed CLI + stdin options.
type Options struct {
	Values          map[string]string
	Action          string
	Plug            string
	ShellTimeout    time.Duration
	PowerWait       time.Duration
	PowerTimeout    time.Duration
	Delay           time.Duration
	OffConfirmCount int
	RebootOffDwell  time.Duration
	Verbose         bool
	Quiet           bool
	ShowHelp        bool
	ShowVersion     bool
}

// NormalizeKey maps ClusterLabs option aliases to canonical longopt keys.
func NormalizeKey(k string) string {
	k = strings.TrimSpace(k)
	k = strings.TrimPrefix(k, "--")
	k = strings.ReplaceAll(k, "_", "-")
	switch k {
	case "o", "option":
		return "action"
	case "n", "port", "nodename":
		return "plug"
	case "l":
		return "username"
	case "p":
		return "password"
	case "login":
		return "username"
	case "passwd":
		return "password"
	default:
		return k
	}
}

// ParseStdin reads ClusterLabs key=value lines from r.
func ParseStdin(r io.Reader) (map[string]string, error) {
	out := map[string]string{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			out[NormalizeKey(line)] = "1"
			continue
		}
		out[NormalizeKey(k)] = strings.TrimSpace(v)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read stdin options: %w", err)
	}
	return out, nil
}

type stderrCtxKey struct{}

// WithStderr returns a context carrying w for provider diagnostic warnings.
func WithStderr(ctx context.Context, w io.Writer) context.Context {
	if w == nil {
		return ctx
	}
	return context.WithValue(ctx, stderrCtxKey{}, w)
}

// StderrFromContext returns the stderr writer attached to ctx, if any.
func StderrFromContext(ctx context.Context) (io.Writer, bool) {
	if ctx == nil {
		return nil, false
	}
	w, ok := ctx.Value(stderrCtxKey{}).(io.Writer)
	return w, ok && w != nil
}

type callerIdempotencyCtxKey struct{}

// WithCallerIdempotencyCheck marks ctx to indicate the caller (fencing.Run)
// already confirms target power state via GetPowerStatus when SetPowerStatus
// fails, so provider wrappers should not issue a duplicate status probe.
func WithCallerIdempotencyCheck(ctx context.Context) context.Context {
	if ctx == nil {
		return nil
	}
	return context.WithValue(ctx, callerIdempotencyCtxKey{}, true)
}

// CallerChecksIdempotency reports whether ctx was tagged by
// WithCallerIdempotencyCheck.
func CallerChecksIdempotency(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(callerIdempotencyCtxKey{}).(bool)
	return v
}

// ParseArgs merges defaults, optional stdin key=value pairs, and CLI args.
func ParseArgs(spec AgentSpec, args []string, stdin io.Reader) (Options, error) {
	vals := map[string]string{
		"action":            "reboot",
		"shell-timeout":     "20",
		"power-wait":        "5",
		"power-timeout":     "20",
		"delay":             "0",
		"off-confirm-count": strconv.Itoa(defaultOffConfirmCount),
		"reboot-off-dwell":  "0",
	}
	for _, p := range spec.Params {
		if p.Default != "" {
			vals[p.LongOpt] = p.Default
		}
	}
	allowedKeys := map[string]bool{
		"action":            true,
		"plug":              true,
		"username":          true,
		"password":          true,
		"shell-timeout":     true,
		"power-wait":        true,
		"power-timeout":     true,
		"delay":             true,
		"off-confirm-count": true,
		"reboot-off-dwell":  true,
		"verbose":           true,
		"quiet":             true,
	}
	for _, p := range spec.Params {
		if p.LongOpt != "" {
			allowedKeys[NormalizeKey(p.LongOpt)] = true
		}
		if p.Name != "" {
			allowedKeys[NormalizeKey(p.Name)] = true
		}
	}
	// Parse CLI arguments first so metadata/help/version queries never block
	// reading an open stdin pipe, while still keeping CLI > stdin > defaults
	// precedence. Unknown CLI flags fail closed to catch typos like
	// --power-timout or --off-comfirm-count; stdin stays permissive for
	// ClusterLabs/Pacemaker compatibility.
	cliVals := map[string]string{}
	explicitCLI := map[string]bool{}
	var showHelp, showVersion bool
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "-h", "--help":
			showHelp = true
			continue
		case "-V", "--version":
			showVersion = true
			continue
		case "-v", "--verbose":
			cliVals["verbose"] = "true"
			explicitCLI["verbose"] = true
			continue
		case "-q", "--quiet":
			cliVals["quiet"] = "true"
			explicitCLI["quiet"] = true
			continue
		case "--":
			continue
		}
		if strings.HasPrefix(a, "--") {
			raw := a[2:]
			if k, v, ok := strings.Cut(raw, "="); ok {
				key := NormalizeKey(k)
				if !allowedKeys[key] {
					return Options{}, fmt.Errorf("unknown option --%s", k)
				}
				cliVals[key] = v
				explicitCLI[key] = true
			} else {
				key := NormalizeKey(raw)
				if !allowedKeys[key] {
					return Options{}, fmt.Errorf("unknown option %s", a)
				}
				if key == "insecure" {
					if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
						i++
						cliVals[key] = args[i]
					} else {
						cliVals[key] = "true"
					}
					explicitCLI[key] = true
					continue
				}
				rest := args[i+1:]
				if len(rest) == 0 {
					return Options{}, fmt.Errorf("missing value for %s", a)
				}
				cliVals[key] = rest[0]
				i++
				explicitCLI[key] = true
			}
			continue
		}
		if strings.HasPrefix(a, "-") && len(a) == 2 {
			key := NormalizeKey(a[1:])
			if !allowedKeys[key] {
				return Options{}, fmt.Errorf("unknown option %s", a)
			}
			rest := args[i+1:]
			if len(rest) == 0 {
				return Options{}, fmt.Errorf("missing value for %s", a)
			}
			cliVals[key] = rest[0]
			i++
			explicitCLI[key] = true
			continue
		}
		if strings.HasPrefix(a, "-") && len(a) > 2 {
			// Handle -oVALUE and -o=VALUE short forms.
			key := NormalizeKey(a[1:2])
			if !allowedKeys[key] {
				return Options{}, fmt.Errorf("unknown option %s", a)
			}
			cliVals[key] = strings.TrimPrefix(a[2:], "=")
			explicitCLI[key] = true
			continue
		}
		return Options{}, fmt.Errorf("unexpected positional argument %q", a)
	}

	explicitStdin := map[string]bool{}
	cliAction := strings.ToLower(strings.TrimSpace(cliVals["action"]))
	if stdin != nil && !showHelp && !showVersion && cliAction != "metadata" {
		stdinVals, err := ParseStdin(stdin)
		if err != nil {
			return Options{}, err
		}
		for k, v := range stdinVals {
			vals[k] = v
			explicitStdin[k] = true
		}
	}
	for k, v := range cliVals {
		vals[k] = v
	}
	// When --ca-file is supplied without an explicit --insecure option (CLI or
	// stdin), clear any default insecure value so fenceprobe verifies TLS
	// against the provided CA bundle.
	if strings.TrimSpace(vals["ca-file"]) != "" && !explicitCLI["insecure"] && !explicitStdin["insecure"] {
		vals["insecure"] = ""
	}

	parseSec := func(key string, def int) (time.Duration, error) {
		raw := strings.TrimSpace(vals[key])
		if raw == "" {
			return time.Duration(def) * time.Second, nil
		}
		d, err := envx.ParseFloatSeconds(raw)
		if err != nil {
			return 0, fmt.Errorf("invalid duration for --%s: %q", key, raw)
		}
		return d, nil
	}
	shellTimeout, err := parseSec("shell-timeout", 20)
	if err != nil {
		return Options{}, err
	}
	if shellTimeout <= 0 {
		return Options{}, fmt.Errorf("invalid duration for --shell-timeout: %q (must be > 0)", strings.TrimSpace(vals["shell-timeout"]))
	}
	powerWait, err := parseSec("power-wait", 5)
	if err != nil {
		return Options{}, err
	}
	powerTimeout, err := parseSec("power-timeout", 20)
	if err != nil {
		return Options{}, err
	}
	delay, err := parseSec("delay", 0)
	if err != nil {
		return Options{}, err
	}
	offConfirmCount := defaultOffConfirmCount
	if raw := strings.TrimSpace(vals["off-confirm-count"]); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			return Options{}, fmt.Errorf("invalid integer for --off-confirm-count: %q", raw)
		}
		offConfirmCount = n
	}
	parseDurationOrSec := func(key string, def int) (time.Duration, error) {
		raw := strings.TrimSpace(vals[key])
		if raw == "" {
			return time.Duration(def) * time.Second, nil
		}
		if d, err := envx.ParseFloatSeconds(raw); err == nil {
			return d, nil
		}
		d, err := time.ParseDuration(raw)
		if err != nil || d < 0 {
			return 0, fmt.Errorf("invalid duration for --%s: %q", key, raw)
		}
		return d, nil
	}
	rebootOffDwell, err := parseDurationOrSec("reboot-off-dwell", 0)
	if err != nil {
		return Options{}, err
	}
	parseBool := func(raw string) bool {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "1", "true", "yes", "on":
			return true
		default:
			return false
		}
	}

	return Options{
		Values:          vals,
		Action:          strings.ToLower(strings.TrimSpace(vals["action"])),
		Plug:            strings.TrimSpace(vals["plug"]),
		ShellTimeout:    shellTimeout,
		PowerWait:       powerWait,
		PowerTimeout:    powerTimeout,
		Delay:           delay,
		OffConfirmCount: offConfirmCount,
		RebootOffDwell:  rebootOffDwell,
		Verbose:         parseBool(vals["verbose"]),
		Quiet:           parseBool(vals["quiet"]),
		ShowHelp:        showHelp,
		ShowVersion:     showVersion,
	}, nil
}

// Validate checks required options for the requested action.
func Validate(spec AgentSpec, opts Options) error {
	switch opts.Action {
	case "metadata", "on", "off", "reboot", "status", "list", "monitor", "validate-all":
	default:
		return fmt.Errorf("unsupported action %q", opts.Action)
	}
	if opts.Action == "metadata" {
		return nil
	}
	for _, p := range spec.Params {
		if p.Required && strings.TrimSpace(opts.Values[p.LongOpt]) == "" {
			return fmt.Errorf("missing required parameter --%s", p.LongOpt)
		}
	}
	switch opts.Action {
	case "on", "off", "reboot", "status":
		if opts.Plug == "" && !spec.PlugOptional {
			return errors.New("missing required parameter --plug")
		}
	}
	return nil
}

// MetadataXML renders ClusterLabs fence-agent XML metadata.
func MetadataXML(spec AgentSpec) string {
	type content struct {
		Type    string `xml:"type,attr"`
		Default string `xml:"default,attr,omitempty"`
	}
	type parameter struct {
		Name      string  `xml:"name,attr"`
		Unique    string  `xml:"unique,attr"`
		Required  string  `xml:"required,attr"`
		Getopt    string  `xml:"getopt,attr"`
		Content   content `xml:"content"`
		ShortDesc string  `xml:"shortdesc"`
	}
	type action struct {
		Name string `xml:"name,attr"`
	}
	type resourceAgent struct {
		XMLName    xml.Name    `xml:"resource-agent"`
		Name       string      `xml:"name,attr"`
		ShortDesc  string      `xml:"shortdesc,attr"`
		LongDesc   string      `xml:"longdesc"`
		VendorURL  string      `xml:"vendorurl"`
		Parameters []parameter `xml:"parameters>parameter"`
		Actions    []action    `xml:"actions>action"`
	}

	params := make([]parameter, 0, len(spec.Params)+10)
	for _, p := range spec.Params {
		req := "0"
		if p.Required {
			req = "1"
		}
		ct := p.ContentType
		if ct == "" {
			ct = "string"
		}
		params = append(params, parameter{
			Name:      p.LongOpt,
			Unique:    "0",
			Required:  req,
			Getopt:    "--" + p.LongOpt,
			Content:   content{Type: ct, Default: p.Default},
			ShortDesc: p.ShortDesc,
		})
	}
	params = append(params,
		parameter{Name: "action", Unique: "0", Required: "0", Getopt: "-o, --action", Content: content{Type: "string", Default: "reboot"}, ShortDesc: "Fencing action"},
		parameter{Name: "plug", Unique: "0", Required: "0", Getopt: "-n, --plug", Content: content{Type: "string"}, ShortDesc: "Target node/instance/IP"},
		parameter{Name: "shell-timeout", Unique: "0", Required: "0", Getopt: "--shell-timeout", Content: content{Type: "second", Default: "20"}, ShortDesc: "Wait X seconds for cmd prompt"},
		parameter{Name: "power-wait", Unique: "0", Required: "0", Getopt: "--power-wait", Content: content{Type: "second", Default: "5"}, ShortDesc: "Wait X seconds after issuing ON/OFF"},
		parameter{Name: "power-timeout", Unique: "0", Required: "0", Getopt: "--power-timeout", Content: content{Type: "second", Default: "20"}, ShortDesc: "Test X seconds for status change"},
		parameter{Name: "delay", Unique: "0", Required: "0", Getopt: "--delay", Content: content{Type: "second", Default: "0"}, ShortDesc: "Wait X seconds before fencing is started"},
		parameter{Name: "off-confirm-count", Unique: "0", Required: "0", Getopt: "--off-confirm-count", Content: content{Type: "integer", Default: "1"}, ShortDesc: "Consecutive OFF status reads required to confirm power off"},
		parameter{Name: "reboot-off-dwell", Unique: "0", Required: "0", Getopt: "--reboot-off-dwell", Content: content{Type: "second", Default: "0"}, ShortDesc: "Wait X seconds after confirmed OFF before issuing ON during reboot"},
		parameter{Name: "verbose", Unique: "0", Required: "0", Getopt: "-v, --verbose", Content: content{Type: "boolean"}, ShortDesc: "Verbose mode"},
		parameter{Name: "quiet", Unique: "0", Required: "0", Getopt: "-q, --quiet", Content: content{Type: "boolean"}, ShortDesc: "Disable logging to stderr/stdout"},
	)

	actions := []action{
		{Name: "on"}, {Name: "off"}, {Name: "reboot"}, {Name: "status"},
		{Name: "list"}, {Name: "monitor"}, {Name: "metadata"}, {Name: "validate-all"},
	}

	ra := resourceAgent{
		Name:       spec.Name,
		ShortDesc:  spec.ShortDesc,
		LongDesc:   spec.LongDesc,
		VendorURL:  spec.VendorURL,
		Parameters: params,
		Actions:    actions,
	}
	raw, _ := xml.MarshalIndent(ra, "", "  ")
	return xml.Header + string(raw) + "\n"
}

// IsAuthError reports whether err represents an HTTP 401 Unauthorized or
// 403 Forbidden response. Auth failures must never be suppressed as
// "already in target state".
func IsAuthError(err error) bool {
	if err == nil {
		return false
	}
	var coder interface{ HTTPStatus() int }
	if errors.As(err, &coder) {
		code := coder.HTTPStatus()
		return code == 401 || code == 403
	}
	return false
}

// isTransientStatusError reports whether err represents an HTTP 429 or 5xx
// response via a typed HTTPStatus() int method (such as *fenceprobe.HTTPError).
// Substring matching is intentionally avoided to prevent false positives from
// echoed provider error text.
func isTransientStatusError(err error) bool {
	if err == nil {
		return false
	}
	var coder interface{ HTTPStatus() int }
	if errors.As(err, &coder) {
		code := coder.HTTPStatus()
		return code == 429 || (code >= 500 && code <= 599)
	}
	return false
}

// alreadyRetriedByTransport reports whether err was already retried up to
// fenceprobe.MaxRetryAttempts by fenceprobe (HTTP 429, 502, or 503), so
// confirmOffReads does not multiply retries during an outage.
func alreadyRetriedByTransport(err error) bool {
	var httpErr *fenceprobe.HTTPError
	if errors.As(err, &httpErr) {
		switch httpErr.HTTPStatus() {
		case 429, 502, 503:
			return true
		}
	}
	return false
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(host)
	if strings.EqualFold(h, "localhost") {
		return true
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.Unmap().IsLoopback()
	}
	return false
}

// warnCleartextURLs intentionally ignores --quiet so operators are always
// alerted when credentials are configured over non-loopback cleartext HTTP.
func warnCleartextURLs(stderr io.Writer, specName string, vals map[string]string) {
	if stderr == nil {
		return
	}
	for _, urlKey := range []string{"api-url", "auth-url"} {
		raw := strings.TrimSpace(vals[urlKey])
		if raw == "" {
			continue
		}
		u, err := httpx.ParseHTTPBaseURL(raw)
		if err != nil {
			continue
		}
		if !strings.EqualFold(u.Scheme, "https") && !isLoopbackHost(u.Hostname()) {
			_, _ = fmt.Fprintf(stderr, "%s: warning: --%s uses cleartext %s:// transport; use https:// to protect credentials\n", specName, urlKey, strings.ToLower(u.Scheme))
		}
	}
}

// isCharDevice reports whether r backs a character device (e.g. an interactive
// terminal), avoiding blocking on stdin when invoked interactively without a pipe.
func isCharDevice(r io.Reader) bool {
	f, ok := r.(interface{ Stat() (fs.FileInfo, error) })
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & fs.ModeCharDevice) != 0
}

// Run executes the fence agent CLI lifecycle and returns a ClusterLabs exit code.
func Run(ctx context.Context, spec AgentSpec, args []string, version string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runWithHooks(ctx, spec, args, version, stdin, stdout, stderr, timex.SleepContext, defaultOffConfirmInterval)
}

func runWithHooks(
	ctx context.Context,
	spec AgentSpec,
	args []string,
	version string,
	stdin io.Reader,
	stdout, stderr io.Writer,
	sleepFn func(context.Context, time.Duration) error,
	confirmInterval time.Duration,
) int {
	if sleepFn == nil {
		sleepFn = timex.SleepContext
	}
	var stdinReader io.Reader
	if stdin != nil && !isCharDevice(stdin) {
		stdinReader = stdin
	}
	opts, err := ParseArgs(spec, args, stdinReader)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", spec.Name, err)
		return ExitError
	}
	if opts.ShowVersion {
		_, _ = fmt.Fprintln(stdout, version)
		return ExitOK
	}
	if opts.ShowHelp {
		_, _ = fmt.Fprintf(stdout, "Usage: %s [options]\n%s\n", spec.Name, spec.ShortDesc)
		for _, p := range spec.Params {
			_, _ = fmt.Fprintf(stdout, "  --%-18s %s\n", p.LongOpt, p.ShortDesc)
		}
		_, _ = fmt.Fprintln(stdout, "  -o, --action           Fencing action (on|off|reboot|status|list|monitor|metadata|validate-all)")
		_, _ = fmt.Fprintln(stdout, "  -n, --plug             Target instance ID, hostname, or IP")
		_, _ = fmt.Fprintln(stdout, "  --off-confirm-count    Consecutive OFF status reads required to confirm off (default 1)")
		_, _ = fmt.Fprintln(stdout, "  --reboot-off-dwell     Seconds/duration to wait after confirmed off before on during reboot (default 0)")
		return ExitOK
	}
	if err := Validate(spec, opts); err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", spec.Name, err)
		return ExitError
	}
	if opts.Action == "metadata" {
		_, _ = fmt.Fprint(stdout, MetadataXML(spec))
		return ExitOK
	}
	if opts.Action == "validate-all" {
		for _, urlKey := range []string{"api-url", "auth-url"} {
			if raw := strings.TrimSpace(opts.Values[urlKey]); raw != "" {
				if _, err := httpx.ParseHTTPBaseURL(raw); err != nil {
					_, _ = fmt.Fprintf(stderr, "%s: invalid --%s: %v\n", spec.Name, urlKey, err)
					return ExitError
				}
			}
		}
		warnCleartextURLs(stderr, spec.Name, opts.Values)
		if spec.ValidateOptions != nil {
			if err := spec.ValidateOptions(opts.Values); err != nil {
				_, _ = fmt.Fprintf(stderr, "%s: %v\n", spec.Name, err)
				return ExitError
			}
		}
		return ExitOK
	}

	warnCleartextURLs(stderr, spec.Name, opts.Values)

	if opts.Delay > 0 && (opts.Action == "off" || opts.Action == "reboot") {
		if err := sleepFn(ctx, opts.Delay); err != nil {
			return ExitError
		}
	}

	withShellTimeout := func(parent context.Context) (context.Context, context.CancelFunc) {
		d := opts.ShellTimeout
		if d <= 0 {
			d = defaultShellTimeout
		}
		return context.WithTimeout(parent, d)
	}

	connCtx, connCancel := withShellTimeout(ctx)
	sess, err := spec.Connect(WithStderr(connCtx, stderr), opts.Values)
	connCancel()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: connect failed: %v\n", spec.Name, err)
		return ExitError
	}
	defer func() { _ = sess.Close() }()

	if opts.Action == "monitor" {
		return ExitOK
	}

	if opts.Action == "list" {
		opCtx, opCancel := withShellTimeout(ctx)
		outlets, err := sess.List(opCtx)
		opCancel()
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "%s: list failed: %v\n", spec.Name, err)
			return ExitError
		}
		for _, o := range outlets {
			_, _ = fmt.Fprintf(stdout, "%s,%s\n", o.ID, o.Alias)
		}
		return ExitOK
	}

	if opts.Action == "status" {
		opCtx, opCancel := withShellTimeout(ctx)
		st, err := sess.GetPowerStatus(opCtx, opts.Plug)
		opCancel()
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "%s: status failed: %v\n", spec.Name, err)
			return ExitError
		}
		switch st {
		case PowerOff:
			if !opts.Quiet {
				_, _ = fmt.Fprintln(stdout, "Status: OFF")
			}
			return ExitStatusOff
		case PowerOn:
			if !opts.Quiet {
				_, _ = fmt.Fprintln(stdout, "Status: ON")
			}
			return ExitOK
		default:
			_, _ = fmt.Fprintf(stderr, "%s: status failed: unknown power state %q\n", spec.Name, st)
			return ExitError
		}
	}

	withProbeTimeout := func(parent context.Context, deadline time.Time, hasDeadline bool) (context.Context, context.CancelFunc) {
		if !hasDeadline {
			return withShellTimeout(parent)
		}
		d := deadline
		if opts.ShellTimeout > 0 {
			if sd := time.Now().Add(opts.ShellTimeout); sd.Before(d) {
				d = sd
			}
		}
		return context.WithDeadline(parent, d)
	}

	confirmOffReads := func(deadline time.Time, hasDeadline bool) error {
		const maxTransientRetries = 1
		for read := 2; read <= opts.OffConfirmCount; read++ {
			if confirmInterval > 0 {
				sleepDur := confirmInterval
				if hasDeadline {
					rem := time.Until(deadline)
					if rem <= 0 {
						return fmt.Errorf("off confirmation read %d/%d timed out before deadline", read, opts.OffConfirmCount)
					}
					sleepDur = min(sleepDur, rem)
				}
				if err := sleepFn(ctx, sleepDur); err != nil {
					return fmt.Errorf("off confirmation sleep %d/%d cancelled: %w", read, opts.OffConfirmCount, err)
				}
			}
			var st PowerState
			var err error
			for attempt := 0; attempt <= maxTransientRetries; attempt++ {
				if hasDeadline && time.Until(deadline) <= 0 {
					return fmt.Errorf("off confirmation read %d/%d timed out before deadline", read, opts.OffConfirmCount)
				}
				confirmCtx, confirmCancel := withProbeTimeout(ctx, deadline, hasDeadline)
				st, err = sess.GetPowerStatus(confirmCtx, opts.Plug)
				confirmCancel()
				if err == nil {
					break
				}
				if attempt < maxTransientRetries && isTransientStatusError(err) && !alreadyRetriedByTransport(err) && ctx.Err() == nil {
					if hasDeadline {
						rem := time.Until(deadline)
						if rem <= 0 {
							break
						}
						if confirmInterval > 0 {
							if rem <= confirmInterval {
								break
							}
							if serr := sleepFn(ctx, confirmInterval); serr != nil {
								return fmt.Errorf("off confirmation retry sleep %d/%d cancelled: %w", read, opts.OffConfirmCount, serr)
							}
						}
					} else if confirmInterval > 0 {
						if serr := sleepFn(ctx, confirmInterval); serr != nil {
							return fmt.Errorf("off confirmation retry sleep %d/%d cancelled: %w", read, opts.OffConfirmCount, serr)
						}
					}
					continue
				}
				break
			}
			if err != nil {
				return fmt.Errorf("off confirmation read %d/%d failed: %w", read, opts.OffConfirmCount, err)
			}
			if st != PowerOff {
				return fmt.Errorf("off confirmation read %d/%d failed: power state=%s (expected off)", read, opts.OffConfirmCount, st)
			}
		}
		return nil
	}

	waitAndPoll := func(target PowerState) error {
		if opts.PowerWait > 0 {
			if err := sleepFn(ctx, opts.PowerWait); err != nil {
				return err
			}
		}
		if opts.PowerTimeout <= 0 {
			pollCtx, cancel := withShellTimeout(ctx)
			st, err := sess.GetPowerStatus(pollCtx, opts.Plug)
			cancel()
			if err == nil && st == target {
				if target == PowerOff && opts.OffConfirmCount > 1 {
					return confirmOffReads(time.Time{}, false)
				}
				return nil
			}
			if err != nil {
				return err
			}
			return fmt.Errorf("timed out waiting for power %s (last=%s)", target, st)
		}
		const pollGrace = 250 * time.Millisecond
		deadline := time.Now().Add(opts.PowerTimeout)
		for {
			pollCtx, cancel := withProbeTimeout(ctx, deadline, true)
			st, err := sess.GetPowerStatus(pollCtx, opts.Plug)
			cancel()
			if err == nil && st == target {
				if target == PowerOff && opts.OffConfirmCount > 1 {
					return confirmOffReads(deadline, true)
				}
				return nil
			}
			rem := time.Until(deadline)
			if rem <= pollGrace {
				if err != nil {
					return err
				}
				return fmt.Errorf("timed out waiting for power %s (last=%s)", target, st)
			}
			sleepDur := min(time.Second, rem-pollGrace)
			if err := sleepFn(ctx, sleepDur); err != nil {
				return err
			}
		}
	}

	setPower := func(action string, target PowerState) error {
		opCtx, opCancel := withShellTimeout(ctx)
		err := sess.SetPowerStatus(WithCallerIdempotencyCheck(opCtx), opts.Plug, action)
		opCancel()
		if err == nil {
			return nil
		}
		if ctx.Err() != nil || IsAuthError(err) {
			return err
		}
		checkCtx, checkCancel := withShellTimeout(ctx)
		st, gerr := sess.GetPowerStatus(checkCtx, opts.Plug)
		checkCancel()
		if gerr == nil && st == target {
			return nil
		}
		return err
	}

	switch opts.Action {
	case "off":
		if err := setPower("off", PowerOff); err != nil {
			_, _ = fmt.Fprintf(stderr, "%s: off failed: %v\n", spec.Name, err)
			return ExitError
		}
		if err := waitAndPoll(PowerOff); err != nil {
			_, _ = fmt.Fprintf(stderr, "%s: off verify failed: %v\n", spec.Name, err)
			return ExitError
		}
		if !opts.Quiet {
			_, _ = fmt.Fprintln(stdout, "Success: Powered OFF")
		}
		return ExitOK

	case "on":
		if err := setPower("on", PowerOn); err != nil {
			_, _ = fmt.Fprintf(stderr, "%s: on failed: %v\n", spec.Name, err)
			return ExitError
		}
		if err := waitAndPoll(PowerOn); err != nil {
			_, _ = fmt.Fprintf(stderr, "%s: on verify failed: %v\n", spec.Name, err)
			return ExitError
		}
		if !opts.Quiet {
			_, _ = fmt.Fprintln(stdout, "Success: Powered ON")
		}
		return ExitOK

	case "reboot":
		if err := setPower("off", PowerOff); err != nil {
			_, _ = fmt.Fprintf(stderr, "%s: reboot (off) failed: %v\n", spec.Name, err)
			return ExitError
		}
		if err := waitAndPoll(PowerOff); err != nil {
			_, _ = fmt.Fprintf(stderr, "%s: reboot (off verify) failed: %v\n", spec.Name, err)
			return ExitError
		}
		if opts.RebootOffDwell > 0 {
			if err := sleepFn(ctx, opts.RebootOffDwell); err != nil {
				_, _ = fmt.Fprintf(stderr, "%s: reboot (off dwell) failed: %v\n", spec.Name, err)
				return ExitError
			}
		}
		if err := setPower("on", PowerOn); err != nil {
			_, _ = fmt.Fprintf(stderr, "%s: reboot (on) failed: %v\n", spec.Name, err)
			return ExitError
		}
		if err := waitAndPoll(PowerOn); err != nil {
			_, _ = fmt.Fprintf(stderr, "%s: reboot (on verify) failed: %v\n", spec.Name, err)
			return ExitError
		}
		if !opts.Quiet {
			_, _ = fmt.Fprintln(stdout, "Success: Rebooted")
		}
		return ExitOK
	}
	return ExitError
}
