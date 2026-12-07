// coredns_corefile.go — the Corefile cache-block reconcile
// (negative-cache-guard/serve-stale): reads kube-system/coredns's
// ConfigMap and heals every cache directive — caps NXDOMAIN negative
// caching at 5s (denial 9984 5) and, when configured, injects
// `serve_stale <dur> immediate` so a CoreDNS backend loss during an
// API/apiserver storm does not turn into a DNS outage for the whole
// cluster. split from coredns_patcher.go (see its header for the
// module contract).
package corednspatcher

import (
	"context"
	json "encoding/json/v2"
	"fmt"
	"strconv"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
)

// ---------------------------------------------------------------------------
// Corefile cache-block reconcile (negative-cache-guard / serve-stale)
// ---------------------------------------------------------------------------

const (
	corednsConfigNS   = "kube-system"
	corednsConfigName = "coredns"
	corednsCorefile   = "Corefile"
	// corefileDenialDirective is the injected negative-cache cap —
	// 9984 entries at 5s TTL (a bare `cache 30` negative-caches
	// NXDOMAIN for the full SOA TTL and kills fresh-deploy Jobs).
	corefileDenialDirective = "denial 9984 5"
	corefileMaxDenialTTL    = 5
	corefileSuccessLine     = "success 9984 30"
)

// reconcileCorefile reads kube-system/coredns's Corefile and merge-
// patches it when a cache directive lacks the denial cap or the
// configured serve_stale window (see the header note). A missing
// ConfigMap/Corefile is tolerated — the k0s stack applier owns the
// object and re-creates it; a patch or get failure surfaces so the
// reconcile retries on the apiserver's backoff instead of silently
// leaving a 30s NXDOMAIN cache live.
//
// The patch goes through heal.FluxPatchGate: the ConfigMap is
// k0s/GitOps-owned, so a Git source that pins the Corefile would
// otherwise ping-pong this reconcile every requeue forever — the
// gate skips the write once the same object has been re-patched
// inside the conflict window and reports the loop instead.
func (r *corednsPatcher) reconcileCorefile(ctx context.Context, now time.Time) error {
	cm, err := r.cs.CoreV1().ConfigMaps(corednsConfigNS).
		Get(ctx, corednsConfigName, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		return nil
	case err != nil:
		return fmt.Errorf("get configmap %s/%s: %w",
			corednsConfigNS, corednsConfigName, err)
	}
	corefile := cm.Data[corednsCorefile]
	if corefile == "" {
		return nil
	}
	rewritten, changed := corefileCacheHeal(corefile, r.serveStale)
	// forwardMaxConcurrent is always populated by configFromEnv;
	// a literal-constructed patcher (tests) falls back to the same
	// 2000 default rather than injecting an empty `max_concurrent`.
	maxConc := r.forwardMaxConcurrent
	if maxConc == "" {
		maxConc = "2000"
	}
	if fwd, fchanged := corefileForwardHeal(rewritten, maxConc); fchanged {
		rewritten, changed = fwd, true
	}
	if !changed {
		return nil
	}
	doc := map[string]any{
		"data": map[string]any{corednsCorefile: rewritten},
	}
	if cm.ResourceVersion != "" {
		doc["metadata"] = map[string]any{"resourceVersion": cm.ResourceVersion}
	}
	payload, err := json.Marshal(doc)
	if err != nil {
		return fmt.Errorf("marshal coredns corefile patch: %w", err)
	}
	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:       r.cs,
		Obj:      cm,
		Action:   "patch-coredns-corefile",
		Now:      now,
		FluxKind: "configmap",
		FluxKey:  corednsConfigNS + "/" + corednsConfigName,
	}, func(ctx context.Context) error {
		_, perr := r.cs.CoreV1().ConfigMaps(corednsConfigNS).Patch(ctx,
			corednsConfigName, types.MergePatchType, payload,
			metav1.PatchOptions{})
		return perr
	})
	if err != nil {
		return fmt.Errorf("patch configmap %s/%s: %w",
			corednsConfigNS, corednsConfigName, err)
	}
	if !executed {
		return nil
	}
	logf.FromContext(ctx).Info("PATCH: Corefile cache directive gains a 5s denial cap" +
		" and serve_stale window " +
		"(NXDOMAIN no longer negative-caches for the full SOA TTL)")
	return nil
}

// corefileBlockSpec parameterizes the shared brace-depth Corefile block walker
// across corefileCacheHeal and corefileForwardHeal.
type corefileBlockSpec struct {
	directive          string
	knownSubdirectives map[string]bool
	// bareCommentAfterOpen places a bare line's trailing `# ...` comment after
	// `{` (inside the block) when true, or after `}` when false.
	bareCommentAfterOpen bool
	bareBodyLines        func(indent string) string
	transformInline      func(line string) string
	inlineMissing        func(headAndInner string) []string
	newBodyTracker       func(headAfterOpen string) corefileBodyTracker
}

type corefileBodyTracker interface {
	visitLine(line string) (rewritten string, lineChanged bool)
	injectBeforeClose(indent string) string
}

func trailingCorefileComment(line string) string {
	if codeEnd := commentStart(line); codeEnd < len(line) {
		if c := strings.TrimSpace(line[codeEnd:]); c != "" {
			return " " + c
		}
	}
	return ""
}

// healCorefileBlocks walks a Corefile line by line, locating every directive
// matching spec.directive and normalizing bare, inline `{ ... }`, and
// multi-line braced blocks using comment-stripped brace depth counting.
func healCorefileBlocks(corefile string, spec corefileBlockSpec) (string, bool) {
	lines := strings.Split(corefile, "\n")
	changed := false
	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		fields := strings.Fields(trimmed)
		if len(fields) == 0 || fields[0] != spec.directive {
			continue
		}
		indent := lines[i][:len(lines[i])-len(strings.TrimLeft(lines[i], " \t"))]
		code := strings.TrimSpace(stripCorefileComment(trimmed))
		open := strings.Index(code, "{")
		switch {
		case open < 0:
			comment := trailingCorefileComment(lines[i])
			openComment, closeComment := "", comment
			if spec.bareCommentAfterOpen {
				openComment, closeComment = comment, ""
			}
			lines[i] = indent + code + " {" + openComment + "\n" +
				spec.bareBodyLines(indent) +
				indent + "}" + closeComment
			changed = true
		case strings.LastIndex(code, "}") > open:
			closeCode := strings.LastIndex(code, "}")
			inner := code[open+1 : closeCode]
			prefix := strings.TrimSpace(code[:open])
			comment := trailingCorefileComment(lines[i])
			existing := splitCorefileInlineDirectives(inner, spec.knownSubdirectives)
			var sb strings.Builder
			sb.WriteString(indent + prefix + " {\n")
			for _, line := range existing {
				if spec.transformInline != nil {
					line = spec.transformInline(line)
				}
				sb.WriteString(indent + "    " + line + "\n")
			}
			for _, m := range spec.inlineMissing(inner) {
				sb.WriteString(indent + "    " + m + "\n")
			}
			sb.WriteString(indent + "}" + comment)
			lines[i] = sb.String()
			changed = true
		default:
			depth := strings.Count(code, "{") - strings.Count(code, "}")
			tracker := spec.newBodyTracker(code[open+1:])
			closeIdx := -1
			for j := i + 1; j < len(lines) && depth > 0; j++ {
				t := strings.TrimSpace(stripCorefileComment(lines[j]))
				depth += strings.Count(t, "{") - strings.Count(t, "}")
				if updated, lineChanged := tracker.visitLine(lines[j]); lineChanged {
					lines[j] = updated
					changed = true
				}
				if depth == 0 {
					closeIdx = j
				}
			}
			if closeIdx >= 0 {
				if inject := tracker.injectBeforeClose(indent); inject != "" {
					lines[closeIdx] = inject + lines[closeIdx]
					changed = true
				}
				i = closeIdx // skip past the handled block
			}
		}
	}
	if !changed {
		return corefile, false
	}
	return strings.Join(lines, "\n"), true
}

// corefileCacheHeal rewrites every cache directive in the Corefile
// that is missing a directive it should carry. Bare `cache 30`
// (optionally with zone args) expands to the success+denial block;
// an already-braced `cache 30 { ... }` block keeps its contents and
// only gains the directives it lacks — denial 9984 5 always, plus
// `serve_stale <dur> immediate` when serveStale is non-empty. A block
// that already declares a directive is untouched for it —
// idempotent by construction. Returns (rewritten, changed).
func corefileCacheHeal(corefile, serveStale string) (string, bool) {
	return healCorefileBlocks(corefile, corefileBlockSpec{
		directive:            "cache",
		knownSubdirectives:   cacheSubdirectives,
		bareCommentAfterOpen: true,
		bareBodyLines: func(indent string) string {
			return indent + "    " + corefileSuccessLine + "\n" +
				indent + "    " + corefileDenialDirective + "\n" +
				serveStaleLines(indent, serveStale)
		},
		transformInline: func(line string) string {
			if clamped, ok := clampDenialDirective(line); ok {
				return clamped
			}
			return line
		},
		inlineMissing: func(inner string) []string {
			return cacheBlockMissing(inner, serveStale)
		},
		newBodyTracker: func(string) corefileBodyTracker {
			m := cacheBlockMissingBody()
			if serveStale != "" {
				m.serveStale = true
			}
			return &cacheBodyTracker{missing: m, serveStale: serveStale}
		},
	})
}

type cacheBodyTracker struct {
	missing    cacheBlockMissingSet
	serveStale string
}

func (c *cacheBodyTracker) visitLine(line string) (string, bool) {
	t := strings.TrimSpace(stripCorefileComment(line))
	if t == "" {
		return line, false
	}
	f := strings.Fields(t)[0]
	if f == "denial" {
		c.missing.denial = false
		return clampCorefileDenialLine(line)
	}
	if f == "serve_stale" {
		c.missing.serveStale = false
	}
	return line, false
}

func (c *cacheBodyTracker) injectBeforeClose(indent string) string {
	var inject string
	if c.missing.denial {
		inject += indent + "    " + corefileDenialDirective + "\n"
	}
	if c.missing.serveStale {
		inject += serveStaleLines(indent, c.serveStale)
	}
	return inject
}

// cacheBlockMissingBody seeds the multi-line scan's missing-directive
// set: denial is always expected, serve_stale only when the knob is
// on (the caller flips the flag before the body scan).
type cacheBlockMissingSet struct {
	denial     bool
	serveStale bool
}

func cacheBlockMissingBody() cacheBlockMissingSet {
	return cacheBlockMissingSet{denial: true}
}

// cacheBlockMissing lists the directive strings an inline cache
// block body lacks, in stable emission order (denial, then
// serve_stale).
func cacheBlockMissing(inner, serveStale string) []string {
	missing := cacheBlockMissingBody()
	if serveStale != "" {
		missing.serveStale = true
	}
	for f := range strings.FieldsSeq(inner) {
		if f == "denial" {
			missing.denial = false
		} else if f == "serve_stale" {
			missing.serveStale = false
		}
	}
	var out []string
	if missing.denial {
		out = append(out, corefileDenialDirective)
	}
	if missing.serveStale {
		out = append(out, "serve_stale "+serveStale+" immediate")
	}
	return out
}

// clampDenialDirective clamps denial <size> (no explicit TTL, defaulting to
// cache maxTTL), denial <size> <ttl> (> 5s -> 5s), and any optional 3rd arg
// minttl (> min(ttl, 5)) down to safe <= 5s negative caching limits.
func clampDenialDirective(directive string) (string, bool) {
	fields := strings.Fields(directive)
	if len(fields) < 2 || fields[0] != "denial" {
		return directive, false
	}
	size, serr := strconv.Atoi(fields[1])
	if serr != nil {
		return directive, false
	}
	if len(fields) == 2 {
		if size == 0 {
			return directive, false
		}
		fields = append(fields, strconv.Itoa(corefileMaxDenialTTL))
		return strings.Join(fields, " "), true
	}
	ttl, err := strconv.Atoi(fields[2])
	if err != nil {
		return directive, false
	}
	changed := false
	if ttl > corefileMaxDenialTTL {
		fields[2] = strconv.Itoa(corefileMaxDenialTTL)
		ttl = corefileMaxDenialTTL
		changed = true
	}
	if len(fields) >= 4 {
		if minTTL, merr := strconv.Atoi(fields[3]); merr == nil {
			capTTL := min(ttl, corefileMaxDenialTTL)
			if minTTL > capTTL {
				fields[3] = strconv.Itoa(capTTL)
				changed = true
			}
		}
	}
	if !changed {
		return directive, false
	}
	return strings.Join(fields, " "), true
}

// clampCorefileDenialLine clamps a multi-line Corefile denial line while
// preserving leading indentation and any trailing `# ...` comment.
func clampCorefileDenialLine(line string) (string, bool) {
	codeEnd := commentStart(line)
	codePart := line[:codeEnd]
	commentPart := ""
	if codeEnd < len(line) {
		commentPart = " " + strings.TrimSpace(line[codeEnd:])
	}
	indentLen := len(codePart) - len(strings.TrimLeft(codePart, " \t"))
	indent := codePart[:indentLen]
	clamped, ok := clampDenialDirective(strings.TrimSpace(codePart))
	if !ok {
		return line, false
	}
	return indent + clamped + commentPart, true
}

// serveStaleLines renders the serve_stale directive as indented
// Corefile lines (each ending in \n) for the bare and multi-line
// forms, or "" when the knob is off.
func serveStaleLines(indent, serveStale string) string {
	if serveStale == "" {
		return ""
	}
	return indent + "    serve_stale " + serveStale + " immediate\n"
}

// corefileForwardHeal ensures every `forward` directive carries a
// `max_concurrent <N>` option (P1.7a) — the forward plugin's
// concurrency cap whose overflow shows up as
// coredns_forward_max_concurrent_rejects_total, the metric
// coredns-forward-saturation watches. A forward line without an
// options block gains a multi-line `{ ... }` block with the option
// on its own indented line; an existing one-line `{ ... }` block is
// always expanded to multi-line (the Caddyfile parser requires a
// newline after `{`, even when the block is otherwise complete).
// In either case max_concurrent is added only when no
// `max_concurrent` token is already present — a declared value is
// never fought (same idempotence rule as the cache heal; a
// GitOps-pinned different value is respected and the Flux patch
// gate stops any ping-pong). maxConcurrent is the validated
// COREDNS_FORWARD_MAX_CONCURRENT value — always a positive integer
// string, so the injected Corefile can never be malformed by this
// path.
func corefileForwardHeal(corefile, maxConcurrent string) (string, bool) {
	directive := "max_concurrent " + maxConcurrent
	return healCorefileBlocks(corefile, corefileBlockSpec{
		directive:          "forward",
		knownSubdirectives: forwardSubdirectives,
		bareBodyLines: func(indent string) string {
			return indent + "    " + directive + "\n"
		},
		inlineMissing: func(inner string) []string {
			if fieldsHave(inner, "max_concurrent") {
				return nil
			}
			return []string{directive}
		},
		newBodyTracker: func(headAfterOpen string) corefileBodyTracker {
			return &forwardBodyTracker{
				directive: directive,
				found:     fieldsHave(headAfterOpen, "max_concurrent"),
			}
		},
	})
}

type forwardBodyTracker struct {
	directive string
	found     bool
}

func (f *forwardBodyTracker) visitLine(line string) (string, bool) {
	if !f.found {
		t := strings.TrimSpace(stripCorefileComment(line))
		if len(t) > 0 && strings.Fields(t)[0] == "max_concurrent" {
			f.found = true
		}
	}
	return line, false
}

func (f *forwardBodyTracker) injectBeforeClose(indent string) string {
	if f.found {
		return ""
	}
	return indent + "    " + f.directive + "\n"
}

// fieldsHave reports whether any whitespace-separated field of s
// equals want — the directive-presence check for forward-block
// options (max_concurrent appears as a bare token).
func fieldsHave(s, want string) bool {
	for f := range strings.FieldsSeq(s) {
		if f == want {
			return true
		}
	}
	return false
}

// stripCorefileComment cuts a Corefile line at its first `#` —
// everything from there on is a comment (coredns has no escape for a
// literal # in directive syntax, so the cut is unconditional).
func stripCorefileComment(line string) string {
	if i := strings.Index(line, "#"); i >= 0 {
		return line[:i]
	}
	return line
}

func commentStart(line string) int {
	if i := strings.Index(line, "#"); i >= 0 {
		return i
	}
	return len(line)
}

var (
	cacheSubdirectives = map[string]bool{
		"success": true, "denial": true, "serve_stale": true,
		"prefetch": true, "keepttl": true, "disable": true,
	}
	forwardSubdirectives = map[string]bool{
		"except": true, "force_tcp": true, "prefer_udp": true,
		"expire": true, "max_fails": true, "health_check": true,
		"policy": true, "max_concurrent": true, "tls": true,
		"tls_servername": true,
	}
)

// splitCorefileInlineDirectives splits a single-line `{ ... }` inner body
// at recognized Corefile subdirective boundaries so multi-directive inline
// blocks expand into valid multi-line Caddyfile syntax.
func splitCorefileInlineDirectives(inner string, known map[string]bool) []string {
	fields := strings.Fields(inner)
	if len(fields) == 0 {
		return nil
	}
	var out []string
	var cur []string
	for _, f := range fields {
		if len(cur) > 0 && known[f] && !(len(cur) == 1 && cur[0] == "disable") {
			out = append(out, strings.Join(cur, " "))
			cur = cur[:0]
		}
		cur = append(cur, f)
	}
	if len(cur) > 0 {
		out = append(out, strings.Join(cur, " "))
	}
	return out
}
