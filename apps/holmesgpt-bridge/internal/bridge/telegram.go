// telegram.go — single-pass Telegram Markdown->HTML renderer, UTF-16 bounded
// formatter, pacing, retry-after handling, and delivery fallback.
package bridge

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/logx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

const (
	telegramMaxUTF16 = 4096
	titleMaxUTF16    = 200
	clusterMaxUTF16  = 64
)

// UTF16Len returns the number of UTF-16 code units (Telegram Bot API length limit).
func UTF16Len(s string) int {
	n := 0
	for _, r := range s {
		n += utf16.RuneLen(r)
	}
	return n
}

func truncatePrefixUTF16(text string, maxUnits int, suffix string) string {
	if maxUnits <= 0 {
		return ""
	}
	sufUnits := UTF16Len(suffix)
	target := maxUnits - sufUnits
	used := 0
	cut := 0
	withinTarget := true
	for idx := 0; idx < len(text); {
		r, size := utf8.DecodeRuneInString(text[idx:])
		rl := utf16.RuneLen(r)
		if withinTarget && used+rl <= target {
			cut = idx + size
		} else {
			withinTarget = false
		}
		used += rl
		if used > maxUnits && sufUnits >= maxUnits {
			return ""
		}
		if used > maxUnits {
			return text[:cut] + suffix
		}
		idx += size
	}
	return text
}

func escapedUTF16Len(s string) int {
	n := 0
	for _, r := range s {
		switch r {
		case '<', '>':
			n += 4 // &lt; &gt;
		case '&':
			n += 5 // &amp;
		case '"', '\'':
			n += 5 // &#34; &#39;
		default:
			n += utf16.RuneLen(r)
		}
	}
	return n
}

func isEntityChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '#'
}

func extractTagName(tag string) (name string, isClose bool) {
	if len(tag) < 3 {
		return "", false
	}
	start := 1
	if tag[1] == '/' {
		isClose = true
		start = 2
	}
	end := start
	for end < len(tag)-1 && ((tag[end] >= 'a' && tag[end] <= 'z') || (tag[end] >= 'A' && tag[end] <= 'Z') || (tag[end] >= '0' && tag[end] <= '9')) {
		end++
	}
	return strings.ToLower(tag[start:end]), isClose
}

// truncateHTMLUTF16 truncates a single rendered Telegram HTML chunk to at most
// maxUnits UTF-16 code units without splitting HTML tags, HTML entities, or
// UTF-16 surrogate pairs, and closes any remaining open HTML tags in LIFO order.
// Unclosed tags that received zero inner content are rewound rather than emitted
// as empty shells (e.g., <pre><code></code></pre> or <b></b>).
func truncateHTMLUTF16(s string, maxUnits int) string {
	if maxUnits <= 0 {
		return ""
	}
	if UTF16Len(s) <= maxUnits {
		return s
	}

	type openTag struct {
		name       string
		closeLen   int
		bufOffset  int
		hasContent bool
	}

	out := make([]byte, 0, min(len(s), maxUnits*2))
	var stack []openTag
	used := 0
	closeCost := 0

	for i := 0; i < len(s); {
		if s[i] == '<' {
			if end := strings.IndexByte(s[i:], '>'); end > 0 {
				tag := s[i : i+end+1]
				tagUTF16 := UTF16Len(tag)
				name, isClose := extractTagName(tag)
				if name != "" {
					if isClose {
						if len(stack) > 0 && stack[len(stack)-1].name == name {
							top := stack[len(stack)-1]
							stack = stack[:len(stack)-1]
							closeCost -= top.closeLen
							out = append(out, tag...)
							used += tagUTF16
							if top.hasContent && len(stack) > 0 {
								stack[len(stack)-1].hasContent = true
							}
							i += end + 1
							continue
						}
					} else {
						closeLen := len(name) + 3 // "</" + name + ">"
						if used+tagUTF16+closeCost+closeLen > maxUnits {
							break
						}
						stack = append(stack, openTag{
							name:      name,
							closeLen:  closeLen,
							bufOffset: len(out),
						})
						closeCost += closeLen
						out = append(out, tag...)
						used += tagUTF16
						i += end + 1
						continue
					}
				}
			}
		}

		if s[i] == '&' {
			limit := min(len(s), i+10)
			semi := -1
			for j := i + 1; j < limit; j++ {
				if s[j] == ';' {
					if j > i+1 {
						semi = j - i
					}
					break
				}
				if !isEntityChar(s[j]) {
					break
				}
			}
			if semi > 0 {
				ent := s[i : i+semi+1]
				entUTF16 := len(ent)
				if used+entUTF16+closeCost > maxUnits {
					break
				}
				out = append(out, ent...)
				used += entUTF16
				if len(stack) > 0 {
					stack[len(stack)-1].hasContent = true
				}
				i += semi + 1
				continue
			}
		}

		r, size := utf8.DecodeRuneInString(s[i:])
		rUTF16 := utf16.RuneLen(r)
		if used+rUTF16+closeCost > maxUnits {
			break
		}
		out = append(out, s[i:i+size]...)
		used += rUTF16
		if len(stack) > 0 {
			stack[len(stack)-1].hasContent = true
		}
		i += size
	}

	for len(stack) > 0 {
		top := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if !top.hasContent {
			out = out[:top.bufOffset]
			continue
		}
		if len(stack) > 0 {
			stack[len(stack)-1].hasContent = true
		}
		out = append(out, "</"...)
		out = append(out, top.name...)
		out = append(out, '>')
	}

	return string(out)
}

var (
	headingMDRE = regexp.MustCompile(`^\s{0,3}#{1,6}\s+(.+?)\s*$`)
	sectionMDRE = regexp.MustCompile(`^\s*(?:(?:#{1,6}\s*|\*\*)?(\d+)\.\s*(.+?)(?:\*\*)?:?\s*|\*\*(\d+\.\s*.+?)\*\*:?\s*)$`)
	bulletMDRE  = regexp.MustCompile(`^\s*[-*]\s+(.*)$`)
	quoteMDRE   = regexp.MustCompile(`^\s*>\s?(.*)$`)
	hrMDRE      = regexp.MustCompile(`^\s*(?:[-*_]\s*){3,}$`)
	tableSepRE  = regexp.MustCompile(`^\s*\|?(?:\s*:?-+:?\s*\|)+\s*:?-+:?\s*\|?\s*$`)
)

func sectionIcon(heading string) string {
	low := strings.ToLower(heading)
	for _, pair := range [][2]string{
		{"root cause", "🔍"},
		{"suspected commit", "🧬"},
		{"live drift", "🧬"},
		{"runbook", "📖"},
		{"rollback", "🛠"},
		{"manual check", "🛠"},
	} {
		if strings.Contains(low, pair[0]) {
			return pair[1]
		}
	}
	return "▸"
}

func isWordChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func inlineMDToHTML(line string, allowBold bool) string {
	var out strings.Builder
	for i := 0; i < len(line); {
		switch line[i] {
		case '`':
			if end := strings.IndexByte(line[i+1:], '`'); end >= 0 {
				code := line[i+1 : i+1+end]
				out.WriteString("<code>")
				out.WriteString(html.EscapeString(code))
				out.WriteString("</code>")
				i += end + 2
				continue
			}
		case '[':
			if closeBr := strings.IndexByte(line[i+1:], ']'); closeBr >= 0 {
				afterBr := i + 1 + closeBr + 1
				if afterBr < len(line) && line[afterBr] == '(' {
					if closePar := strings.IndexByte(line[afterBr+1:], ')'); closePar >= 0 {
						linkURL := line[afterBr+1 : afterBr+1+closePar]
						if (strings.HasPrefix(linkURL, "http://") || strings.HasPrefix(linkURL, "https://")) && !strings.ContainsAny(linkURL, " \t\n") {
							linkText := line[i+1 : i+1+closeBr]
							out.WriteString(`<a href="` + html.EscapeString(linkURL) + `">` + html.EscapeString(linkText) + `</a>`)
							i = afterBr + 1 + closePar + 1
							continue
						}
					}
				}
			}
		case '*':
			if i+1 < len(line) && line[i+1] == '*' {
				if end := strings.Index(line[i+2:], "**"); end >= 0 {
					inner := html.EscapeString(line[i+2 : i+2+end])
					if allowBold {
						out.WriteString("<b>" + inner + "</b>")
					} else {
						out.WriteString(inner)
					}
					i += end + 4
					continue
				}
			} else if i == 0 || !isWordChar(line[i-1]) {
				if end := strings.IndexByte(line[i+1:], '*'); end > 0 {
					after := i + 1 + end + 1
					if after >= len(line) || !isWordChar(line[after]) {
						inner := html.EscapeString(line[i+1 : i+1+end])
						out.WriteString("<i>" + inner + "</i>")
						i = after
						continue
					}
				}
			}
		}
		switch b := line[i]; b {
		case '<':
			out.WriteString("&lt;")
		case '>':
			out.WriteString("&gt;")
		case '&':
			out.WriteString("&amp;")
		case '"':
			out.WriteString("&#34;")
		case '\'':
			out.WriteString("&#39;")
		default:
			out.WriteByte(b)
		}
		i++
	}
	return out.String()
}

// parseMarkdownHTMLChunks renders Markdown into Telegram HTML chunks in a
// single pass. When maxUTF16 > 0, scanning stops immediately once accumulated
// output (prefixUTF16 + rendered chunks + newline separators) exceeds maxUTF16.
func parseMarkdownHTMLChunks(text string, prefixUTF16, maxUTF16 int) (chunks []string, totalUTF16 int, exceeded bool) {
	const (
		preOverhead   = len("<pre><code>") + len("</code></pre>")
		quoteOverhead = len("<blockquote>") + len("</blockquote>")
	)

	totalUTF16 = prefixUTF16
	emitChunk := func(c string) bool {
		if len(chunks) > 0 {
			totalUTF16++
		}
		chunks = append(chunks, c)
		totalUTF16 += UTF16Len(c)
		return maxUTF16 > 0 && totalUTF16 > maxUTF16
	}

	var quoteBuf []string
	quoteUnits := 0
	proseHasLines := false
	lastProseEmpty := false

	flushQuote := func() bool {
		if len(quoteBuf) == 0 {
			return false
		}
		c := "<blockquote>" + strings.Join(quoteBuf, "\n") + "</blockquote>"
		quoteBuf = nil
		quoteUnits = 0
		proseHasLines = true
		lastProseEmpty = false
		return emitChunk(c)
	}

	emitProse := func(c string) bool {
		proseHasLines = true
		lastProseEmpty = c == ""
		return emitChunk(c)
	}

	var codeBuf []string
	codeUnits := 0
	inCode := false
	codeFenceLen := 0

	flushCode := func() bool {
		c := "<pre><code>" + html.EscapeString(strings.Join(codeBuf, "\n")) + "</code></pre>"
		codeBuf = nil
		codeUnits = 0
		return emitChunk(c)
	}

	for line := range strings.SplitSeq(text, "\n") {
		trimmedLeft := strings.TrimLeft(line, " \t")
		if n := leadingBacktickFence(trimmedLeft); n > 0 {
			if inCode {
				if n >= codeFenceLen && strings.TrimSpace(trimmedLeft[n:]) == "" {
					inCode = false
					codeFenceLen = 0
					proseHasLines = false
					lastProseEmpty = false
					if flushCode() {
						return chunks, totalUTF16, true
					}
					continue
				}
			} else {
				if flushQuote() {
					return chunks, totalUTF16, true
				}
				inCode = true
				codeFenceLen = n
				proseHasLines = false
				lastProseEmpty = false
				continue
			}
		}
		if inCode {
			if len(codeBuf) > 0 {
				codeUnits++
			}
			codeBuf = append(codeBuf, line)
			if maxUTF16 > 0 {
				codeUnits += escapedUTF16Len(line)
				sep := 0
				if len(chunks) > 0 {
					sep = 1
				}
				if totalUTF16+sep+preOverhead+codeUnits > maxUTF16 {
					_ = flushCode()
					return chunks, totalUTF16, true
				}
			}
			continue
		}

		if q := quoteMDRE.FindStringSubmatch(line); q != nil {
			qHTML := inlineMDToHTML(q[1], true)
			if len(quoteBuf) > 0 {
				quoteUnits++
			}
			quoteBuf = append(quoteBuf, qHTML)
			if maxUTF16 > 0 {
				quoteUnits += UTF16Len(qHTML)
				sep := 0
				if len(chunks) > 0 {
					sep = 1
				}
				if totalUTF16+sep+quoteOverhead+quoteUnits > maxUTF16 {
					_ = flushQuote()
					return chunks, totalUTF16, true
				}
			}
			continue
		}
		if flushQuote() {
			return chunks, totalUTF16, true
		}
		if tableSepRE.MatchString(line) {
			continue
		}
		if sec := sectionMDRE.FindStringSubmatch(line); sec != nil {
			titleTxt := sec[3]
			if sec[1] != "" && sec[2] != "" {
				titleTxt = sec[1] + ". " + sec[2]
			}
			if proseHasLines && !lastProseEmpty {
				if emitProse("") {
					return chunks, totalUTF16, true
				}
			}
			if emitProse(sectionIcon(titleTxt) + " <b>" + inlineMDToHTML(titleTxt, false) + "</b>") {
				return chunks, totalUTF16, true
			}
			continue
		}
		if h := headingMDRE.FindStringSubmatch(line); h != nil {
			if proseHasLines && !lastProseEmpty {
				if emitProse("") {
					return chunks, totalUTF16, true
				}
			}
			if emitProse(sectionIcon(h[1]) + " <b>" + inlineMDToHTML(h[1], false) + "</b>") {
				return chunks, totalUTF16, true
			}
			continue
		}
		if b := bulletMDRE.FindStringSubmatch(line); b != nil {
			if emitProse("• " + inlineMDToHTML(b[1], true)) {
				return chunks, totalUTF16, true
			}
			continue
		}
		if hrMDRE.MatchString(line) {
			if emitProse("───────────────") {
				return chunks, totalUTF16, true
			}
			continue
		}
		stripped := strings.TrimSpace(line)
		if strings.HasPrefix(stripped, "|") && strings.HasSuffix(stripped, "|") && strings.Count(stripped, "|") >= 2 {
			rawCells := strings.Split(strings.Trim(stripped, "|"), "|")
			var cells []string
			for _, c := range rawCells {
				if ct := strings.TrimSpace(c); ct != "" {
					cells = append(cells, inlineMDToHTML(ct, true))
				}
			}
			if len(cells) > 0 {
				if emitProse("• " + strings.Join(cells, " · ")) {
					return chunks, totalUTF16, true
				}
				continue
			}
		}
		if emitProse(inlineMDToHTML(line, true)) {
			return chunks, totalUTF16, true
		}
	}

	if inCode {
		_ = flushCode()
	} else {
		_ = flushQuote()
	}
	return chunks, totalUTF16, maxUTF16 > 0 && totalUTF16 > maxUTF16
}

// MarkdownToTelegramHTML converts HolmesGPT Markdown analysis into Telegram HTML.
func MarkdownToTelegramHTML(text string) string {
	chunks, _, _ := parseMarkdownHTMLChunks(text, 0, 0)
	return strings.Join(chunks, "\n")
}

// FormatTelegramHTML formats header + Markdown->HTML body bounded to 4096 UTF-16 code units.
func FormatTelegramHTML(title, cluster, body string, fallback bool) string {
	icon := "🤖"
	if fallback {
		icon = "⚠️"
	}
	c := strings.TrimSpace(cluster)
	if c == "" {
		c = "unknown"
	}
	safeCluster := truncatePrefixUTF16(c, clusterMaxUTF16, "...")
	safeTitle := truncatePrefixUTF16(strings.TrimSpace(title), titleMaxUTF16, "...")
	mkHeader := func(t string) string {
		return fmt.Sprintf("%s <b>HolmesGPT SRE</b> · <b>[%s]</b>\n📌 <b>%s</b>",
			icon, html.EscapeString(safeCluster), html.EscapeString(t))
	}

	header := mkHeader(safeTitle)
	prefix := header + "\n\n"
	prefixUnits := UTF16Len(prefix)
	const suffix = "\n…"
	suffixUnits := UTF16Len(suffix)

	if prefixUnits+suffixUnits >= telegramMaxUTF16 {
		safeTitle = truncatePrefixUTF16(safeTitle, 40, "...")
		prefix = mkHeader(safeTitle) + "\n\n"
		prefixUnits = UTF16Len(prefix)
		if prefixUnits+suffixUnits >= telegramMaxUTF16 {
			return truncatePrefixUTF16(icon+" HolmesGPT SRE — alert", telegramMaxUTF16, "")
		}
	}

	rawBody := strings.TrimSpace(body)
	chunks, _, exceeded := parseMarkdownHTMLChunks(rawBody, prefixUnits, telegramMaxUTF16)
	if !exceeded {
		return prefix + strings.Join(chunks, "\n")
	}

	budget := telegramMaxUTF16 - prefixUnits - suffixUnits
	kept := make([]string, 0, len(chunks))
	used := 0
	for _, chunk := range chunks {
		sep := 0
		if len(kept) > 0 {
			sep = 1
		}
		cLen := UTF16Len(chunk)
		if used+sep+cLen <= budget {
			kept = append(kept, chunk)
			used += sep + cLen
			continue
		}
		rem := budget - used - sep
		if rem > 0 {
			if trunc := truncateHTMLUTF16(chunk, rem); strings.TrimSpace(trunc) != "" {
				kept = append(kept, trunc)
			}
		}
		break
	}
	for len(kept) > 0 && kept[len(kept)-1] == "" {
		kept = kept[:len(kept)-1]
	}
	if len(kept) == 0 {
		return prefix + "…"
	}
	return prefix + strings.Join(kept, "\n") + suffix
}

// FormatTelegramPlain formats plain-text fallback bounded to 4096 UTF-16 code units.
func FormatTelegramPlain(title, cluster, body string, fallback bool) string {
	icon := "🤖"
	if fallback {
		icon = "⚠️"
	}
	c := strings.TrimSpace(cluster)
	if c == "" {
		c = "unknown"
	}
	safeCluster := truncatePrefixUTF16(c, clusterMaxUTF16, "...")
	safeTitle := truncatePrefixUTF16(strings.TrimSpace(title), titleMaxUTF16, "...")
	header := fmt.Sprintf("%s HolmesGPT SRE · [%s]\n📌 %s\n\n", icon, safeCluster, safeTitle)
	rawBody := strings.TrimSpace(body)
	if UTF16Len(header+rawBody) <= telegramMaxUTF16 {
		return header + rawBody
	}
	budget := telegramMaxUTF16 - UTF16Len(header)
	return header + truncatePrefixUTF16(rawBody, budget, "...")
}

func (b *Bridge) paceTelegram(ctx context.Context) error {
	interval := b.cfg.TelegramMinInterval
	if interval <= 0 {
		return nil
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		b.tgMu.Lock()
		if err := ctx.Err(); err != nil {
			b.tgMu.Unlock()
			return err
		}
		now := b.now()
		if b.lastTelegramSent.IsZero() || !b.lastTelegramSent.Add(interval).After(now) {
			b.lastTelegramSent = now
			b.tgMu.Unlock()
			return nil
		}
		wait := b.lastTelegramSent.Add(interval).Sub(now)
		b.tgMu.Unlock()

		if err := timex.SleepContext(ctx, wait); err != nil {
			return err
		}
	}
}

func (b *Bridge) extractTelegramRetryAfter(hdr http.Header, body []byte) time.Duration {
	var ra time.Duration
	var parsed struct {
		Parameters struct {
			RetryAfter *float64 `json:"retry_after"`
		} `json:"parameters"`
	}
	if json.Unmarshal(body, &parsed, json.MatchCaseInsensitiveNames(true)) == nil && parsed.Parameters.RetryAfter != nil && *parsed.Parameters.RetryAfter >= 0 {
		ra = time.Duration(*parsed.Parameters.RetryAfter * float64(time.Second))
	}
	if ra <= 0 {
		ra = parseRetryAfterHeader(hdr, b.now())
	}
	if ra <= 0 {
		ra = 5 * time.Second
	}
	return min(ra, b.cfg.TelegramMaxRetryAfter)
}

func jitteredDuration(base time.Duration) time.Duration {
	if base <= 0 {
		return 0
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return base
	}
	// Uniform +0%..+25% jitter (never shortens retry_after).
	maxExtra := max(int64(1), int64(base/4))
	extra := int64(binary.LittleEndian.Uint64(b[:]) % uint64(maxExtra))
	return base + time.Duration(extra)
}

func isTransientTelegramNetErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func (b *Bridge) sendTelegramMessage(ctx context.Context, text, parseMode string) error {
	if b.cfg.TelegramBotToken == "" {
		return errors.New("TELEGRAM_BOT_TOKEN is empty")
	}
	payload := map[string]any{
		"chat_id":                  b.cfg.TelegramChatID,
		"text":                     text,
		"disable_web_page_preview": true,
	}
	if parseMode != "" {
		payload["parse_mode"] = parseMode
	}
	if tidRaw := strings.TrimSpace(b.cfg.TelegramThreadID); tidRaw != "" {
		if tid, err := strconv.ParseInt(tidRaw, 10, 64); err == nil {
			payload["message_thread_id"] = tid
		} else {
			logx.For("holmesgpt-bridge").Warn("ignoring non-numeric TELEGRAM_THREAD_ID", "telegram_thread_id", RedactSensitiveText(tidRaw))
		}
	}
	raw, _ := json.Marshal(payload)
	url := b.cfg.TelegramAPIBase + "/bot" + b.cfg.TelegramBotToken + "/sendMessage"

	const maxAttempts = 3
	transientBackoff := [2]time.Duration{250 * time.Millisecond, 750 * time.Millisecond}
	for attempt := range maxAttempts {
		if err := b.paceTelegram(ctx); err != nil {
			return err
		}
		reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, url, bytes.NewReader(raw))
		if err != nil {
			cancel()
			return httpx.StripURLError(err)
		}
		req.Header.Set("Content-Type", "application/json")
		tgClient := b.tgClient
		if tgClient == nil {
			tgClient = b.client
		}
		resp, err := tgClient.Do(req) //nolint:bodyclose // closed via httpx.DrainAndClose
		if err != nil {
			cancel()
			cleanErr := httpx.StripURLError(err)
			if attempt < maxAttempts-1 && ctx.Err() == nil && isTransientTelegramNetErr(cleanErr) {
				if serr := timex.SleepContext(ctx, jitteredDuration(transientBackoff[attempt])); serr != nil {
					return serr
				}
				continue
			}
			return cleanErr
		}
		body, truncated, readErr := httpx.ReadBounded(resp.Body, 64<<10)
		httpx.DrainAndClose(resp.Body, 64<<10)
		cancel()

		if resp.StatusCode == http.StatusTooManyRequests {
			ra := b.extractTelegramRetryAfter(resp.Header, body)
			if attempt < maxAttempts-1 {
				wait := min(jitteredDuration(ra), b.cfg.TelegramMaxRetryAfter)
				if err := timex.SleepContext(ctx, wait); err != nil {
					return err
				}
				continue
			}
			return &RateLimitError{Msg: "telegram HTTP 429: " + truncateRunes(RedactSensitiveText(string(body)), 200), RetryAfter: ra}
		}
		if resp.StatusCode >= 500 && resp.StatusCode <= 599 && attempt < maxAttempts-1 && ctx.Err() == nil {
			if serr := timex.SleepContext(ctx, jitteredDuration(transientBackoff[attempt])); serr != nil {
				return serr
			}
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			msg := fmt.Sprintf("telegram HTTP %d: %s", resp.StatusCode, truncateRunes(RedactSensitiveText(string(body)), 200))
			if resp.StatusCode == http.StatusBadRequest && parseMode != "" && isTelegramParseEntityError(string(body)) {
				return &telegramParseError{msg: msg}
			}
			return errors.New(msg)
		}
		if readErr != nil {
			return fmt.Errorf("telegram response read: %w", readErr)
		}
		if truncated {
			return fmt.Errorf("telegram response exceeds max size (%d bytes)", 64<<10)
		}
		var tgResp struct {
			OK          bool   `json:"ok"`
			Description string `json:"description"`
		}
		if err := json.Unmarshal(body, &tgResp, json.MatchCaseInsensitiveNames(true)); err != nil {
			return fmt.Errorf("telegram invalid JSON response: %w", err)
		}
		if !tgResp.OK {
			desc := RedactSensitiveText(strings.TrimSpace(tgResp.Description))
			if desc == "" {
				desc = truncateRunes(RedactSensitiveText(string(body)), 200)
			}
			msg := "telegram API returned ok=false: " + desc
			if parseMode != "" && isTelegramParseEntityError(tgResp.Description) {
				return &telegramParseError{msg: msg}
			}
			return errors.New(msg)
		}
		return nil
	}
	return errors.New("telegram send failed: exhausted retry attempts")
}

func buildFallbackBody(reason, alertSummary, offlineRunbook string) string {
	redactedReason := RedactSensitiveText(reason)
	var sb strings.Builder
	fmt.Fprintf(&sb, "> HolmesGPT triage unavailable (`%s`)\n> Direct alert was preserved.", redactedReason)
	if s := strings.TrimSpace(RedactSensitiveText(alertSummary)); s != "" {
		sb.WriteString("\n\n### Alert Details\n")
		sb.WriteString(s)
	}
	if rb := strings.TrimSpace(RedactSensitiveText(offlineRunbook)); rb != "" {
		rbRunes := []rune(rb)
		if len(rbRunes) > offlineRunbookMaxChars {
			rb = strings.TrimSpace(string(rbRunes[:offlineRunbookMaxChars-3])) + "..."
		}
		fence := codeFenceFor(rb)
		sb.WriteString("\n\n📖 Offline Runbook:\n")
		sb.WriteString(fence)
		sb.WriteByte('\n')
		sb.WriteString(rb)
		sb.WriteByte('\n')
		sb.WriteString(fence)
	}
	sb.WriteString("\n\n### Quick Manual Checks\n```\nflux get ks,hr -A\nkubectl get events -A --sort-by=.lastTimestamp | tail -n 30\n```")
	return sb.String()
}

type telegramParseError struct {
	msg string
}

func (e *telegramParseError) Error() string { return e.msg }

func isTelegramParseEntityError(raw string) bool {
	low := strings.ToLower(raw)
	return strings.Contains(low, "parse entities") || strings.Contains(low, "can't parse")
}

func (b *Bridge) sendTelegramWithFallback(ctx context.Context, title, body string, isFallback bool) error {
	sendCtx, cancel := context.WithTimeout(ctx, defaultTelegramSendDeadline)
	defer cancel()
	htmlMsg := FormatTelegramHTML(title, b.cfg.ClusterName, body, isFallback)
	if terr := b.sendTelegramMessage(sendCtx, htmlMsg, "HTML"); terr != nil {
		var parseErr *telegramParseError
		if !errors.As(terr, &parseErr) {
			b.recordTelegramDeliveryFailure()
			return terr
		}
		plainMsg := FormatTelegramPlain(title, b.cfg.ClusterName, body, isFallback)
		if perr := b.sendTelegramMessage(sendCtx, plainMsg, ""); perr != nil {
			b.recordTelegramDeliveryFailure()
			return perr
		}
	}
	b.recordTelegramDeliverySuccess()
	return nil
}
