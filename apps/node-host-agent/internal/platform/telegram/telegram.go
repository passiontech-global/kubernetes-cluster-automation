// telegram.go — lightweight Telegram Bot API HTML notification sender
// shared by one-shot ops subcommands (kine-backup, dr-verify).
package telegram

import (
	"bytes"
	"context"
	json "encoding/json/v2"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const (
	defaultAPIBase  = "https://api.telegram.org"
	maxMessageRunes = 4096
	maxSendAttempts = 3
)

var (
	defaultHTTPOnce   sync.Once
	defaultHTTPClient *http.Client
)

func sharedHTTPClient() *http.Client {
	defaultHTTPOnce.Do(func() {
		defaultHTTPClient = &http.Client{
			Timeout:   15 * time.Second,
			Transport: httpx.PooledTransport(2, nil),
		}
	})
	return defaultHTTPClient
}

// EscapeHTML escapes &, <, >, and " for Telegram HTML parse_mode.
func EscapeHTML(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")
	return r.Replace(s)
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	if maxRunes <= 3 {
		var b strings.Builder
		n := 0
		for _, r := range s {
			if n >= maxRunes {
				break
			}
			b.WriteRune(r)
			n++
		}
		return b.String()
	}
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n >= maxRunes-3 {
			break
		}
		b.WriteRune(r)
		n++
	}
	b.WriteString("...")
	return b.String()
}

func truncateHTML(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	if maxRunes <= 6 {
		return truncateRunes(s, maxRunes)
	}

	var b strings.Builder
	var openTags []string
	used := 0
	reserved := 0 // runes needed to close openTags

	closeTagLen := func(name string) int {
		return 3 + utf8.RuneCountInString(name) // "</" + name + ">"
	}

	for i := 0; i < len(s); {
		if s[i] == '<' {
			end := strings.IndexByte(s[i+1:], '>')
			if end >= 0 {
				tag := s[i : i+1+end+1]
				// Ensure no nested '<' inside malformed tag.
				if !strings.ContainsRune(tag[1:len(tag)-1], '<') {
					tagRunes := utf8.RuneCountInString(tag)
					inner := strings.TrimSpace(tag[1 : len(tag)-1])
					isClose := strings.HasPrefix(inner, "/")
					isSelfClose := strings.HasSuffix(inner, "/")
					namePart := strings.TrimSpace(strings.TrimPrefix(inner, "/"))
					if sp := strings.IndexAny(namePart, " \t\r\n/"); sp >= 0 {
						namePart = namePart[:sp]
					}
					tagName := strings.ToLower(namePart)
					if isClose && tagName != "" {
						// Pop matching open tag if present.
						popIdx := -1
						for k := len(openTags) - 1; k >= 0; k-- {
							if openTags[k] == tagName {
								popIdx = k
								break
							}
						}
						popSaved := 0
						if popIdx >= 0 {
							for k := popIdx; k < len(openTags); k++ {
								popSaved += closeTagLen(openTags[k])
							}
						}
						if used+tagRunes+(reserved-popSaved)+3 > maxRunes {
							break
						}
						b.WriteString(tag)
						used += tagRunes
						if popIdx >= 0 {
							openTags = openTags[:popIdx]
							reserved -= popSaved
						}
						i += len(tag)
						continue
					}
					if !isClose && !isSelfClose && tagName != "" && tagName != "br" {
						needClose := closeTagLen(tagName)
						if used+tagRunes+reserved+needClose+3 > maxRunes {
							break
						}
						b.WriteString(tag)
						used += tagRunes
						openTags = append(openTags, tagName)
						reserved += needClose
						i += len(tag)
						continue
					}
					if used+tagRunes+reserved+3 > maxRunes {
						break
					}
					b.WriteString(tag)
					used += tagRunes
					i += len(tag)
					continue
				}
			}
			// Incomplete '<' without '>' — stop before it so no broken tag is sent.
			break
		}

		if s[i] == '&' {
			if semi := strings.IndexByte(s[i+1:], ';'); semi >= 0 && semi <= 12 {
				ent := s[i : i+1+semi+1]
				if !strings.ContainsAny(ent, "< \t\r\n") {
					entRunes := utf8.RuneCountInString(ent)
					if used+entRunes+reserved+3 > maxRunes {
						break
					}
					b.WriteString(ent)
					used += entRunes
					i += len(ent)
					continue
				}
			}
		}

		r, size := utf8.DecodeRuneInString(s[i:])
		if used+1+reserved+3 > maxRunes {
			break
		}
		b.WriteRune(r)
		used++
		i += size
	}

	if used+reserved+3 <= maxRunes {
		b.WriteString("...")
	}
	for k := len(openTags) - 1; k >= 0; k-- {
		b.WriteString("</")
		b.WriteString(openTags[k])
		b.WriteByte('>')
	}
	return b.String()
}

func retryDelayFromResp(hdr http.Header, attempt int) time.Duration {
	d := 200 * time.Millisecond << attempt
	if d > 10*time.Second || d <= 0 {
		d = 10 * time.Second
	}
	if hdr != nil {
		if ra := strings.TrimSpace(hdr.Get("Retry-After")); ra != "" {
			if secs, err := strconv.Atoi(ra); err == nil && secs >= 0 {
				rd := time.Duration(secs) * time.Second
				if rd > 10*time.Second {
					rd = 10 * time.Second
				}
				return rd
			}
		}
	}
	return d
}

// SendHTML sends an HTML-formatted message to Telegram. When token or
// chatID is empty, it returns nil without sending. Error messages never
// include the bot token.
func SendHTML(
	ctx context.Context,
	client *http.Client,
	apiBase, token, chatID, threadID, text string,
) error {
	token = strings.TrimSpace(token)
	chatID = strings.TrimSpace(chatID)
	if token == "" || chatID == "" {
		return nil
	}
	base := strings.TrimRight(strings.TrimSpace(apiBase), "/")
	if base == "" {
		base = defaultAPIBase
	}
	if client == nil {
		client = sharedHTTPClient()
	}

	payload := map[string]any{
		"chat_id":                  chatID,
		"parse_mode":               "HTML",
		"text":                     truncateHTML(text, maxMessageRunes),
		"disable_web_page_preview": true,
	}
	threadID = strings.TrimSpace(threadID)
	if threadID != "" {
		tid, err := strconv.ParseInt(threadID, 10, 64)
		if err != nil {
			return fmt.Errorf("telegram invalid thread_id %q: %w", threadID, err)
		}
		payload["message_thread_id"] = tid
	}

	endpoint := base + "/bot" + token + "/sendMessage"
	plainFallbackUsed := false
	for attempt := 0; attempt < maxSendAttempts; attempt++ {
		raw, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
		if err != nil {
			return fmt.Errorf("telegram build request: %w", httpx.StripURLError(err))
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("telegram sendMessage: %w", httpx.StripURLError(err))
		}
		body, _, _ := httpx.ReadBounded(resp.Body, 4096)
		_ = resp.Body.Close()

		if resp.StatusCode == http.StatusBadRequest && !plainFallbackUsed &&
			strings.Contains(strings.ToLower(string(body)), "can't parse entities") {
			plainFallbackUsed = true
			delete(payload, "parse_mode")
			payload["text"] = truncateRunes(text, maxMessageRunes)
			attempt--
			continue
		}
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			if attempt+1 < maxSendAttempts {
				t := time.NewTimer(retryDelayFromResp(resp.Header, attempt))
				select {
				case <-t.C:
					continue
				case <-ctx.Done():
					t.Stop()
					return ctx.Err()
				}
			}
		}
		if resp.StatusCode >= 400 {
			return fmt.Errorf("telegram HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}
		var apiResp struct {
			OK          bool   `json:"ok"`
			Description string `json:"description"`
		}
		if len(bytes.TrimSpace(body)) > 0 {
			if jerr := json.Unmarshal(body, &apiResp); jerr == nil && !apiResp.OK {
				return fmt.Errorf("telegram API error: %s", strings.TrimSpace(apiResp.Description))
			}
		}
		return nil
	}
	return nil
}
