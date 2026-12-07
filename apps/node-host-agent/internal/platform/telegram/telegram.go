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
		"text":                     truncateRunes(text, maxMessageRunes),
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
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	endpoint := base + "/bot" + token + "/sendMessage"
	for attempt := range maxSendAttempts {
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
