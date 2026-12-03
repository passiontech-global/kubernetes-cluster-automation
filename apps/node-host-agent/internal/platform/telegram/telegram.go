// telegram.go — lightweight Telegram Bot API HTML notification sender
// shared by one-shot ops subcommands (kine-backup, dr-verify).
package telegram

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const defaultAPIBase = "https://api.telegram.org"

// EscapeHTML escapes &, <, > for Telegram HTML parse_mode.
func EscapeHTML(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	return r.Replace(s)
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
		client = &http.Client{
			Timeout:   15 * time.Second,
			Transport: httpx.PooledTransport(2, nil),
		}
	}

	payload := map[string]any{
		"chat_id":                  chatID,
		"parse_mode":               "HTML",
		"text":                     text,
		"disable_web_page_preview": true,
	}
	threadID = strings.TrimSpace(threadID)
	if threadID != "" {
		if tid, err := strconv.ParseInt(threadID, 10, 64); err == nil {
			payload["message_thread_id"] = tid
		}
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		base+"/bot"+token+"/sendMessage", bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("telegram build request: %w", httpx.StripURLError(err))
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("telegram sendMessage: %w", httpx.StripURLError(err))
	}
	defer func() { _ = resp.Body.Close() }()
	body, _, _ := httpx.ReadBounded(resp.Body, 1024)
	if resp.StatusCode >= 400 {
		return fmt.Errorf("telegram HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}
