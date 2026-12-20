package bridge

import (
	"testing"
	"unicode/utf8"
)

func FuzzMarkdownToTelegramHTML(f *testing.F) {
	f.Add("### Heading\n**bold** *italic* `code` [link](https://example.com)")
	f.Add("```\n<script>alert(1)</script>\n```")
	f.Add("~~~~\n## not heading\n~~~~\n> quote")
	f.Add("unclosed **bold `code [link](javascript:alert(1))")
	f.Add("emoji 🔥🎉 with\n| a | b |\n| - | - |")

	f.Fuzz(func(t *testing.T, input string) {
		out := MarkdownToTelegramHTML(input)
		if !utf8.ValidString(out) && utf8.ValidString(input) {
			t.Fatalf("MarkdownToTelegramHTML produced invalid UTF-8 for valid input")
		}
	})
}

func FuzzTruncateHTMLUTF16(f *testing.F) {
	f.Add("<b>hello</b> <code>world</code>", 12)
	f.Add("🔥<b>emoji &amp; entity</b>", 5)
	f.Add("<a href=\"https://example.com\">click here</a>", 8)
	f.Add("", 0)
	f.Add("plain text", 100)

	f.Fuzz(func(t *testing.T, input string, limit int) {
		if limit < 0 || limit > 8192 {
			return
		}
		out := truncateHTMLUTF16(input, limit)
		if UTF16Len(out) > limit {
			t.Fatalf("UTF16Len(%q) = %d > limit %d", out, UTF16Len(out), limit)
		}
	})
}

func FuzzRedactSensitiveText(f *testing.F) {
	f.Add("Authorization: Bearer abcdefgh12345678")
	f.Add("ghp_1234567890abcdefghij1234567890")
	f.Add("sk-proj-1234567890abcdefghijklmnop")
	f.Add("token=secretvalue123 cookie: sid=abc; x-api-key: key999")
	f.Add("-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----")

	f.Fuzz(func(_ *testing.T, input string) {
		_ = RedactSensitiveText(input)
	})
}
