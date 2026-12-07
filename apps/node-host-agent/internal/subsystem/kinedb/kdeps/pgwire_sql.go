// pgwire_sql.go — SQL statement splitting, classification, and SET->SET LOCAL
// rewriting helpers for kinedb's pure-Go pgx/v5 wire client. Split out of
// pgwire.go to keep both files focused and under 550 LOC.
package kdeps

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"

	"github.com/jackc/pgx/v5/pgconn"
)

func hasNonTxSQL(sql string) bool {
	for _, stmt := range splitSQLStatements(sql) {
		if isNonTxStmt(stmt) {
			return true
		}
	}
	return false
}

// stripLeadingSQLComments strips leading whitespace, `-- ...` line comments,
// and `/* ... */` block comments from stmt.
func stripLeadingSQLComments(stmt string) string {
	s := stmt
	for {
		s = strings.TrimLeftFunc(s, unicode.IsSpace)
		switch {
		case strings.HasPrefix(s, "--"):
			if nl := strings.IndexByte(s, '\n'); nl >= 0 {
				s = s[nl+1:]
			} else {
				return ""
			}
		case strings.HasPrefix(s, "/*"):
			depth := 1
			i := 2
			for i < len(s) && depth > 0 {
				if i+1 < len(s) && s[i] == '/' && s[i+1] == '*' {
					depth++
					i += 2
				} else if i+1 < len(s) && s[i] == '*' && s[i+1] == '/' {
					depth--
					i += 2
				} else {
					i++
				}
			}
			s = s[i:]
		default:
			return s
		}
	}
}

func sqlLeadingWords(stmt string, n int) []string {
	s := stripLeadingSQLComments(stmt)
	words := make([]string, 0, n)
	for len(words) < n && s != "" {
		s = strings.TrimLeftFunc(s, unicode.IsSpace)
		if s == "" {
			break
		}
		end := strings.IndexFunc(s, func(r rune) bool {
			return unicode.IsSpace(r) || r == ';' || r == '('
		})
		if end < 0 {
			words = append(words, strings.ToUpper(s))
			break
		}
		if end == 0 {
			break
		}
		words = append(words, strings.ToUpper(s[:end]))
		s = s[end:]
	}
	return words
}

func isNonTxStmt(stmt string) bool {
	w := sqlLeadingWords(stmt, 4)
	if len(w) == 0 {
		return false
	}
	switch w[0] {
	case "VACUUM", "REINDEX", "CLUSTER", "DISCARD",
		"BEGIN", "START", "COMMIT", "END", "ROLLBACK", "SAVEPOINT":
		return true
	case "CREATE", "DROP":
		if len(w) >= 2 && w[1] == "DATABASE" {
			return true
		}
		if len(w) >= 3 && w[1] == "INDEX" && w[2] == "CONCURRENTLY" {
			return true
		}
		if len(w) >= 4 && w[1] == "UNIQUE" && w[2] == "INDEX" && w[3] == "CONCURRENTLY" {
			return true
		}
	case "ALTER":
		if len(w) >= 2 && w[1] == "SYSTEM" {
			return true
		}
	}
	return false
}

func isSessionSetStmt(stmt string) bool {
	w := sqlLeadingWords(stmt, 2)
	if len(w) == 0 || w[0] != "SET" {
		return false
	}
	return len(w) < 2 || w[1] != "LOCAL"
}

func rewriteSetToLocal(stmt string) string {
	s := stripLeadingSQLComments(stmt)
	w := sqlLeadingWords(s, 2)
	if len(w) == 0 || w[0] != "SET" {
		return stmt
	}
	if len(w) >= 2 && (w[1] == "LOCAL" || w[1] == "TRANSACTION" || w[1] == "CONSTRAINTS" || w[1] == "ROLE") {
		return stmt
	}
	rest := strings.TrimLeftFunc(s[3:], unicode.IsSpace)
	if len(w) >= 2 && w[1] == "SESSION" {
		rest = strings.TrimLeftFunc(rest[len("SESSION"):], unicode.IsSpace)
	}
	return "SET LOCAL " + rest
}

func pgResultBoolTrue(results []*pgconn.Result) bool {
	if len(results) == 0 || len(results[0].Rows) == 0 || len(results[0].Rows[0]) == 0 {
		return false
	}
	v := strings.TrimSpace(string(results[0].Rows[0][0]))
	return v == "t" || v == "true" || v == "1"
}

func parseAdvisoryLockScript(script string) (lockID int64, body string, ok bool) {
	const prefix = "SELECT CASE WHEN pg_try_advisory_lock("
	if !strings.HasPrefix(script, prefix) {
		return 0, "", false
	}
	rest := script[len(prefix):]
	rparen := strings.IndexByte(rest, ')')
	if rparen <= 0 {
		return 0, "", false
	}
	id, err := strconv.ParseInt(rest[:rparen], 10, 64)
	if err != nil {
		return 0, "", false
	}
	ifIdx := strings.Index(rest, "\\if :")
	if ifIdx < 0 {
		return 0, "", false
	}
	nl := strings.IndexByte(rest[ifIdx:], '\n')
	if nl < 0 {
		return 0, "", false
	}
	bodyStart := ifIdx + nl + 1
	unlockLine := fmt.Sprintf("SELECT pg_advisory_unlock(%d);", id)
	unlockIdx := strings.LastIndex(rest, unlockLine)
	if unlockIdx < bodyStart {
		return 0, "", false
	}
	return id, rest[bodyStart:unlockIdx], true
}

func hasPsqlMetaCommand(script string) bool {
	for line := range strings.SplitSeq(script, "\n") {
		if strings.HasPrefix(strings.TrimLeft(line, " \t"), `\`) {
			return true
		}
	}
	return false
}

// splitSQLStatements splits sql into top-level statements separated by
// semicolons, honoring single quotes, double-quoted identifiers ("..." with ""
// escapes), dollar-quoted blocks ($$...$$, $tag$...$tag$), -- line comments,
// and /* ... */ block comments.
func splitSQLStatements(sql string) []string {
	var stmts []string
	start := 0
	n := len(sql)
	var dollarTag string
	inSingle := false
	inDouble := false
	inLineComment := false
	blockCommentDepth := 0

	for i := 0; i < n; i++ {
		c := sql[i]
		if inLineComment {
			if c == '\n' {
				inLineComment = false
			}
			continue
		}
		if blockCommentDepth > 0 {
			if c == '/' && i+1 < n && sql[i+1] == '*' {
				blockCommentDepth++
				i++
			} else if c == '*' && i+1 < n && sql[i+1] == '/' {
				blockCommentDepth--
				i++
			}
			continue
		}
		if dollarTag != "" {
			if strings.HasPrefix(sql[i:], dollarTag) {
				i += len(dollarTag) - 1
				dollarTag = ""
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				if i+1 < n && sql[i+1] == '\'' {
					i++
				} else {
					inSingle = false
				}
			}
			continue
		}
		if inDouble {
			if c == '"' {
				if i+1 < n && sql[i+1] == '"' {
					i++
				} else {
					inDouble = false
				}
			}
			continue
		}
		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '-':
			if i+1 < n && sql[i+1] == '-' {
				inLineComment = true
				i++
			}
		case '/':
			if i+1 < n && sql[i+1] == '*' {
				blockCommentDepth = 1
				i++
			}
		case '$':
			if tag, ok := dollarTagAt(sql[i:]); ok {
				dollarTag = tag
				i += len(tag) - 1
			}
		case ';':
			if s := strings.TrimSpace(sql[start:i]); s != "" {
				stmts = append(stmts, s)
			}
			start = i + 1
		}
	}
	if tail := strings.TrimSpace(sql[start:]); tail != "" {
		stmts = append(stmts, tail)
	}
	return stmts
}

func dollarTagAt(s string) (string, bool) {
	if len(s) < 2 || s[0] != '$' {
		return "", false
	}
	if s[1] == '$' {
		return "$$", true
	}
	for i := 1; i < len(s); i++ {
		ch := s[i]
		if ch == '$' {
			return s[:i+1], true
		}
		isAlphaNum := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') || ch == '_'
		if !isAlphaNum || (i == 1 && ch >= '0' && ch <= '9') {
			return "", false
		}
	}
	return "", false
}
