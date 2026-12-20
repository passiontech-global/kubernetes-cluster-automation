// search.go — bounded operations runbook indexer & search CLI (port of
// search_runbook.py): `alert <name>` (<=6000 chars) and `search <query>`
// (<=8000 chars, --max-sections 1..5).
package runbook

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unicode"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const (
	// AlertOutputMaxChars caps `alert` output (matching search_runbook.py).
	AlertOutputMaxChars = 6000
	// SearchOutputMaxChars caps `search` output (matching search_runbook.py).
	SearchOutputMaxChars = 8000
	// MaxRunbookBytes caps runbook file reads to 4 MiB.
	MaxRunbookBytes = 4 << 20
)

var (
	headingRE  = regexp.MustCompile(`^(#{2,4})\s+(.+?)\s*$`)
	alnumTokRE = regexp.MustCompile(`[a-z0-9_-]+`)
)

// Section is one Markdown heading section parsed outside fenced code blocks.
type Section struct {
	Level      int
	Title      string
	Breadcrumb string
	StartLine  int
	EndLine    int
	Body       string
}

// TableRow is one row inside Section 4 Markdown alert/event tables.
type TableRow struct {
	LineNo       int
	SectionTitle string
	Alert        string
	Expr         string
	Diagnosis    string
	Remediation  string
}

func leadingFence(trimmed string) (byte, int) {
	if len(trimmed) < 3 {
		return 0, 0
	}
	ch := trimmed[0]
	if ch != '`' && ch != '~' {
		return 0, 0
	}
	n := 0
	for n < len(trimmed) && trimmed[n] == ch {
		n++
	}
	if n < 3 {
		return 0, 0
	}
	return ch, n
}

func updateCodeFence(line string, inCode bool, fenceChar byte, fenceLen int) (bool, byte, int) {
	trimmed := strings.TrimSpace(line)
	ch, n := leadingFence(trimmed)
	if n == 0 {
		return inCode, fenceChar, fenceLen
	}
	if !inCode {
		return true, ch, n
	}
	if ch == fenceChar && n >= fenceLen && strings.TrimSpace(trimmed[n:]) == "" {
		return false, 0, 0
	}
	return inCode, fenceChar, fenceLen
}

// ParseSections extracts ##..#### sections while ignoring headings inside
// backtick or tilde fenced code blocks (tracking fence char and length).
func ParseSections(lines []string) []Section {
	var sections []Section
	type crumb struct {
		lvl   int
		title string
	}
	var stack []crumb
	var curLvl, curStart int
	var curTitle, curBreadcrumb string
	var buf []string
	var fenceChar byte
	var fenceLen int
	inCode := false

	flush := func(endLine int) {
		if curTitle != "" {
			sections = append(sections, Section{
				Level:      curLvl,
				Title:      curTitle,
				Breadcrumb: curBreadcrumb,
				StartLine:  curStart,
				EndLine:    endLine,
				Body:       strings.TrimSpace(strings.Join(buf, "\n")),
			})
		}
	}

	for idx, line := range lines {
		lineNo := idx + 1
		inCode, fenceChar, fenceLen = updateCodeFence(line, inCode, fenceChar, fenceLen)
		if !inCode {
			if m := headingRE.FindStringSubmatch(line); m != nil {
				flush(lineNo - 1)
				lvl := len(m[1])
				title := strings.TrimSpace(m[2])
				for len(stack) > 0 && stack[len(stack)-1].lvl >= lvl {
					stack = stack[:len(stack)-1]
				}
				stack = append(stack, crumb{lvl: lvl, title: title})
				titles := make([]string, len(stack))
				for i, c := range stack {
					titles[i] = c.title
				}
				curLvl = lvl
				curTitle = title
				curBreadcrumb = strings.Join(titles, " > ")
				curStart = lineNo
				buf = nil
				continue
			}
		}
		if curTitle != "" {
			buf = append(buf, line)
		}
	}
	flush(len(lines))
	return sections
}

func splitMDRow(line string) []string {
	text := strings.TrimSpace(line)
	text = strings.TrimPrefix(text, "|")
	if strings.HasSuffix(text, "|") {
		bs := 0
		for i := len(text) - 2; i >= 0 && text[i] == '\\'; i-- {
			bs++
		}
		if bs%2 == 0 {
			text = text[:len(text)-1]
		}
	}
	var cells []string
	var cur strings.Builder
	for i := 0; i < len(text); i++ {
		if text[i] == '\\' {
			bs := 1
			for i+bs < len(text) && text[i+bs] == '\\' {
				bs++
			}
			if i+bs < len(text) && text[i+bs] == '|' {
				for range bs - (bs % 2) {
					cur.WriteByte('\\')
				}
				if bs%2 == 1 {
					cur.WriteByte('|')
					i += bs
				} else {
					i += bs - 1
				}
				continue
			}
			for range bs {
				cur.WriteByte('\\')
			}
			i += bs - 1
			continue
		}
		if text[i] == '|' {
			cells = append(cells, strings.TrimSpace(cur.String()))
			cur.Reset()
			continue
		}
		cur.WriteByte(text[i])
	}
	cells = append(cells, strings.TrimSpace(cur.String()))
	return cells
}

func isSeparatorCell(s string) bool {
	if s == "" {
		return true
	}
	for _, r := range s {
		if r != '-' && r != ':' && r != ' ' {
			return false
		}
	}
	return true
}

// ParseAlertTables extracts Markdown table rows from Section 4.*.
func ParseAlertTables(lines []string) []TableRow {
	var rows []TableRow
	currentSec := ""
	inSection4 := false
	var fenceChar byte
	var fenceLen int
	inCode := false

	for idx, line := range lines {
		lineNo := idx + 1
		nextInCode, nextChar, nextLen := updateCodeFence(line, inCode, fenceChar, fenceLen)
		if nextInCode != inCode {
			inCode, fenceChar, fenceLen = nextInCode, nextChar, nextLen
			continue
		}
		if inCode {
			continue
		}
		if hm := headingRE.FindStringSubmatch(line); hm != nil {
			title := strings.TrimSpace(hm[2])
			if len(hm[1]) == 2 {
				inSection4 = strings.HasPrefix(title, "4.")
			}
			if inSection4 {
				currentSec = title
			}
			continue
		}
		if !inSection4 || !strings.HasPrefix(strings.TrimLeft(line, " \t"), "|") {
			continue
		}
		cells := splitMDRow(line)
		if len(cells) < 4 {
			continue
		}
		first := strings.TrimSpace(cells[0])
		lowFirst := strings.ToLower(first)
		if first == "" || isSeparatorCell(first) || lowFirst == "alert" || lowFirst == "event reason" {
			continue
		}
		secTitle := currentSec
		if secTitle == "" {
			secTitle = "4.1"
		}
		rows = append(rows, TableRow{
			LineNo:       lineNo,
			SectionTitle: secTitle,
			Alert:        first,
			Expr:         cells[1],
			Diagnosis:    cells[2],
			Remediation:  cells[3],
		})
	}
	return rows
}

func truncateChars(text string, limit int) string {
	runes := []rune(text)
	if len(runes) <= limit {
		return text
	}
	cutIdx := max(0, limit-40)
	cut := strings.TrimRightFunc(string(runes[:cutIdx]), unicode.IsSpace)
	return cut + "\n...[truncated at " + strconv.Itoa(limit) + " chars]"
}

func tokenize(text string) []string {
	var tokens []string
	var cur strings.Builder
	for _, r := range strings.ToLower(text) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-' || r == '.' {
			cur.WriteRune(r)
		} else if cur.Len() > 0 {
			if cur.Len() >= 2 {
				tokens = append(tokens, cur.String())
			}
			cur.Reset()
		}
	}
	if cur.Len() >= 2 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

func readRunbookBounded(runbookPath string) ([]byte, error) {
	// Open with O_NONBLOCK so a FIFO/named pipe cannot block open(), then
	// verify the opened descriptor itself is a regular file (eliminates
	// stat-vs-open TOCTOU).
	f, err := os.OpenFile(runbookPath, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("runbook path %q is not a regular file", runbookPath)
	}
	raw, err := httpx.ReadAllBounded(f, MaxRunbookBytes)
	if err != nil {
		return nil, fmt.Errorf("read runbook %q: %w", runbookPath, err)
	}
	return raw, nil
}

// LookupAlert finds Section 4 alert table entries and related sections for alertName.
func LookupAlert(runbookPath, alertName string) (string, error) {
	query := strings.TrimSpace(alertName)
	if query == "" {
		return "Error: alert_name is empty.", nil
	}
	raw, err := readRunbookBounded(runbookPath)
	if err != nil {
		return "", err
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	qLow := strings.ToLower(query)

	rows := ParseAlertTables(lines)
	type scoredRow struct {
		score int
		row   TableRow
	}
	var scoredRows []scoredRow
	for _, r := range rows {
		alertLow := strings.ToLower(r.Alert)
		tokens := alnumTokRE.FindAllString(alertLow, -1)
		exactTok := false
		for _, tok := range tokens {
			if tok == qLow {
				exactTok = true
				break
			}
		}
		switch {
		case exactTok || strings.Contains(alertLow, "`"+qLow+"`"):
			scoredRows = append(scoredRows, scoredRow{score: 100, row: r})
		case strings.Contains(alertLow, qLow):
			scoredRows = append(scoredRows, scoredRow{score: 80, row: r})
		case strings.Contains(strings.ToLower(r.Expr), qLow) || strings.Contains(strings.ToLower(r.Remediation), qLow):
			scoredRows = append(scoredRows, scoredRow{score: 40, row: r})
		}
	}
	sort.Slice(scoredRows, func(i, j int) bool {
		if scoredRows[i].score != scoredRows[j].score {
			return scoredRows[i].score > scoredRows[j].score
		}
		return scoredRows[i].row.LineNo < scoredRows[j].row.LineNo
	})

	sections := ParseSections(lines)
	type scoredSec struct {
		score int
		sec   Section
	}
	var matchedSections []scoredSec
	for _, sec := range sections {
		if strings.HasPrefix(sec.Breadcrumb, "4.") {
			continue
		}
		titleLow := strings.ToLower(sec.Title)
		bodyLow := strings.ToLower(sec.Body)
		score := 0
		if strings.Contains(titleLow, qLow) {
			score += 60
		}
		hits := strings.Count(bodyLow, qLow)
		if hits > 0 {
			score += min(hits, 5) * 15
		}
		if score > 0 && (strings.HasPrefix(sec.Breadcrumb, "3.") || sec.Level >= 3) {
			matchedSections = append(matchedSections, scoredSec{score: score, sec: sec})
		}
	}
	sort.Slice(matchedSections, func(i, j int) bool {
		if matchedSections[i].score != matchedSections[j].score {
			return matchedSections[i].score > matchedSections[j].score
		}
		return matchedSections[i].sec.StartLine < matchedSections[j].sec.StartLine
	})

	if len(scoredRows) == 0 && len(matchedSections) == 0 {
		return fmt.Sprintf("No runbook entry found for alert '%s'. Try search_runbook with broader keywords.", query), nil
	}

	out := []string{"# Runbook Lookup for Alert: " + query}
	if len(scoredRows) > 0 {
		out = append(out, "\n## Section 4 Table Matches")
		for _, sr := range scoredRows[:min(4, len(scoredRows))] {
			r := sr.row
			out = append(out, fmt.Sprintf(
				"- **%s (L%d)** | Alert: %s\n  - Expr/Condition: %s\n  - Quick Diagnosis: %s\n  - Remediation: %s",
				r.SectionTitle, r.LineNo, r.Alert, r.Expr, r.Diagnosis, r.Remediation,
			))
		}
	}
	if len(matchedSections) > 0 {
		out = append(out, "\n## Related Architecture / Guard Sections")
		for _, ms := range matchedSections[:min(2, len(matchedSections))] {
			sec := ms.sec
			excerpt := truncateChars(sec.Body, 1400)
			out = append(out, fmt.Sprintf("### %s (L%d-L%d)\n%s", sec.Breadcrumb, sec.StartLine, sec.EndLine, excerpt))
		}
	}

	return truncateChars(strings.Join(out, "\n"), AlertOutputMaxChars), nil
}

// SearchRunbook performs bounded keyword search across runbook sections.
func SearchRunbook(runbookPath, query string, maxSections int) (string, error) {
	q := strings.TrimSpace(query)
	if q == "" {
		return "Error: query is empty.", nil
	}
	limit := min(max(1, maxSections), 5)

	raw, err := readRunbookBounded(runbookPath)
	if err != nil {
		return "", err
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	sections := ParseSections(lines)
	terms := tokenize(q)
	if len(terms) == 0 {
		terms = []string{strings.ToLower(q)}
	}
	qLow := strings.ToLower(q)

	type scoredSec struct {
		score int
		sec   Section
	}
	var scored []scoredSec
	for _, sec := range sections {
		titleLow := strings.ToLower(sec.Title)
		crumbLow := strings.ToLower(sec.Breadcrumb)
		bodyLow := strings.ToLower(sec.Body)
		score := 0
		if strings.Contains(titleLow, qLow) {
			score += 80
		} else if strings.Contains(crumbLow, qLow) {
			score += 40
		}
		if strings.Contains(bodyLow, qLow) {
			score += 35
		}

		matchedTerms := 0
		for _, term := range terms {
			inTitle := strings.Contains(titleLow, term)
			inCrumb := strings.Contains(crumbLow, term)
			bodyHits := strings.Count(bodyLow, term)
			if inTitle || inCrumb || bodyHits > 0 {
				matchedTerms++
			}
			if inTitle {
				score += 25
			} else if inCrumb {
				score += 10
			}
			if bodyHits > 0 {
				score += min(bodyHits, 6) * 5
			}
		}
		if matchedTerms == 0 {
			continue
		}
		if matchedTerms == len(terms) && len(terms) > 1 {
			score += 30
		}
		if sec.Level >= 3 {
			score += 5
		}
		scored = append(scored, scoredSec{score: score, sec: sec})
	}

	sort.Slice(scored, func(i, j int) bool {
		if scored[i].score != scored[j].score {
			return scored[i].score > scored[j].score
		}
		return scored[i].sec.StartLine < scored[j].sec.StartLine
	})
	if len(scored) == 0 {
		return fmt.Sprintf("No runbook sections matched query '%s'.", q), nil
	}

	perSectionBudget := max(900, (SearchOutputMaxChars-400)/limit)
	top := min(limit, len(scored))
	out := []string{fmt.Sprintf("# Runbook Search Results for: %s (top %d)", q, top)}
	for _, sc := range scored[:top] {
		sec := sc.sec
		excerpt := truncateChars(sec.Body, perSectionBudget)
		out = append(out, fmt.Sprintf("\n## %s (L%d-L%d)\n%s", sec.Breadcrumb, sec.StartLine, sec.EndLine, excerpt))
	}
	return truncateChars(strings.Join(out, "\n"), SearchOutputMaxChars), nil
}
