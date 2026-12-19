package dotenv

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
)

// Entry represents a parsed key-value variable from an env file.
type Entry struct {
	Key          string   `json:"key"`
	Value        string   `json:"value"`
	Line         int      `json:"line"`
	Quoted       bool     `json:"quoted"`
	Comment      string   `json:"comment,omitempty"`
	Required     bool     `json:"required"`
	Optional     bool     `json:"optional"`
	Ignored      bool     `json:"ignored,omitempty"`
	ExpectedType string   `json:"expectedType,omitempty"` // int, port, bool, url, email, json, enum, string
	EnumValues   []string `json:"enumValues,omitempty"`
}

// Duplicate records when a key is defined more than once in the same file.
type Duplicate struct {
	Key       string `json:"key"`
	FirstLine int    `json:"firstLine"`
	Line      int    `json:"line"`
}

// SyntaxError records a malformed line in an env file.
type SyntaxError struct {
	Line    int    `json:"line"`
	Content string `json:"content"`
	Reason  string `json:"reason"`
}

// Document represents a parsed .env or .env.example file.
type Document struct {
	Path         string           `json:"path"`
	Entries      []Entry          `json:"entries"`
	ByKey        map[string]Entry `json:"-"`
	Duplicates   []Duplicate      `json:"duplicates,omitempty"`
	SyntaxErrors []SyntaxError    `json:"syntaxErrors,omitempty"`
}

var (
	validKeyRegex = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
	typePragmaRe  = regexp.MustCompile(`@type=([a-zA-Z0-9_]+)(?:\(([^)]+)\))?`)
)

// ParseFile reads and parses a dotenv file from disk.
func ParseFile(path string) (*Document, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseReader(f, path)
}

// ParseReader parses dotenv content from an io.Reader, including multiline quoted values.
func ParseReader(r io.Reader, sourcePath string) (*Document, error) {
	doc := &Document{
		Path:    sourcePath,
		Entries: make([]Entry, 0),
		ByKey:   make(map[string]Entry),
	}

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var lines []string
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan %s: %w", sourcePath, err)
	}

	var pendingComment strings.Builder

	for idx := 0; idx < len(lines); idx++ {
		lineNum := idx + 1
		rawLine := lines[idx]
		trimmed := strings.TrimSpace(rawLine)

		// Strip UTF-8 BOM on line 1 if present
		if lineNum == 1 {
			trimmed = strings.TrimPrefix(trimmed, "\xef\xbb\xbf")
		}

		if trimmed == "" {
			pendingComment.Reset()
			continue
		}

		if strings.HasPrefix(trimmed, "#") {
			commentText := strings.TrimSpace(strings.TrimPrefix(trimmed, "#"))
			if pendingComment.Len() > 0 {
				pendingComment.WriteString(" ")
			}
			pendingComment.WriteString(commentText)
			continue
		}

		// Handle optional `export ` prefix
		work := trimmed
		if strings.HasPrefix(work, "export ") || strings.HasPrefix(work, "export\t") {
			work = strings.TrimSpace(work[len("export"):])
		}

		eqIdx := strings.IndexByte(work, '=')
		if eqIdx <= 0 {
			doc.SyntaxErrors = append(doc.SyntaxErrors, SyntaxError{
				Line:    lineNum,
				Content: trimmed,
				Reason:  "missing '=' assignment operator",
			})
			pendingComment.Reset()
			continue
		}

		key := strings.TrimSpace(work[:eqIdx])
		if !validKeyRegex.MatchString(key) {
			doc.SyntaxErrors = append(doc.SyntaxErrors, SyntaxError{
				Line:    lineNum,
				Content: trimmed,
				Reason:  fmt.Sprintf("invalid variable identifier %q", key),
			})
			pendingComment.Reset()
			continue
		}

		rawVal := strings.TrimLeft(work[eqIdx+1:], " \t")
		val, inlineComment, quoted, synErr, consumed := parseValueMultiline(rawVal, lines, idx)
		idx += consumed
		if synErr != "" {
			doc.SyntaxErrors = append(doc.SyntaxErrors, SyntaxError{
				Line:    lineNum,
				Content: trimmed,
				Reason:  synErr,
			})
		}

		fullComment := strings.TrimSpace(pendingComment.String() + " " + inlineComment)
		pendingComment.Reset()

		entry := Entry{
			Key:     key,
			Value:   val,
			Line:    lineNum,
			Quoted:  quoted,
			Comment: fullComment,
		}
		applyPragmas(&entry)

		if prev, exists := doc.ByKey[key]; exists {
			doc.Duplicates = append(doc.Duplicates, Duplicate{
				Key:       key,
				FirstLine: prev.Line,
				Line:      lineNum,
			})
		}
		doc.ByKey[key] = entry
		doc.Entries = append(doc.Entries, entry)
	}

	return doc, nil
}

// parseValueMultiline parses single-line or multiline quoted values as well as unquoted values.
// It returns extra lines consumed beyond startIdx.
func parseValueMultiline(raw string, lines []string, startIdx int) (val string, comment string, quoted bool, synErr string, consumed int) {
	if raw == "" {
		return "", "", false, "", 0
	}

	if raw[0] == '"' || raw[0] == '\'' {
		quoteChar := raw[0]
		var out strings.Builder
		escaped := false

		scanSegment := func(seg string) (closed bool, rest string) {
			for i := 0; i < len(seg); i++ {
				ch := seg[i]
				if escaped {
					switch ch {
					case 'n':
						out.WriteByte('\n')
					case 'r':
						out.WriteByte('\r')
					case 't':
						out.WriteByte('\t')
					default:
						out.WriteByte(ch)
					}
					escaped = false
					continue
				}
				if ch == '\\' && quoteChar == '"' {
					escaped = true
					continue
				}
				if ch == quoteChar {
					return true, seg[i+1:]
				}
				out.WriteByte(ch)
			}
			return false, ""
		}

		closed, rest := scanSegment(raw[1:])
		curIdx := startIdx
		for !closed && curIdx+1 < len(lines) {
			out.WriteByte('\n')
			curIdx++
			closed, rest = scanSegment(lines[curIdx])
		}

		if !closed {
			return out.String(), "", true, "unclosed quote in value", curIdx - startIdx
		}

		rest = strings.TrimSpace(rest)
		if strings.HasPrefix(rest, "#") {
			comment = strings.TrimSpace(strings.TrimPrefix(rest, "#"))
		} else if rest != "" {
			synErr = fmt.Sprintf("unexpected trailing characters %q after closing quote", rest)
		}
		return out.String(), comment, true, synErr, curIdx - startIdx
	}

	// Unquoted value: check for inline `#` comment preceded by whitespace
	for i := 0; i < len(raw); i++ {
		if raw[i] == '#' && (i == 0 || raw[i-1] == ' ' || raw[i-1] == '\t') {
			val = strings.TrimSpace(raw[:i])
			comment = strings.TrimSpace(raw[i+1:])
			return val, comment, false, "", 0
		}
	}

	return strings.TrimSpace(raw), "", false, "", 0
}

func applyPragmas(e *Entry) {
	if e.Comment == "" {
		return
	}
	lower := strings.ToLower(e.Comment)
	if strings.Contains(lower, "@required") {
		e.Required = true
	}
	if strings.Contains(lower, "@optional") {
		e.Optional = true
	}
	if strings.Contains(lower, "@env-guard-ignore") || strings.Contains(lower, "@ignore") {
		e.Ignored = true
	}
	if m := typePragmaRe.FindStringSubmatch(e.Comment); len(m) >= 2 {
		e.ExpectedType = strings.ToLower(m[1])
		if len(m) >= 3 && m[2] != "" {
			parts := strings.Split(m[2], ",")
			for _, p := range parts {
				if trimmed := strings.TrimSpace(p); trimmed != "" {
					e.EnumValues = append(e.EnumValues, trimmed)
				}
			}
		}
	}
}

// FormatValue serializes an environment variable value so it round-trips safely through ParseReader.
// Values containing whitespace, '#', quotes, backslashes, or control characters are double-quoted and escaped.
func FormatValue(val string) string {
	if val == "" {
		return ""
	}
	needsQuotes := strings.TrimSpace(val) != val
	if !needsQuotes {
		for i := 0; i < len(val); i++ {
			switch val[i] {
			case ' ', '\t', '\n', '\r', '#', '"', '\'', '\\':
				needsQuotes = true
			}
			if needsQuotes {
				break
			}
		}
	}
	if !needsQuotes {
		return val
	}

	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(val); i++ {
		switch val[i] {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			b.WriteByte(val[i])
		}
	}
	b.WriteByte('"')
	return b.String()
}
