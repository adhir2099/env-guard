package auditor

import (
	"encoding/json"
	"fmt"
	"net/mail"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/adhir2099/env-guard/internal/dotenv"
	"github.com/adhir2099/env-guard/internal/scanner"
)

// IssueSeverity indicates whether an audit finding fails CI or is a warning.
type IssueSeverity string

const (
	SeverityError IssueSeverity = "ERROR"
	SeverityWarn  IssueSeverity = "WARN"
)

// Issue represents a single configuration problem discovered during an audit.
type Issue struct {
	Severity IssueSeverity `json:"severity"`
	Code     string        `json:"code"`
	File     string        `json:"file"`
	Line     int           `json:"line,omitempty"`
	Key      string        `json:"key,omitempty"`
	Message  string        `json:"message"`
}

// Options configures the behavior of an Audit run.
type Options struct {
	EnvPath        string
	SchemaPath     string
	GitignorePath  string
	Strict         bool     // Treat warnings (like extra undocumented keys or missing .gitignore) as errors
	AllowEmpty     bool     // Allow empty values for keys not explicitly marked @required
	CheckGitignore bool     // Verify .env is listed in .gitignore
	ScanSecrets    bool     // Scan schema (.env.example) for accidentally hardcoded secrets
	IgnoreKeys     []string // Variable names excluded from audit and secret checks
}

// SyncOptions configures SyncMissingToEnvWithOptions.
type SyncOptions struct {
	IncludeOptional bool // Also append keys marked @optional in the schema
}

// Report contains all findings and summary statistics of an Audit.
type Report struct {
	EnvPath      string            `json:"envPath"`
	SchemaPath   string            `json:"schemaPath"`
	SchemaKeys   int               `json:"schemaKeys"`
	EnvKeys      int               `json:"envKeys"`
	Issues       []Issue           `json:"issues"`
	SecretLeaks  []scanner.Finding `json:"secretLeaks,omitempty"`
	ErrorCount   int               `json:"errorCount"`
	WarningCount int               `json:"warningCount"`
	Passed       bool              `json:"passed"`
}

func makeIgnoreSet(keys []string) map[string]bool {
	if len(keys) == 0 {
		return nil
	}
	set := make(map[string]bool, len(keys))
	for _, k := range keys {
		if trimmed := strings.TrimSpace(k); trimmed != "" {
			set[trimmed] = true
		}
	}
	return set
}

// Audit compares EnvPath against SchemaPath, validates types, checks .gitignore, and scans for leaked secrets.
func Audit(opts Options) (*Report, error) {
	if opts.SchemaPath == "" {
		opts.SchemaPath = ".env.example"
	}
	if opts.EnvPath == "" {
		opts.EnvPath = ".env"
	}

	ignoredKeys := makeIgnoreSet(opts.IgnoreKeys)

	schemaDoc, err := dotenv.ParseFile(opts.SchemaPath)
	if err != nil {
		return nil, fmt.Errorf("load schema %s: %w", opts.SchemaPath, err)
	}

	report := &Report{
		EnvPath:    opts.EnvPath,
		SchemaPath: opts.SchemaPath,
		SchemaKeys: len(schemaDoc.ByKey),
		Issues:     make([]Issue, 0),
	}

	// 1. Check schema syntax errors and duplicates
	for _, syn := range schemaDoc.SyntaxErrors {
		report.addIssue(SeverityError, "SYNTAX_ERROR", schemaDoc.Path, syn.Line, "",
			fmt.Sprintf("Invalid syntax in schema: %s (%q)", syn.Reason, syn.Content))
	}
	for _, dup := range schemaDoc.Duplicates {
		if ignoredKeys[dup.Key] {
			continue
		}
		report.addIssue(SeverityWarn, "DUPLICATE_KEY", schemaDoc.Path, dup.Line, dup.Key,
			fmt.Sprintf("Duplicate key %q in %s (first defined on line %d)", dup.Key, schemaDoc.Path, dup.FirstLine))
	}

	// 2. Scan schema (.env.example) for accidentally committed secrets
	if opts.ScanSecrets {
		leaks := scanner.ScanDocumentWithOptions(schemaDoc, ignoredKeys)
		report.SecretLeaks = append(report.SecretLeaks, leaks...)
		for _, lk := range leaks {
			sev := SeverityError
			if lk.Severity == "WARN" {
				sev = SeverityWarn
			}
			report.addIssue(sev, lk.RuleID, lk.File, lk.Line, lk.Key,
				fmt.Sprintf("%s in %s: %s=%s", lk.Description, lk.File, lk.Key, lk.MaskedValue))
		}
	}

	// 3. Parse and compare target .env file (if present)
	envDoc, err := dotenv.ParseFile(opts.EnvPath)
	if err != nil {
		if os.IsNotExist(err) {
			report.addIssue(SeverityError, "MISSING_ENV_FILE", opts.EnvPath, 0, "",
				fmt.Sprintf("Target environment file %q not found (run `env-guard sync` or copy %s)", opts.EnvPath, opts.SchemaPath))
			report.finalize(opts.Strict)
			return report, nil
		}
		return nil, fmt.Errorf("load env %s: %w", opts.EnvPath, err)
	}

	report.EnvKeys = len(envDoc.ByKey)

	for _, syn := range envDoc.SyntaxErrors {
		report.addIssue(SeverityError, "SYNTAX_ERROR", envDoc.Path, syn.Line, "",
			fmt.Sprintf("Invalid syntax: %s (%q)", syn.Reason, syn.Content))
	}
	for _, dup := range envDoc.Duplicates {
		if ignoredKeys[dup.Key] {
			continue
		}
		report.addIssue(SeverityWarn, "DUPLICATE_KEY", envDoc.Path, dup.Line, dup.Key,
			fmt.Sprintf("Duplicate key %q (first defined on line %d)", dup.Key, dup.FirstLine))
	}

	// 4. Compare schema keys vs target .env keys
	seenSchemaKeys := make(map[string]bool, len(schemaDoc.Entries))
	for _, schemaEntry := range schemaDoc.Entries {
		if seenSchemaKeys[schemaEntry.Key] {
			continue
		}
		seenSchemaKeys[schemaEntry.Key] = true

		if schemaEntry.Ignored || ignoredKeys[schemaEntry.Key] {
			continue
		}

		envEntry, exists := envDoc.ByKey[schemaEntry.Key]
		if !exists {
			if schemaEntry.Optional {
				continue
			}
			report.addIssue(SeverityError, "MISSING_KEY", envDoc.Path, schemaEntry.Line, schemaEntry.Key,
				fmt.Sprintf("Missing variable %q (defined in %s:%d)", schemaEntry.Key, schemaDoc.Path, schemaEntry.Line))
			continue
		}

		if envEntry.Ignored {
			continue
		}

		// Check empty value
		if strings.TrimSpace(envEntry.Value) == "" {
			if schemaEntry.Required {
				report.addIssue(SeverityError, "EMPTY_REQUIRED", envDoc.Path, envEntry.Line, envEntry.Key,
					fmt.Sprintf("Required variable %q cannot be empty (@required in %s:%d)", envEntry.Key, schemaDoc.Path, schemaEntry.Line))
			} else if !schemaEntry.Optional && !opts.AllowEmpty && strings.TrimSpace(schemaEntry.Value) != "" {
				report.addIssue(SeverityWarn, "EMPTY_VALUE", envDoc.Path, envEntry.Line, envEntry.Key,
					fmt.Sprintf("Variable %q is empty in %s (has example value in %s:%d)", envEntry.Key, envDoc.Path, schemaDoc.Path, schemaEntry.Line))
			}
			continue
		}

		// Validate explicit or inferred type
		expectedType := schemaEntry.ExpectedType
		if expectedType == "" {
			expectedType = InferType(schemaEntry.Key, schemaEntry.Value)
		}
		if expectedType != "" && expectedType != "string" {
			if typeErr := ValidateValueType(envEntry.Value, expectedType, schemaEntry.EnumValues); typeErr != "" {
				report.addIssue(SeverityError, "TYPE_MISMATCH", envDoc.Path, envEntry.Line, envEntry.Key,
					fmt.Sprintf("Variable %q failed %s validation: %s", envEntry.Key, expectedType, typeErr))
			}
		}
	}

	// 5. Check for extra undocumented keys in .env that are missing from .env.example
	seenEnvKeys := make(map[string]bool, len(envDoc.Entries))
	for _, envEntry := range envDoc.Entries {
		if seenEnvKeys[envEntry.Key] {
			continue
		}
		seenEnvKeys[envEntry.Key] = true
		if envEntry.Ignored || ignoredKeys[envEntry.Key] {
			continue
		}
		if _, inSchema := schemaDoc.ByKey[envEntry.Key]; !inSchema {
			report.addIssue(SeverityWarn, "UNDOCUMENTED_KEY", envDoc.Path, envEntry.Line, envEntry.Key,
				fmt.Sprintf("Variable %q is present in %s:%d but undocumented in %s", envEntry.Key, envDoc.Path, envEntry.Line, schemaDoc.Path))
		}
	}

	// 6. Check .gitignore safety (walking up to repo root when inside a git repo)
	if opts.CheckGitignore {
		if covered, checkedPath, shouldWarn := checkGitignoreProtection(opts.EnvPath, opts.GitignorePath); shouldWarn && !covered {
			if checkedPath == "" {
				report.addIssue(SeverityWarn, "GITIGNORE_UNPROTECTED", ".gitignore", 0, filepath.Base(opts.EnvPath),
					fmt.Sprintf("No .gitignore file protects %q in this repository — risk of committing secrets!", filepath.Base(opts.EnvPath)))
			} else {
				report.addIssue(SeverityWarn, "GITIGNORE_UNPROTECTED", checkedPath, 0, filepath.Base(opts.EnvPath),
					fmt.Sprintf("%q is not ignored by %s — risk of committing secrets!", filepath.Base(opts.EnvPath), checkedPath))
			}
		}
	}

	report.finalize(opts.Strict)
	return report, nil
}

func (r *Report) addIssue(sev IssueSeverity, code, file string, line int, key, msg string) {
	r.Issues = append(r.Issues, Issue{
		Severity: sev,
		Code:     code,
		File:     file,
		Line:     line,
		Key:      key,
		Message:  msg,
	})
}

func (r *Report) finalize(strict bool) {
	r.ErrorCount = 0
	r.WarningCount = 0
	for i := range r.Issues {
		if strict && r.Issues[i].Severity == SeverityWarn {
			r.Issues[i].Severity = SeverityError
		}
		if r.Issues[i].Severity == SeverityError {
			r.ErrorCount++
		} else {
			r.WarningCount++
		}
	}
	r.Passed = r.ErrorCount == 0
}

// InferType infers a validation type from a key name and its example value.
func InferType(key, exampleVal string) string {
	val := strings.TrimSpace(exampleVal)
	if val == "" || scanner.IsSafePlaceholder(val) {
		upper := strings.ToUpper(key)
		if upper == "PORT" || strings.HasSuffix(upper, "_PORT") {
			return "port"
		}
		return "string"
	}

	upper := strings.ToUpper(key)
	if upper == "PORT" || strings.HasSuffix(upper, "_PORT") {
		if _, err := strconv.Atoi(val); err == nil {
			return "port"
		}
	}

	lowerVal := strings.ToLower(val)
	if lowerVal == "true" || lowerVal == "false" {
		return "bool"
	}

	if _, err := strconv.Atoi(val); err == nil {
		return "int"
	}

	if strings.HasPrefix(lowerVal, "http://") || strings.HasPrefix(lowerVal, "https://") {
		return "url"
	}

	return "string"
}

// ValidateValueType checks whether val conforms to expectedType. Returns "" if valid, or a reason string.
func ValidateValueType(val, expectedType string, enumValues []string) string {
	v := strings.TrimSpace(val)
	switch strings.ToLower(expectedType) {
	case "int", "integer", "number":
		if _, err := strconv.Atoi(v); err != nil {
			return fmt.Sprintf("expected integer, got %q", v)
		}
	case "port":
		p, err := strconv.Atoi(v)
		if err != nil || p < 1 || p > 65535 {
			return fmt.Sprintf("expected TCP/UDP port (1-65535), got %q", v)
		}
	case "bool", "boolean":
		l := strings.ToLower(v)
		if l != "true" && l != "false" && l != "1" && l != "0" && l != "yes" && l != "no" {
			return fmt.Sprintf("expected boolean (true/false/1/0), got %q", v)
		}
	case "url", "uri":
		u, err := url.Parse(v)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return fmt.Sprintf("expected valid URL with scheme and host, got %q", v)
		}
	case "email":
		if _, err := mail.ParseAddress(v); err != nil {
			return fmt.Sprintf("expected valid email address, got %q", v)
		}
	case "json":
		var js json.RawMessage
		if err := json.Unmarshal([]byte(v), &js); err != nil {
			return fmt.Sprintf("expected valid JSON value, got %q", v)
		}
	case "enum":
		if len(enumValues) > 0 {
			found := false
			for _, allowed := range enumValues {
				if v == allowed {
					found = true
					break
				}
			}
			if !found {
				return fmt.Sprintf("value %q must be one of [%s]", v, strings.Join(enumValues, ", "))
			}
		}
	}
	return ""
}

// checkGitignoreProtection evaluates .gitignore rules (including parent directories up to the
// Git repo root and `!` negation rules) to determine whether envPath is protected.
func checkGitignoreProtection(envPath, explicitGitignore string) (covered bool, reportedPath string, shouldWarn bool) {
	absEnv, err := filepath.Abs(envPath)
	if err != nil {
		absEnv = envPath
	}

	if explicitGitignore != "" {
		raw, err := os.ReadFile(explicitGitignore)
		if err != nil {
			return false, explicitGitignore, false
		}
		absGI, err := filepath.Abs(explicitGitignore)
		if err != nil {
			absGI = explicitGitignore
		}
		rel, err := filepath.Rel(filepath.Dir(absGI), absEnv)
		if err != nil || strings.HasPrefix(rel, "..") {
			rel = filepath.Base(absEnv)
		}
		return evalGitignoreRules(string(raw), filepath.ToSlash(rel), false), explicitGitignore, true
	}

	envDir := filepath.Dir(absEnv)
	gitRoot := findGitRoot(envDir)

	var giPaths []string
	if gitRoot != "" {
		// Walk from envDir up to gitRoot, then reverse so root rules run first and closer rules override.
		for dir := envDir; ; {
			candidate := filepath.Join(dir, ".gitignore")
			if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
				giPaths = append(giPaths, candidate)
			}
			if dir == gitRoot {
				break
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
		// Reverse to root-first order
		for i, j := 0, len(giPaths)-1; i < j; i, j = i+1, j-1 {
			giPaths[i], giPaths[j] = giPaths[j], giPaths[i]
		}
		if len(giPaths) == 0 {
			// Inside a Git repo with no .gitignore anywhere up to root
			return false, "", true
		}
	} else {
		candidate := filepath.Join(envDir, ".gitignore")
		if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
			giPaths = []string{candidate}
		} else {
			return false, "", false
		}
	}

	ignored := false
	lastGI := giPaths[len(giPaths)-1]
	for _, gi := range giPaths {
		raw, err := os.ReadFile(gi)
		if err != nil {
			continue
		}
		rel, err := filepath.Rel(filepath.Dir(gi), absEnv)
		if err != nil || strings.HasPrefix(rel, "..") {
			rel = filepath.Base(absEnv)
		}
		ignored = evalGitignoreRules(string(raw), filepath.ToSlash(rel), ignored)
	}

	return ignored, lastGI, true
}

func findGitRoot(startDir string) string {
	for dir := startDir; ; {
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

// evalGitignoreRules applies .gitignore lines in order on top of initialState for a slash-separated relative file path.
func evalGitignoreRules(content, relPath string, initialState bool) bool {
	ignored := initialState
	baseName := path.Base(relPath)
	segments := strings.Split(relPath, "/")
	dirSegments := segments[:len(segments)-1]

	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		negated := false
		if strings.HasPrefix(line, "!") {
			negated = true
			line = strings.TrimPrefix(line, "!")
			if line == "" {
				continue
			}
		}

		dirOnly := strings.HasSuffix(line, "/")
		if dirOnly {
			line = strings.TrimSuffix(line, "/")
		}

		anchored := strings.HasPrefix(line, "/")
		line = strings.TrimPrefix(line, "/")
		if line == "" {
			continue
		}

		// Normalize leading "**/" (matches at any depth)
		anyDepth := false
		if strings.HasPrefix(line, "**/") {
			anyDepth = true
			line = strings.TrimPrefix(line, "**/")
		}

		matched := false
		if dirOnly {
			// Match against ancestor directory prefixes of relPath
			if !anchored && !strings.Contains(line, "/") {
				for _, seg := range dirSegments {
					if ok, _ := path.Match(line, seg); ok {
						matched = true
						break
					}
				}
			} else {
				prefix := ""
				for _, seg := range dirSegments {
					if prefix == "" {
						prefix = seg
					} else {
						prefix += "/" + seg
					}
					if ok, _ := path.Match(line, prefix); ok {
						matched = true
						break
					}
				}
			}
		} else if anyDepth || (!anchored && !strings.Contains(line, "/")) {
			if ok, _ := path.Match(line, baseName); ok {
				matched = true
			} else if ok, _ := path.Match(line, relPath); ok {
				matched = true
			}
		} else {
			if ok, _ := path.Match(line, relPath); ok {
				matched = true
			}
		}

		if matched {
			ignored = !negated
		}
	}

	return ignored
}

// GenerateExampleFromEnv reads a live .env file and produces a sanitized .env.example string
// with all secrets and credentials replaced by safe typed placeholders.
func GenerateExampleFromEnv(envPath string) (string, int, error) {
	doc, err := dotenv.ParseFile(envPath)
	if err != nil {
		return "", 0, err
	}

	var b strings.Builder
	b.WriteString("# Generated by env-guard (https://github.com/adhir2099/env-guard)\n")
	b.WriteString("# Safe template for version control — real secrets have been sanitized.\n\n")

	seen := make(map[string]bool)
	count := 0
	for _, e := range doc.Entries {
		if seen[e.Key] {
			continue
		}
		seen[e.Key] = true
		count++

		placeholder := dotenv.FormatValue(SanitizeValueForExample(e.Key, e.Value))
		inferred := InferType(e.Key, e.Value)
		if inferred != "string" {
			fmt.Fprintf(&b, "%s=%s # @type=%s\n", e.Key, placeholder, inferred)
		} else if scanner.IsSensitiveKeyName(e.Key) {
			fmt.Fprintf(&b, "%s=%s # @required\n", e.Key, placeholder)
		} else {
			fmt.Fprintf(&b, "%s=%s\n", e.Key, placeholder)
		}
	}

	return b.String(), count, nil
}

// SanitizeValueForExample replaces sensitive values with safe placeholders while keeping safe defaults.
func SanitizeValueForExample(key, val string) string {
	v := strings.TrimSpace(val)
	if v == "" {
		return ""
	}
	if scanner.IsSensitiveKeyName(key) {
		lowerKey := strings.ToLower(key)
		return fmt.Sprintf("your_%s_here", lowerKey)
	}
	// Check if value matches any secret signature or database URI with password
	tmpDoc := &dotenv.Document{
		Path:    "memory",
		Entries: []dotenv.Entry{{Key: key, Value: v, Line: 1}},
	}
	if len(scanner.ScanDocument(tmpDoc)) > 0 {
		if strings.Contains(v, "://") {
			u, err := url.Parse(v)
			if err == nil && u.User != nil {
				return fmt.Sprintf("%s://user:changeme@localhost/%s", u.Scheme, strings.TrimPrefix(u.Path, "/"))
			}
		}
		return fmt.Sprintf("your_%s_here", strings.ToLower(key))
	}
	return v
}

// SyncMissingToEnv appends required/standard keys present in schemaPath but missing from envPath.
func SyncMissingToEnv(envPath, schemaPath string) ([]string, error) {
	return SyncMissingToEnvWithOptions(envPath, schemaPath, SyncOptions{})
}

// SyncMissingToEnvWithOptions appends keys present in schemaPath but missing from envPath,
// properly quoting values that contain spaces, '#', quotes, or newlines.
func SyncMissingToEnvWithOptions(envPath, schemaPath string, opts SyncOptions) ([]string, error) {
	schemaDoc, err := dotenv.ParseFile(schemaPath)
	if err != nil {
		return nil, err
	}

	var existingKeys map[string]dotenv.Entry
	var rawContent string
	if envDoc, err := dotenv.ParseFile(envPath); err == nil {
		existingKeys = envDoc.ByKey
		if b, err := os.ReadFile(envPath); err == nil {
			rawContent = string(b)
		}
	} else if os.IsNotExist(err) {
		existingKeys = make(map[string]dotenv.Entry)
	} else {
		return nil, err
	}

	var added []string
	var appendBuf strings.Builder
	if rawContent != "" && !strings.HasSuffix(rawContent, "\n") {
		appendBuf.WriteByte('\n')
	}

	seen := make(map[string]bool)
	for _, e := range schemaDoc.Entries {
		if seen[e.Key] {
			continue
		}
		seen[e.Key] = true
		if e.Optional && !opts.IncludeOptional {
			continue
		}
		if _, exists := existingKeys[e.Key]; !exists {
			added = append(added, e.Key)
			appendBuf.WriteString(fmt.Sprintf("%s=%s\n", e.Key, dotenv.FormatValue(e.Value)))
		}
	}

	if len(added) > 0 {
		f, err := os.OpenFile(envPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		if _, err := f.WriteString(appendBuf.String()); err != nil {
			return nil, err
		}
	}

	return added, nil
}
