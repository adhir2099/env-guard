package scanner

import (
	"math"
	"regexp"
	"strings"

	"github.com/adhir2099/env-guard/internal/dotenv"
)

// Finding represents a detected secret or credential leak in a configuration file.
type Finding struct {
	File        string  `json:"file"`
	Line        int     `json:"line"`
	Key         string  `json:"key"`
	RuleID      string  `json:"ruleId"`
	Description string  `json:"description"`
	MaskedValue string  `json:"maskedValue"`
	Entropy     float64 `json:"entropy,omitempty"`
	Severity    string  `json:"severity"` // ERROR or WARN
}

type signatureRule struct {
	id          string
	description string
	pattern     *regexp.Regexp
}

var signatureRules = []signatureRule{
	{
		id:          "AWS_ACCESS_KEY_ID",
		description: "AWS Access Key ID detected",
		pattern:     regexp.MustCompile(`\b(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b`),
	},
	{
		// Must come before OPENAI_API_KEY because sk-ant-api03-... also matches the broader sk-... pattern.
		id:          "ANTHROPIC_API_KEY",
		description: "Anthropic Claude API Key detected",
		pattern:     regexp.MustCompile(`\bsk-ant-api03-[A-Za-z0-9_-]{20,}\b`),
	},
	{
		id:          "OPENAI_API_KEY",
		description: "OpenAI API Secret Key detected",
		pattern:     regexp.MustCompile(`\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b`),
	},
	{
		id:          "GITHUB_PAT",
		description: "GitHub Personal Access Token detected",
		pattern:     regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b`),
	},
	{
		id:          "STRIPE_SECRET_KEY",
		description: "Stripe Secret / Restricted API Key detected",
		pattern:     regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}\b`),
	},
	{
		id:          "SLACK_TOKEN",
		description: "Slack Bot / User API Token detected",
		pattern:     regexp.MustCompile(`\bxox[baprs]-[0-9a-zA-Z-]{10,}\b`),
	},
	{
		id:          "SLACK_WEBHOOK",
		description: "Slack Incoming Webhook URL detected",
		pattern:     regexp.MustCompile(`https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+`),
	},
	{
		id:          "GOOGLE_API_KEY",
		description: "Google Cloud / Firebase / Gemini API Key detected",
		pattern:     regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`),
	},
	{
		id:          "SENDGRID_API_KEY",
		description: "SendGrid API Key detected",
		pattern:     regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b`),
	},
	{
		id:          "PRIVATE_KEY_HEADER",
		description: "PEM / OpenSSH Private Key block detected",
		pattern:     regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----`),
	},
	{
		id:          "HARDCODED_JWT",
		description: "Hardcoded JSON Web Token (JWT) detected",
		pattern:     regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`),
	},
}

var dbURIWithCredsRe = regexp.MustCompile(`^(?:postgres|postgresql|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss)://([^:]+):([^@]+)@([^/?#]+)`)

var sensitiveKeyTokens = []string{
	"SECRET", "PASSWORD", "PASSWD", "PWD", "PRIVATE_KEY", "API_KEY", "APIKEY",
	"ACCESS_KEY", "AUTH_TOKEN", "BEARER", "CLIENT_SECRET", "WEBHOOK_SECRET",
	"ENCRYPTION_KEY", "SIGNING_KEY", "MASTER_KEY", "TOKEN",
}

var safePlaceholderSubstrings = []string{
	"your_", "your-", "<your", "changeme", "change_me", "change-me",
	"replace_me", "replaceme", "example_key", "example_secret", "example_token",
	"placeholder", "dummy", "todo", "insert_", "xxxx", "****", "000000",
	"none", "null", "empty", "default", "local_dev", "development",
	"test_secret", "sample", "my_secret", "my-secret", "secret_here",
	"key_here", "token_here", "password_here",
}

// ScanDocument inspects all entries in a parsed dotenv Document for hardcoded secrets.
func ScanDocument(doc *dotenv.Document) []Finding {
	return ScanDocumentWithOptions(doc, nil)
}

// ScanDocumentWithOptions inspects entries in doc while skipping entries marked with
// @env-guard-ignore / @ignore or listed in ignoredKeys.
func ScanDocumentWithOptions(doc *dotenv.Document, ignoredKeys map[string]bool) []Finding {
	var findings []Finding

	for _, entry := range doc.Entries {
		if entry.Ignored || ignoredKeys[entry.Key] {
			continue
		}

		val := strings.TrimSpace(entry.Value)
		if val == "" || IsSafePlaceholder(val) {
			continue
		}

		// 1. Check explicit cryptographic & vendor token signatures
		matchedRule := false
		for _, rule := range signatureRules {
			if rule.pattern.MatchString(val) {
				findings = append(findings, Finding{
					File:        doc.Path,
					Line:        entry.Line,
					Key:         entry.Key,
					RuleID:      rule.id,
					Description: rule.description,
					MaskedValue: MaskString(val),
					Entropy:     ShannonEntropy(val),
					Severity:    "ERROR",
				})
				matchedRule = true
				break
			}
		}
		if matchedRule {
			continue
		}

		// 2. Check database connection URLs with embedded non-local credentials
		if m := dbURIWithCredsRe.FindStringSubmatch(val); len(m) == 4 {
			pass := m[2]
			host := strings.ToLower(m[3])
			isLocal := strings.HasPrefix(host, "localhost") ||
				strings.HasPrefix(host, "127.0.0.1") ||
				strings.HasPrefix(host, "db:") ||
				strings.HasPrefix(host, "mysql:") ||
				strings.HasPrefix(host, "postgres:") ||
				strings.HasPrefix(host, "redis:")

			if !IsSafePlaceholder(pass) && (!isLocal || ShannonEntropy(pass) >= 3.5) {
				findings = append(findings, Finding{
					File:        doc.Path,
					Line:        entry.Line,
					Key:         entry.Key,
					RuleID:      "DATABASE_URI_CREDENTIALS",
					Description: "Database connection URI contains embedded password",
					MaskedValue: MaskString(val),
					Entropy:     ShannonEntropy(pass),
					Severity:    "ERROR",
				})
				continue
			}
		}

		// 3. Check sensitive variable names with high-entropy values
		if IsSensitiveKeyName(entry.Key) {
			ent := ShannonEntropy(val)
			if len(val) >= 16 && ent >= 3.65 {
				findings = append(findings, Finding{
					File:        doc.Path,
					Line:        entry.Line,
					Key:         entry.Key,
					RuleID:      "HIGH_ENTROPY_SECRET",
					Description: "High-entropy secret value assigned to sensitive key",
					MaskedValue: MaskString(val),
					Entropy:     ent,
					Severity:    "ERROR",
				})
			} else if len(val) >= 8 && ent >= 3.0 && !strings.Contains(val, "://") {
				findings = append(findings, Finding{
					File:        doc.Path,
					Line:        entry.Line,
					Key:         entry.Key,
					RuleID:      "POTENTIAL_CREDENTIAL",
					Description: "Non-placeholder value assigned to sensitive variable in template",
					MaskedValue: MaskString(val),
					Entropy:     ent,
					Severity:    "WARN",
				})
			}
		}
	}

	return findings
}

// IsSensitiveKeyName reports whether a variable identifier looks like it holds a secret/credential.
func IsSensitiveKeyName(key string) bool {
	upper := strings.ToUpper(key)
	// Exclude non-secret metadata suffixes like _TIMEOUT, _URL, _PORT, _ENABLED, _EXPIRY
	for _, benignSuffix := range []string{"_PORT", "_HOST", "_TIMEOUT", "_TTL", "_ENABLED", "_EXPIRES", "_EXPIRY", "_REGION", "_ALGO"} {
		if strings.HasSuffix(upper, benignSuffix) {
			return false
		}
	}
	for _, tok := range sensitiveKeyTokens {
		if strings.Contains(upper, tok) {
			return true
		}
	}
	return false
}

// IsSafePlaceholder reports whether a value is a benign dummy/template placeholder.
func IsSafePlaceholder(val string) bool {
	v := strings.TrimSpace(val)
	if v == "" {
		return true
	}
	// Variable interpolation e.g. ${SECRET} or $SECRET
	if strings.HasPrefix(v, "${") && strings.HasSuffix(v, "}") {
		return true
	}
	// Angle-bracket or curly template e.g. <your-key> or {{SECRET}}
	if (strings.HasPrefix(v, "<") && strings.HasSuffix(v, ">")) ||
		(strings.HasPrefix(v, "{{") && strings.HasSuffix(v, "}}")) {
		return true
	}

	lower := strings.ToLower(v)
	if lower == "true" || lower == "false" || lower == "root" || lower == "postgres" || lower == "admin" || lower == "secret" || lower == "password" {
		return true
	}

	for _, sub := range safePlaceholderSubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}

	// Check if all characters are identical (e.g. "xxxxxxxxxxxx")
	allSame := true
	for i := 1; i < len(lower); i++ {
		if lower[i] != lower[0] {
			allSame = false
			break
		}
	}
	return allSame && len(lower) > 2
}

// ShannonEntropy calculates the Shannon entropy in bits per character.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	freq := make(map[rune]int, len(s))
	total := 0
	for _, r := range s {
		freq[r]++
		total++
	}
	var entropy float64
	invTotal := 1.0 / float64(total)
	for _, count := range freq {
		p := float64(count) * invTotal
		entropy -= p * math.Log2(p)
	}
	return math.Round(entropy*100) / 100
}

// MaskString redacts the middle of a string while keeping a short prefix/suffix for identification.
func MaskString(val string) string {
	// Collapse newlines for single-line log safety before masking
	clean := strings.ReplaceAll(strings.ReplaceAll(val, "\r", ""), "\n", "\\n")
	n := len(clean)
	if n == 0 {
		return ""
	}
	if n <= 6 {
		return "******"
	}
	if n <= 12 {
		return clean[:2] + "****" + clean[n-2:]
	}
	return clean[:4] + "****" + clean[n-4:]
}
