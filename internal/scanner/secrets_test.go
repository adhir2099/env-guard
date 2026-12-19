package scanner

import (
	"strings"
	"testing"

	"github.com/adhir2099/env-guard/internal/dotenv"
)

func TestScanDocumentDetectsLeaksAndIgnoresPlaceholders(t *testing.T) {
	sample := `
# Safe placeholders (should NOT trigger)
OPENAI_API_KEY=your_openai_api_key_here
JWT_SECRET=<insert-jwt-secret>
DB_PASSWORD=changeme
LOCAL_DB_URL=postgres://postgres:postgres@localhost:5432/app_dev

# Suppressed intentionally via inline pragma
IGNORED_OPENAI=sk-proj-9a8b7c6d5e4f3g2h1i0j9k8l7m6n5o4p3q2r # @env-guard-ignore

# Real-looking leaked secrets (SHOULD trigger)
LEAKED_OPENAI=sk-proj-9a8b7c6d5e4f3g2h1i0j9k8l7m6n5o4p3q2r
LEAKED_ANTHROPIC=sk-ant-api03-9a8b7c6d5e4f3g2h1i0j9k8l7m6n5o4p3q2r
LEAKED_AWS=AKIAIOSFODNN7EXAMPLE
LEAKED_GITHUB=ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD
LEAKED_JWT_SECRET=v8$Kp2#mQ9!xL4@zR7&wN1^bT5*yC3_hF6
PROD_DB_URL=postgres://admin:X9#mK2$pL8@qR5vW@prod-db.aws.internal:5432/main
MULTILINE_PEM="-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEAtokenline1
-----END RSA PRIVATE KEY-----"
`
	doc, err := dotenv.ParseReader(strings.NewReader(sample), ".env.example")
	if err != nil {
		t.Fatalf("ParseReader failed: %v", err)
	}

	findings := ScanDocument(doc)
	if len(findings) != 7 {
		t.Fatalf("expected 7 secret findings, got %d: %+v", len(findings), findings)
	}

	foundKeys := make(map[string]string)
	for _, f := range findings {
		foundKeys[f.Key] = f.RuleID
		if strings.Contains(f.MaskedValue, "\n") {
			t.Errorf("masked value for %s should not contain raw newlines: %q", f.Key, f.MaskedValue)
		}
	}

	expected := map[string]string{
		"LEAKED_OPENAI":     "OPENAI_API_KEY",
		"LEAKED_ANTHROPIC":  "ANTHROPIC_API_KEY",
		"LEAKED_AWS":        "AWS_ACCESS_KEY_ID",
		"LEAKED_GITHUB":     "GITHUB_PAT",
		"LEAKED_JWT_SECRET": "HIGH_ENTROPY_SECRET",
		"PROD_DB_URL":       "DATABASE_URI_CREDENTIALS",
		"MULTILINE_PEM":     "PRIVATE_KEY_HEADER",
	}

	for k, wantRule := range expected {
		if gotRule := foundKeys[k]; gotRule != wantRule {
			t.Errorf("key %s: got rule %q, want %q", k, gotRule, wantRule)
		}
	}

	// Verify ignoredKeys parameter also suppresses keys programmatically
	filtered := ScanDocumentWithOptions(doc, map[string]bool{"LEAKED_OPENAI": true, "LEAKED_AWS": true})
	if len(filtered) != 5 {
		t.Errorf("expected 5 findings after ignoring 2 keys, got %d", len(filtered))
	}
}
