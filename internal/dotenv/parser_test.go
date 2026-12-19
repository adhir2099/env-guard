package dotenv

import (
	"strings"
	"testing"
)

func TestParseReaderFeatures(t *testing.T) {
	input := `
# Database config
# @required @type=url
DATABASE_URL="postgres://localhost:5432/app" # main db

export PORT=8080 # @type=port
APP_ENV=staging # @type=enum(dev,staging,prod)
OPTIONAL_KEY= # @optional
IGNORED_SECRET=abc123 # @env-guard-ignore
PORT=9090
INVALID LINE WITHOUT EQUALS
`

	doc, err := ParseReader(strings.NewReader(input), ".env.test")
	if err != nil {
		t.Fatalf("ParseReader failed: %v", err)
	}

	if len(doc.Duplicates) != 1 || doc.Duplicates[0].Key != "PORT" {
		t.Errorf("expected 1 duplicate for PORT, got %+v", doc.Duplicates)
	}
	if len(doc.SyntaxErrors) != 1 {
		t.Errorf("expected 1 syntax error, got %+v", doc.SyntaxErrors)
	}

	dbEntry, ok := doc.ByKey["DATABASE_URL"]
	if !ok || !dbEntry.Required || dbEntry.ExpectedType != "url" || dbEntry.Value != "postgres://localhost:5432/app" {
		t.Errorf("unexpected DATABASE_URL entry: %+v", dbEntry)
	}

	envEntry, ok := doc.ByKey["APP_ENV"]
	if !ok || envEntry.ExpectedType != "enum" || len(envEntry.EnumValues) != 3 {
		t.Errorf("unexpected APP_ENV entry: %+v", envEntry)
	}

	optEntry, ok := doc.ByKey["OPTIONAL_KEY"]
	if !ok || !optEntry.Optional {
		t.Errorf("expected OPTIONAL_KEY to be marked optional: %+v", optEntry)
	}

	ignEntry, ok := doc.ByKey["IGNORED_SECRET"]
	if !ok || !ignEntry.Ignored {
		t.Errorf("expected IGNORED_SECRET to be marked ignored: %+v", ignEntry)
	}
}

func TestParseReaderMultilineQuotedValues(t *testing.T) {
	input := `APP_NAME="Hello World"
PRIVATE_KEY="-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEAtokenline1
MIIEowIBAAKCAQEAtokenline2
-----END RSA PRIVATE KEY-----" # @required
JSON_CFG='{
  "retries": 3,
  "mode": "fast"
}' # @type=json
AFTER_KEY=ok
`
	doc, err := ParseReader(strings.NewReader(input), ".env.multiline")
	if err != nil {
		t.Fatalf("ParseReader failed: %v", err)
	}
	if len(doc.SyntaxErrors) != 0 {
		t.Fatalf("expected 0 syntax errors for multiline values, got %+v", doc.SyntaxErrors)
	}

	pk, ok := doc.ByKey["PRIVATE_KEY"]
	if !ok {
		t.Fatalf("missing PRIVATE_KEY")
	}
	if pk.Line != 2 {
		t.Errorf("expected PRIVATE_KEY start line 2, got %d", pk.Line)
	}
	if !pk.Required {
		t.Errorf("expected trailing # @required pragma after closing quote to apply")
	}
	if !strings.Contains(pk.Value, "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtokenline1\nMIIEowIBAAKCAQEAtokenline2\n-----END RSA PRIVATE KEY-----") {
		t.Errorf("unexpected multiline PRIVATE_KEY value: %q", pk.Value)
	}

	jsonEntry, ok := doc.ByKey["JSON_CFG"]
	if !ok || jsonEntry.ExpectedType != "json" || !strings.Contains(jsonEntry.Value, `"retries": 3`) {
		t.Errorf("unexpected JSON_CFG entry: %+v", jsonEntry)
	}

	if after := doc.ByKey["AFTER_KEY"]; after.Value != "ok" {
		t.Errorf("expected AFTER_KEY=ok after multiline entries, got %+v", after)
	}
}

func TestParseReaderUnclosedMultilineQuote(t *testing.T) {
	input := "BROKEN=\"starts here\nnever closes\n"
	doc, err := ParseReader(strings.NewReader(input), ".env.broken")
	if err != nil {
		t.Fatalf("ParseReader failed: %v", err)
	}
	if len(doc.SyntaxErrors) != 1 || doc.SyntaxErrors[0].Reason != "unclosed quote in value" {
		t.Errorf("expected 1 unclosed quote syntax error, got %+v", doc.SyntaxErrors)
	}
}

func TestFormatValueRoundTrip(t *testing.T) {
	cases := []string{
		"simple",
		"http://localhost:8080/api",
		"My App #1",
		`contains "quotes" and \backslash`,
		"line1\nline2",
		" leading space",
	}

	for _, want := range cases {
		formatted := FormatValue(want)
		doc, err := ParseReader(strings.NewReader("TEST_KEY="+formatted+"\n"), "roundtrip")
		if err != nil {
			t.Fatalf("ParseReader failed for %q (formatted %s): %v", want, formatted, err)
		}
		if len(doc.SyntaxErrors) != 0 {
			t.Fatalf("syntax errors for %q (formatted %s): %+v", want, formatted, doc.SyntaxErrors)
		}
		got := doc.ByKey["TEST_KEY"].Value
		if got != want {
			t.Errorf("round-trip mismatch for %q: formatted=%s got=%q", want, formatted, got)
		}
	}
}
