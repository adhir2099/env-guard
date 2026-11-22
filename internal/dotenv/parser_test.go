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
}
