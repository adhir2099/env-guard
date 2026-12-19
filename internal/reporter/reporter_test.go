package reporter

import (
	"bytes"
	"strings"
	"testing"

	"github.com/adhir2099/env-guard/internal/auditor"
)

func TestPrintAuditReportFormats(t *testing.T) {
	rep := &auditor.Report{
		EnvPath:      ".env",
		SchemaPath:   ".env.example",
		SchemaKeys:   5,
		EnvKeys:      4,
		ErrorCount:   1,
		WarningCount: 1,
		Passed:       false,
		Issues: []auditor.Issue{
			{
				Severity: auditor.SeverityError,
				Code:     "MISSING_KEY",
				File:     ".env",
				Line:     12,
				Key:      "DATABASE_URL",
				Message:  "Missing variable \"DATABASE_URL\"\nCheck 100% of required keys",
			},
			{
				Severity: auditor.SeverityWarn,
				Code:     "UNDOCUMENTED_KEY",
				File:     ".env",
				Line:     18,
				Key:      "DEBUG_LOCAL",
				Message:  "Variable \"DEBUG_LOCAL\" is undocumented",
			},
		},
	}

	var buf bytes.Buffer
	if err := PrintAuditReport(&buf, rep, FormatGitHub, true); err != nil {
		t.Fatal(err)
	}
	ghOut := buf.String()
	if !strings.Contains(ghOut, "::error file=.env,line=12,title=MISSING_KEY::Missing variable \"DATABASE_URL\"%0ACheck 100%25 of required keys") {
		t.Errorf("unexpected github format output (expected escaped newline and percent):\n%s", ghOut)
	}

	buf.Reset()
	if err := PrintAuditReport(&buf, rep, FormatJSON, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"code": "MISSING_KEY"`) {
		t.Errorf("unexpected JSON output:\n%s", buf.String())
	}

	buf.Reset()
	if err := PrintAuditReport(&buf, rep, FormatText, true); err != nil {
		t.Fatal(err)
	}
	textOut := buf.String()
	if !strings.Contains(textOut, "AUDIT FAILED: 1 error(s), 1 warning(s)") {
		t.Errorf("unexpected text output:\n%s", textOut)
	}
	if !strings.Contains(textOut, "\n\n  ✗ AUDIT FAILED:") {
		t.Errorf("expected blank separator line written to io.Writer, got:\n%s", textOut)
	}
}

func TestPrintDiffReportFormats(t *testing.T) {
	rep := &auditor.DiffReport{
		LeftPath:       ".env.staging",
		RightPath:      ".env.production",
		LeftKeys:       3,
		RightKeys:      3,
		UnchangedCount: 1,
		HasDiff:        true,
		OnlyInLeft:     []auditor.DiffEntry{{Key: "DEBUG_SQL", Line: 2, Value: "true"}},
		OnlyInRight:    []auditor.DiffEntry{{Key: "CDN_URL", Line: 2, Value: "https://cdn.example.com"}},
		Changed:        []auditor.DiffChange{{Key: "APP_ENV", LeftLine: 1, RightLine: 1, LeftValue: "staging", RightValue: "production"}},
	}

	var buf bytes.Buffer
	if err := PrintDiffReport(&buf, rep, FormatText, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "APP_ENV: staging -> production") {
		t.Errorf("unexpected text diff output:\n%s", buf.String())
	}

	buf.Reset()
	if err := PrintDiffReport(&buf, rep, FormatJSON, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"hasDiff": true`) {
		t.Errorf("unexpected JSON diff output:\n%s", buf.String())
	}

	buf.Reset()
	if err := PrintDiffReport(&buf, rep, FormatGitHub, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "::warning file=.env.staging,line=2,title=ONLY_IN_LEFT::") {
		t.Errorf("unexpected GitHub diff output:\n%s", buf.String())
	}
}
