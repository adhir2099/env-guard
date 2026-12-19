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
