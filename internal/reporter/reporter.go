package reporter

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/adhir2099/env-guard/internal/auditor"
	"github.com/adhir2099/env-guard/internal/scanner"
)

// Version is the CLI version string; overridden at build time by GoReleaser ldflags.
var Version = "1.1.0"

const (
	cReset  = "\033[0m"
	cBold   = "\033[1m"
	cRed    = "\033[31m"
	cGreen  = "\033[32m"
	cYellow = "\033[33m"
	cCyan   = "\033[36m"
	cGray   = "\033[90m"
)

// Format controls how audit and scan reports are rendered.
type Format string

const (
	FormatText   Format = "text"
	FormatJSON   Format = "json"
	FormatGitHub Format = "github"
)

// PrintAuditReport writes an auditor.Report to w in the requested Format.
func PrintAuditReport(w io.Writer, rep *auditor.Report, format Format, noColor bool) error {
	switch format {
	case FormatJSON:
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)

	case FormatGitHub:
		for _, iss := range rep.Issues {
			level := "warning"
			if iss.Severity == auditor.SeverityError {
				level = "error"
			}
			msg := escapeGitHubCommand(iss.Message)
			if iss.Line > 0 {
				fmt.Fprintf(w, "::%s file=%s,line=%d,title=%s::%s\n",
					level, iss.File, iss.Line, iss.Code, msg)
			} else {
				fmt.Fprintf(w, "::%s file=%s,title=%s::%s\n",
					level, iss.File, iss.Code, msg)
			}
		}
		return nil

	case FormatText:
		fallthrough
	default:
		col := func(c string) string {
			if noColor {
				return ""
			}
			return c
		}

		fmt.Fprintf(w, "\n  %s%s🛡️  env-guard v%s%s — Environment & Secret Config Auditor\n",
			col(cBold), col(cCyan), Version, col(cReset))
		fmt.Fprintf(w, "  %s──────────────────────────────────────────────────────────%s\n",
			col(cGray), col(cReset))
		fmt.Fprintf(w, "  %sSchema:%s  %s (%d keys)\n", col(cBold), col(cReset), rep.SchemaPath, rep.SchemaKeys)
		fmt.Fprintf(w, "  %sTarget:%s  %s (%d keys)\n\n", col(cBold), col(cReset), rep.EnvPath, rep.EnvKeys)

		if len(rep.Issues) == 0 {
			fmt.Fprintf(w, "  %s%s✓ PASS:%s All environment variables match schema and zero leaked secrets found.\n\n",
				col(cBold), col(cGreen), col(cReset))
			return nil
		}

		for _, iss := range rep.Issues {
			badge := fmt.Sprintf("%s[WARN]%s ", col(cYellow), col(cReset))
			if iss.Severity == auditor.SeverityError {
				badge = fmt.Sprintf("%s[ERROR]%s", col(cRed), col(cReset))
			}
			loc := iss.File
			if iss.Line > 0 {
				loc = fmt.Sprintf("%s:%d", iss.File, iss.Line)
			}
			fmt.Fprintf(w, "  %s %s%-22s%s %s(%s)%s\n",
				badge, col(cBold), iss.Code, col(cReset), col(cGray), loc, col(cReset))
			fmt.Fprintf(w, "          %s\n", iss.Message)
		}

		fmt.Fprintln(w)
		if rep.Passed {
			fmt.Fprintf(w, "  %s%s✓ PASSED WITH WARNINGS:%s 0 errors, %d warning(s)\n\n",
				col(cBold), col(cYellow), col(cReset), rep.WarningCount)
		} else {
			fmt.Fprintf(w, "  %s%s✗ AUDIT FAILED:%s %d error(s), %d warning(s)\n\n",
				col(cBold), col(cRed), col(cReset), rep.ErrorCount, rep.WarningCount)
		}
		return nil
	}
}

// PrintScanFindings writes secret scan results to w in the requested Format.
func PrintScanFindings(w io.Writer, filesScanned int, findings []scanner.Finding, format Format, noColor bool) error {
	switch format {
	case FormatJSON:
		payload := struct {
			FilesScanned int               `json:"filesScanned"`
			Findings     []scanner.Finding `json:"findings"`
			Passed       bool              `json:"passed"`
		}{
			FilesScanned: filesScanned,
			Findings:     findings,
			Passed:       len(findings) == 0,
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(payload)

	case FormatGitHub:
		for _, f := range findings {
			level := "error"
			if f.Severity == "WARN" {
				level = "warning"
			}
			msg := escapeGitHubCommand(fmt.Sprintf("%s (%s=%s)", f.Description, f.Key, f.MaskedValue))
			fmt.Fprintf(w, "::%s file=%s,line=%d,title=%s::%s\n",
				level, f.File, f.Line, f.RuleID, msg)
		}
		return nil

	default:
		col := func(c string) string {
			if noColor {
				return ""
			}
			return c
		}

		fmt.Fprintf(w, "\n  %s%s🔍 env-guard Secret Scanner%s (scanned %d file(s))\n",
			col(cBold), col(cCyan), col(cReset), filesScanned)
		fmt.Fprintf(w, "  %s──────────────────────────────────────────────────────────%s\n",
			col(cGray), col(cReset))

		if len(findings) == 0 {
			fmt.Fprintf(w, "  %s%s✓ CLEAN:%s No hardcoded secrets or high-entropy credentials detected.\n\n",
				col(cBold), col(cGreen), col(cReset))
			return nil
		}

		for _, f := range findings {
			badge := fmt.Sprintf("%s[LEAK]%s ", col(cRed), col(cReset))
			if f.Severity == "WARN" {
				badge = fmt.Sprintf("%s[WARN]%s ", col(cYellow), col(cReset))
			}
			fmt.Fprintf(w, "  %s %s%-24s%s %s%s:%d%s\n",
				badge, col(cBold), f.RuleID, col(cReset), col(cGray), f.File, f.Line, col(cReset))
			fmt.Fprintf(w, "          %s -> %s=%s (entropy: %.2f)\n",
				f.Description, f.Key, f.MaskedValue, f.Entropy)
		}
		fmt.Fprintf(w, "\n  %s%s✗ DETECTED %d SECRET LEAK(S)%s\n\n",
			col(cBold), col(cRed), len(findings), col(cReset))
		return nil
	}
}

func escapeGitHubCommand(s string) string {
	s = strings.ReplaceAll(s, "%", "%25")
	s = strings.ReplaceAll(s, "\r", "%0D")
	s = strings.ReplaceAll(s, "\n", "%0A")
	return s
}

// PrintDiffReport writes an auditor.DiffReport to w in the requested Format.
func PrintDiffReport(w io.Writer, rep *auditor.DiffReport, format Format, noColor bool) error {
	switch format {
	case FormatJSON:
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)

	case FormatGitHub:
		for _, e := range rep.OnlyInLeft {
			msg := escapeGitHubCommand(fmt.Sprintf("Key %q is present in %s but missing in %s", e.Key, rep.LeftPath, rep.RightPath))
			fmt.Fprintf(w, "::warning file=%s,line=%d,title=ONLY_IN_LEFT::%s\n", rep.LeftPath, e.Line, msg)
		}
		for _, e := range rep.OnlyInRight {
			msg := escapeGitHubCommand(fmt.Sprintf("Key %q is present in %s but missing in %s", e.Key, rep.RightPath, rep.LeftPath))
			fmt.Fprintf(w, "::warning file=%s,line=%d,title=ONLY_IN_RIGHT::%s\n", rep.RightPath, e.Line, msg)
		}
		for _, c := range rep.Changed {
			msg := escapeGitHubCommand(fmt.Sprintf("Key %q differs: %s (%s) vs %s (%s)", c.Key, c.LeftValue, rep.LeftPath, c.RightValue, rep.RightPath))
			fmt.Fprintf(w, "::notice file=%s,line=%d,title=VALUE_CHANGED::%s\n", rep.RightPath, c.RightLine, msg)
		}
		return nil

	case FormatText:
		fallthrough
	default:
		col := func(c string) string {
			if noColor {
				return ""
			}
			return c
		}

		fmt.Fprintf(w, "\n  %s%senv-guard v%s%s — Environment Diff\n", col(cBold), col(cCyan), Version, col(cReset))
		fmt.Fprintf(w, "  %s──────────────────────────────────────────────────────────%s\n", col(cGray), col(cReset))
		fmt.Fprintf(w, "  %sLeft:%s   %s (%d keys)\n", col(cBold), col(cReset), rep.LeftPath, rep.LeftKeys)
		fmt.Fprintf(w, "  %sRight:%s  %s (%d keys)\n\n", col(cBold), col(cReset), rep.RightPath, rep.RightKeys)

		if !rep.HasDiff {
			fmt.Fprintf(w, "  %s%s✓ IDENTICAL:%s All %d variable(s) match.\n\n",
				col(cBold), col(cGreen), col(cReset), rep.UnchangedCount)
			return nil
		}

		for _, e := range rep.OnlyInLeft {
			fmt.Fprintf(w, "  %s[- ONLY LEFT ]%s %s%s%s=%s %s(%s:%d)%s\n",
				col(cRed), col(cReset), col(cBold), e.Key, col(cReset), e.Value, col(cGray), rep.LeftPath, e.Line, col(cReset))
		}
		for _, e := range rep.OnlyInRight {
			fmt.Fprintf(w, "  %s[+ ONLY RIGHT]%s %s%s%s=%s %s(%s:%d)%s\n",
				col(cGreen), col(cReset), col(cBold), e.Key, col(cReset), e.Value, col(cGray), rep.RightPath, e.Line, col(cReset))
		}
		for _, c := range rep.Changed {
			fmt.Fprintf(w, "  %s[~ CHANGED   ]%s %s%s%s: %s -> %s\n",
				col(cYellow), col(cReset), col(cBold), c.Key, col(cReset), c.LeftValue, c.RightValue)
		}

		fmt.Fprintf(w, "\n  Summary: %d only in left, %d only in right, %d changed, %d unchanged\n\n",
			len(rep.OnlyInLeft), len(rep.OnlyInRight), len(rep.Changed), rep.UnchangedCount)
		return nil
	}
}
