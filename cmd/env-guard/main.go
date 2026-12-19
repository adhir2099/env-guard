package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/adhir2099/env-guard/internal/auditor"
	"github.com/adhir2099/env-guard/internal/dotenv"
	"github.com/adhir2099/env-guard/internal/reporter"
	"github.com/adhir2099/env-guard/internal/scanner"
)

// ErrAuditFailed is returned when an audit, secret scan, or strict diff detects failures (exits with code 1).
var ErrAuditFailed = errors.New("audit failed")

// stringSliceFlag allows repeatable or comma-separated flag values (e.g. --ignore-key A,B --ignore-key C).
type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringSliceFlag) Set(val string) error {
	for _, part := range strings.Split(val, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			*s = append(*s, trimmed)
		}
	}
	return nil
}

func main() {
	if err := execute(os.Args[1:], os.Stdout); err != nil {
		if !errors.Is(err, ErrAuditFailed) {
			fmt.Fprintf(os.Stderr, "\n  error: %v\n\n", err)
		}
		os.Exit(1)
	}
}

func execute(args []string, out io.Writer) error {
	if len(args) == 0 {
		return runCheck(nil, out)
	}

	switch args[0] {
	case "-h", "--help", "help":
		printUsage(out)
		return nil
	case "-v", "--version", "version":
		fmt.Fprintf(out, "env-guard v%s\n", reporter.Version)
		return nil
	case "check":
		return runCheck(args[1:], out)
	case "scan":
		return runScan(args[1:], out)
	case "diff":
		return runDiff(args[1:], out)
	case "sync":
		return runSync(args[1:], out)
	case "mask":
		return runMask(args[1:], out)
	case "demo":
		return runDemo(args[1:], out)
	default:
		return runCheck(args, out)
	}
}

func runCheck(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	opts := auditor.Options{
		EnvPath:        ".env",
		SchemaPath:     ".env.example",
		CheckGitignore: true,
		ScanSecrets:    true,
	}
	var formatStr string
	var noColor bool
	var ignoreKeys stringSliceFlag

	fs.StringVar(&opts.EnvPath, "e", opts.EnvPath, "Path to target .env file")
	fs.StringVar(&opts.EnvPath, "env", opts.EnvPath, "Path to target .env file")
	fs.StringVar(&opts.SchemaPath, "s", opts.SchemaPath, "Path to schema .env.example file")
	fs.StringVar(&opts.SchemaPath, "schema", opts.SchemaPath, "Path to schema .env.example file")
	fs.StringVar(&opts.SchemaPath, "example", opts.SchemaPath, "Path to schema .env.example file")
	fs.BoolVar(&opts.Strict, "strict", false, "Treat warnings (extra keys, missing .gitignore) as errors")
	fs.BoolVar(&opts.AllowEmpty, "allow-empty", false, "Allow empty values unless marked @required")
	fs.BoolVar(&opts.CheckGitignore, "gitignore", true, "Verify .env is listed in .gitignore")
	fs.BoolVar(&opts.ScanSecrets, "scan-secrets", true, "Scan schema file for accidentally committed secrets")
	fs.Var(&ignoreKeys, "ignore-key", "Ignore specific variable name(s) (repeatable or comma-separated)")
	fs.StringVar(&formatStr, "f", "text", "Output format: text, json, github")
	fs.StringVar(&formatStr, "format", "text", "Output format: text, json, github")
	fs.BoolVar(&noColor, "no-color", false, "Disable ANSI color output")

	if err := fs.Parse(args); err != nil {
		return err
	}
	opts.IgnoreKeys = ignoreKeys

	rep, err := auditor.Audit(opts)
	if err != nil {
		return err
	}

	fmtType := reporter.Format(strings.ToLower(formatStr))
	if err := reporter.PrintAuditReport(out, rep, fmtType, noColor); err != nil {
		return err
	}

	if !rep.Passed {
		return ErrAuditFailed
	}
	return nil
}

func runScan(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	var formatStr string
	var noColor bool
	var ignoreKeys stringSliceFlag
	fs.StringVar(&formatStr, "f", "text", "Output format: text, json, github")
	fs.StringVar(&formatStr, "format", "text", "Output format: text, json, github")
	fs.Var(&ignoreKeys, "ignore-key", "Ignore specific variable name(s) (repeatable or comma-separated)")
	fs.BoolVar(&noColor, "no-color", false, "Disable ANSI color output")

	flagArgs, positionals := splitFlagsAndPositionals(args, map[string]bool{
		"f": true, "format": true, "ignore-key": true,
	})

	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	target := "."
	if len(positionals) > 0 {
		target = positionals[0]
	}

	files, err := discoverEnvTemplates(target)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return fmt.Errorf("no env files found to scan in %q", target)
	}

	ignoredSet := make(map[string]bool, len(ignoreKeys))
	for _, k := range ignoreKeys {
		ignoredSet[k] = true
	}

	var allFindings []scanner.Finding
	for _, path := range files {
		doc, err := dotenv.ParseFile(path)
		if err != nil {
			return err
		}
		allFindings = append(allFindings, scanner.ScanDocumentWithOptions(doc, ignoredSet)...)
	}

	fmtType := reporter.Format(strings.ToLower(formatStr))
	if err := reporter.PrintScanFindings(out, len(files), allFindings, fmtType, noColor); err != nil {
		return err
	}

	for _, f := range allFindings {
		if f.Severity == "ERROR" {
			return ErrAuditFailed
		}
	}
	return nil
}

func runDiff(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	var formatStr string
	var showValues bool
	var failOnDiff bool
	var noColor bool
	var ignoreKeys stringSliceFlag

	fs.StringVar(&formatStr, "f", "text", "Output format: text, json, github")
	fs.StringVar(&formatStr, "format", "text", "Output format: text, json, github")
	fs.BoolVar(&showValues, "show-values", false, "Show unmasked secret values in diff output")
	fs.BoolVar(&failOnDiff, "fail-on-diff", false, "Exit with code 1 if any differences are detected")
	fs.Var(&ignoreKeys, "ignore-key", "Ignore specific variable name(s) (repeatable or comma-separated)")
	fs.BoolVar(&noColor, "no-color", false, "Disable ANSI color output")

	flagArgs, positionals := splitFlagsAndPositionals(args, map[string]bool{
		"f": true, "format": true, "ignore-key": true,
	})

	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if len(positionals) < 2 {
		return fmt.Errorf("usage: env-guard diff <left-file> <right-file> [--format text|json|github] [--show-values] [--fail-on-diff]")
	}

	rep, err := auditor.Diff(positionals[0], positionals[1], auditor.DiffOptions{
		MaskSecrets: !showValues,
		IgnoreKeys:  ignoreKeys,
	})
	if err != nil {
		return err
	}

	fmtType := reporter.Format(strings.ToLower(formatStr))
	if err := reporter.PrintDiffReport(out, rep, fmtType, noColor); err != nil {
		return err
	}

	if failOnDiff && rep.HasDiff {
		return ErrAuditFailed
	}
	return nil
}

func runSync(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("sync", flag.ContinueOnError)
	var envPath, schemaPath string
	var initExample bool
	var includeOptional bool

	fs.StringVar(&envPath, "env", ".env", "Path to .env file")
	fs.StringVar(&schemaPath, "schema", ".env.example", "Path to .env.example file")
	fs.BoolVar(&initExample, "init-example", false, "Generate sanitized .env.example from .env")
	fs.BoolVar(&includeOptional, "include-optional", false, "Also sync keys marked @optional in schema")

	if err := fs.Parse(args); err != nil {
		return err
	}

	if initExample {
		content, count, err := auditor.GenerateExampleFromEnv(envPath)
		if err != nil {
			return err
		}
		if err := os.WriteFile(schemaPath, []byte(content), 0644); err != nil {
			return err
		}
		fmt.Fprintf(out, "\n  ✓ Generated sanitized %s with %d variable(s) from %s\n\n", schemaPath, count, envPath)
		return nil
	}

	added, err := auditor.SyncMissingToEnvWithOptions(envPath, schemaPath, auditor.SyncOptions{
		IncludeOptional: includeOptional,
	})
	if err != nil {
		return err
	}
	if len(added) == 0 {
		fmt.Fprintf(out, "\n  ✓ %s is already in sync with %s (0 missing keys)\n\n", envPath, schemaPath)
		return nil
	}
	fmt.Fprintf(out, "\n  ✓ Added %d missing key(s) from %s to %s:\n", len(added), schemaPath, envPath)
	for _, k := range added {
		fmt.Fprintf(out, "    + %s\n", k)
	}
	fmt.Fprintln(out)
	return nil
}

func runMask(args []string, out io.Writer) error {
	target := ".env"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		target = args[0]
	}
	doc, err := dotenv.ParseFile(target)
	if err != nil {
		return err
	}

	fmt.Fprintf(out, "# Redacted output of %s (safe for sharing)\n", target)
	for _, e := range doc.Entries {
		val := e.Value
		if scanner.IsSensitiveKeyName(e.Key) || len(scanner.ScanDocument(&dotenv.Document{
			Path:    target,
			Entries: []dotenv.Entry{e},
		})) > 0 {
			val = scanner.MaskString(val)
		}
		fmt.Fprintf(out, "%s=%s\n", e.Key, val)
	}
	return nil
}

func runDemo(args []string, out io.Writer) error {
	demoDir := "examples"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		demoDir = args[0]
	}
	if err := os.MkdirAll(demoDir, 0755); err != nil {
		return err
	}

	schemaFile := filepath.Join(demoDir, ".env.example")
	sampleEnv := filepath.Join(demoDir, ".env.sample")

	schemaContent := `# Application Core
APP_NAME=RhidaliaServer
APP_ENV=development # @required @type=enum(development,staging,production)
PORT=8080 # @required @type=port
APP_URL=http://localhost:8080 # @required @type=url
DEBUG_MODE=true # @type=bool

# Database & Cache
DATABASE_URL=postgres://postgres:changeme@localhost:5432/rhidalia # @required @type=url
REDIS_URL=redis://localhost:6379/0 # @required @type=url

# External APIs & Security
JWT_SECRET=your_jwt_signing_secret_here # @required
OPENAI_API_KEY=your_openai_api_key_here # @required
STRIPE_WEBHOOK_SECRET=your_stripe_webhook_secret_here # @optional
`

	sampleEnvContent := `APP_NAME=RhidaliaServer
APP_ENV=development
PORT=8080
APP_URL=http://localhost:8080
DEBUG_MODE=true
DATABASE_URL=postgres://postgres:localdev@localhost:5432/rhidalia
JWT_SECRET=local_development_placeholder_secret
OPENAI_API_KEY=your_openai_api_key_here
`

	if err := os.WriteFile(schemaFile, []byte(schemaContent), 0644); err != nil {
		return err
	}
	if err := os.WriteFile(sampleEnv, []byte(sampleEnvContent), 0644); err != nil {
		return err
	}

	return runCheck([]string{"--schema", schemaFile, "--env", sampleEnv, "--gitignore=false"}, out)
}

// splitFlagsAndPositionals separates flags from positional arguments so users can place
// flags before or after file arguments (unlike Go's default flag.FlagSet).
func splitFlagsAndPositionals(args []string, valueFlags map[string]bool) (flagArgs []string, positionals []string) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positionals = append(positionals, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			positionals = append(positionals, arg)
			continue
		}
		flagArgs = append(flagArgs, arg)
		if !strings.Contains(arg, "=") {
			name := strings.TrimLeft(arg, "-")
			if valueFlags[name] && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
		}
	}
	return flagArgs, positionals
}

func discoverEnvTemplates(target string) ([]string, error) {
	info, err := os.Stat(target)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return []string{target}, nil
	}

	var files []string
	err = filepath.WalkDir(target, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" || name == "vendor" || name == "dist" || name == "bin" {
				return filepath.SkipDir
			}
			return nil
		}
		base := strings.ToLower(d.Name())
		if strings.HasPrefix(base, ".env") {
			files = append(files, path)
		}
		return nil
	})
	return files, err
}

func printUsage(out io.Writer) {
	fmt.Fprintf(out, `
  🛡️  env-guard v%s
  Lightweight .env Schema Auditor & Secret Leak Detector in Go.

  USAGE:
    env-guard check [--env .env] [--schema .env.example] [flags]
    env-guard scan [dir-or-file] [--format text|json|github] [--ignore-key KEY]
    env-guard diff <fileA> <fileB> [--format text|json|github] [--show-values] [--fail-on-diff]
    env-guard sync [--env .env] [--schema .env.example] [--init-example] [--include-optional]
    env-guard mask [.env]
    env-guard demo

  CHECK FLAGS:
    -e, --env <file>        Target environment file to audit (default ".env")
    -s, --schema <file>     Schema template file to compare against (default ".env.example")
    --strict                Fail on warnings (undocumented extra keys, missing .gitignore)
    --allow-empty           Allow empty values unless marked with # @required
    --gitignore             Verify target .env is protected by .gitignore (default true)
    --scan-secrets          Scan schema template for accidentally hardcoded secrets (default true)
    --ignore-key <keys>     Ignore variable(s) (repeatable or comma-separated)
    -f, --format <fmt>      Output format: text, json, github (default "text")
    --no-color              Disable ANSI color output

  SCHEMA PRAGMA ANNOTATIONS (in .env.example):
    PORT=8080               # @required @type=port
    APP_ENV=development     # @type=enum(development,staging,production)
    DATABASE_URL=...        # @required @type=url
    FEATURE_METRICS=false   # @optional @type=bool
    LEGACY_SECRET=abc       # @env-guard-ignore
`, reporter.Version)
}
