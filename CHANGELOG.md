# Changelog

All notable changes to `env-guard` are documented in this file.

## [v1.1.0] - 2026-12-19

### Added
- **`env-guard diff <left> <right>`**: Compare two `.env` files (e.g. staging vs. production) with `text`, `json`, and `github` output formats. Masks sensitive keys and secret-like values by default (`--show-values` to opt in) and supports `--fail-on-diff` for CI parity checks.
- **Per-key suppression**: Added `# @env-guard-ignore` / `# @ignore` comment pragmas and repeatable/comma-separated `--ignore-key` flags across `check`, `scan`, and `diff`.
- **Multiline quoted values**: `dotenv.ParseReader` now parses multiline double-quoted and single-quoted values (such as PEM private keys and formatted JSON) with accurate line numbers and trailing pragmas.
- **`sync --include-optional`**: Opt-in flag to also sync `# @optional` variables when desired.
- **Go benchmarks**: Added `BenchmarkParseReader50Keys`, `BenchmarkScanDocument50Keys`, and `BenchmarkAudit50Keys` (`go test -bench=. -benchmem ./...`).

### Fixed
- **Honored `# @optional` in `Audit`**: Omitting a variable annotated with `# @optional` in `.env.example` no longer fails with `ERROR: MISSING_KEY`.
- **Anthropic vs. OpenAI key classification**: Reordered `ANTHROPIC_API_KEY` (`sk-ant-api03-...`) ahead of `OPENAI_API_KEY` (`sk-...`) so Claude keys are no longer misclassified as OpenAI keys.
- **Monorepo `.gitignore` resolution**: Walks parent directories up to `.git` root and evaluates rules in order, including `!` negation patterns, directory patterns, and glob patterns.
- **Safe quoting in `sync` and `--init-example`**: Values containing spaces, `#`, quotes, backslashes, or newlines are now properly double-quoted and escaped via `dotenv.FormatValue` so they round-trip cleanly.
- **`reporter.PrintAuditReport` stdout leak**: Replaced direct `fmt.Println()` with `fmt.Fprintln(w)` and added proper `%`/`\r`/`\n` escaping for GitHub Actions workflow commands.

## [v1.0.1] - 2026-12-12

- Bumped version to `1.0.1` and injected version string via GoReleaser `ldflags`.

## [v1.0.0] - 2026-11-22

- Initial release with `check`, `scan`, `sync`, `mask`, and `demo` commands.
