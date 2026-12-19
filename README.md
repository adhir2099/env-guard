# env-guard

[![Go Reference](https://img.shields.io/badge/go-1.22+-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![CI](https://github.com/adhir2099/env-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/adhir2099/env-guard/actions)
[![Release](https://img.shields.io/github/v/release/adhir2099/env-guard?color=7c3aed)](https://github.com/adhir2099/env-guard/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-amber.svg)](LICENSE)

**Zero-dependency `.env` schema auditor, secret-leak scanner, and environment diff CLI written in Go.**

`env-guard` compares `.env` files against `.env.example`, catches missing or undocumented keys, validates value types (`port`, `url`, `bool`, `int`, `email`, `json`, `enum`), diffs environments without leaking secrets, scans templates for accidentally committed credentials, and verifies `.gitignore` coverage across repository directories.

```text
  env-guard v1.1.0 — Environment & Secret Config Auditor
  ──────────────────────────────────────────────────────────
  Schema:  .env.example (9 keys)
  Target:  .env (8 keys)

  [ERROR] OPENAI_API_KEY         (.env.example:14)
          OpenAI API Secret Key detected in .env.example: OPENAI_API_KEY=sk-p****3q2r
  [ERROR] MISSING_KEY            (.env:10)
          Missing variable "REDIS_URL" (defined in .env.example:10)
  [ERROR] TYPE_MISMATCH          (.env:3)
          Variable "PORT" failed port validation: expected TCP/UDP port (1-65535), got "99999"
  [WARN]  UNDOCUMENTED_KEY       (.env:12)
          Variable "DEBUG_LOCAL" is present in .env:12 but undocumented in .env.example
  [WARN]  GITIGNORE_UNPROTECTED  (.gitignore)
          ".env" is not ignored by .gitignore — risk of committing secrets!

  ✗ AUDIT FAILED: 3 error(s), 2 warning(s)
```

## Features

- **Standard-Library Only:** Built purely on Go's standard library (`go.mod` has zero external dependencies). Ships as a single static binary for Linux, macOS, and Windows.
- **Schema Drift & Multiline Parsing:**
  - Supports single-line and multiline quoted values (such as PEM private keys and multiline JSON), `export` prefixes, UTF-8 BOMs, duplicate key detection, and syntax checks.
  - Flags missing required/standard keys while honoring `# @optional` variables.
  - Flags empty required values and extra undocumented keys in `.env`.
- **Environment Diff (`env-guard diff`):**
  - Compares two `.env` files (e.g. `.env.staging` vs. `.env.production`) and reports keys only in left, only in right, and changed values.
  - Masks sensitive keys and secret-like values automatically by default (`--show-values` to opt in), with `--fail-on-diff` for CI parity checks.
- **Secret & Credential Scanner (`env-guard scan`):**
  - Detects vendor key formats (AWS, Anthropic, OpenAI, GitHub PATs, Stripe, Slack tokens/webhooks, Google/Gemini, SendGrid, PEM private keys, hardcoded JWTs, and database URIs with embedded passwords) plus Shannon entropy heuristics on sensitive variable names.
  - Ignores common template placeholders (`changeme`, `your_*_here`, `<secret>`, `${VAR}`).
- **Comment Pragmas & Per-Key Suppression:**
  - Annotate `.env.example` with `# @required`, `# @optional`, `# @type=port|int|bool|url|email|json|enum(a,b,c)`, or `# @env-guard-ignore` / `# @ignore`.
  - Pass `--ignore-key KEY1,KEY2` (repeatable) to `check`, `scan`, or `diff`.
- **Monorepo-Aware `.gitignore` Checks:**
  - Walks up from the target `.env` directory to the Git repository root, evaluating `.gitignore` files in order including glob patterns and `!` negation rules.
- **Two-Way Sync & Safe Redaction:**
  - `env-guard sync` appends missing required/standard keys with safe quoting (`--include-optional` to include optional keys).
  - `env-guard sync --init-example` generates a sanitized `.env.example` from a live `.env`.
  - `env-guard mask .env` prints a redacted copy safe for bug reports.
- **CI Output Formats (`--format`):** `text`, `json`, and `github` (properly escaped GitHub Actions `::error` / `::warning` annotations).

## Installation

### Prebuilt Binaries

Download the latest archive for Linux, macOS, or Windows from [GitHub Releases](https://github.com/adhir2099/env-guard/releases/latest) and place `env-guard` in your `PATH`.

### Via `go install`

```bash
go install github.com/adhir2099/env-guard/cmd/env-guard@latest
```

### Build from Source

```bash
git clone https://github.com/adhir2099/env-guard.git
cd env-guard
go build -o env-guard ./cmd/env-guard
```

## Usage

```bash
# Audit .env against .env.example
env-guard check
env-guard check --env .env.local --schema .env.example --strict --ignore-key DEBUG_LOCAL

# Compare staging and production configs (secrets masked by default)
env-guard diff .env.staging .env.production
env-guard diff .env.staging .env.production --format json --fail-on-diff

# Scan a directory or file for accidentally committed secrets
env-guard scan .
env-guard scan .env.example --format github

# Sync missing keys into .env (or generate a sanitized .env.example)
env-guard sync
env-guard sync --include-optional
env-guard sync --init-example

# Print a redacted copy of .env for issue reports
env-guard mask .env
```

## Schema Pragmas (`.env.example`)

```dotenv
# Application
APP_ENV=development # @required @type=enum(development,staging,production)
PORT=8080 # @required @type=port
APP_URL=https://example.com # @required @type=url
ENABLE_METRICS=false # @optional @type=bool

# Secrets & Exceptions
JWT_SECRET=your_jwt_secret_here # @required
LEGACY_TEST_TOKEN=fixture_value # @env-guard-ignore
```

## Using in GitHub Actions CI

```yaml
- name: Scan .env templates for leaked secrets
  run: |
    go install github.com/adhir2099/env-guard/cmd/env-guard@v1.1.0
    env-guard scan .env.example --format github
```

## Benchmarks

Measured via `go test -bench=. -benchmem -run='^$' ./...` on Windows (`amd64`, Intel Core i5-11400H, 50-key fixture):

| Benchmark | Time / op | Memory / op | Allocs / op |
| :--- | ---: | ---: | ---: |
| `BenchmarkParseReader50Keys` | ~64 µs | 113 KB | 236 |
| `BenchmarkScanDocument50Keys` | ~40 µs | 2.2 KB | 11 |
| `BenchmarkAudit50Keys` *(full disk audit)* | ~372 µs | 219 KB | 281 |

## Running Tests

```bash
go vet ./...
go test -v ./...
go test -bench=. -benchmem -run='^$' ./...
```

## Changelog

See [CHANGELOG.md](CHANGELOG.md).

## License

Released under the [MIT License](LICENSE) by [adhir2099](https://github.com/adhir2099).
