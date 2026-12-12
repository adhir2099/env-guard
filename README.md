# env-guard

[![Go Reference](https://img.shields.io/badge/go-1.22+-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![CI](https://github.com/adhir2099/env-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/adhir2099/env-guard/actions)
[![Release](https://img.shields.io/github/v/release/adhir2099/env-guard?color=7c3aed)](https://github.com/adhir2099/env-guard/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-amber.svg)](LICENSE)
[![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)](#features)

**Zero-dependency `.env` Schema Auditor & Secret Leak Detector CLI written in pure Go.**

`env-guard` compares your local `.env` against `.env.example`, catches missing or undocumented variables, validates value types (`port`, `url`, `bool`, `int`, `enum`), detects accidentally committed API keys & high-entropy secrets, and verifies `.gitignore` protection—in under **2 milliseconds**.

```text
  env-guard v1.0.1 — Environment & Secret Config Auditor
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
          ".env" is not listed in .gitignore — risk of committing secrets!

  ✗ AUDIT FAILED: 3 error(s), 2 warning(s)
```

---

## Features

* **Zero External Dependencies:** Built 100% on the Go standard library. Single static binary on Windows, macOS, and Linux.
* **Schema Drift Detection:**
  * Flags **missing variables** in `.env` that are required by `.env.example`.
  * Flags **empty required variables** (`KEY=`).
  * Flags **undocumented extra variables** in `.env` that someone forgot to add to `.env.example`.
  * Flags **duplicate variable definitions** and **syntax errors** with exact line numbers.
* **Secret & Credential Leak Scanner:**
  * Built-in signature detection for **OpenAI** (`sk-...`), **Anthropic** (`sk-ant-...`), **AWS** (`AKIA...`), **GitHub PATs** (`ghp_...`, `github_pat_...`), **Stripe** (`sk_live_...`), **Slack** (`xoxb-...` & webhooks), **Google Cloud/Gemini** (`AIza...`), **SendGrid**, **PEM Private Keys**, **Hardcoded JWTs**, and **Database URIs with embedded passwords**.
  * **Shannon Entropy Analysis** on sensitive variable names (`*_SECRET`, `*_PASSWORD`, `*_TOKEN`, `*_KEY`) with smart placeholder filtering (`changeme`, `your_api_key_here`, `<secret>`, `localhost`) to eliminate false positives.
* **Comment Pragma Type Validation:**
  * Annotate `.env.example` with `# @required`, `# @optional`, and `# @type=port|int|bool|url|email|json|enum(dev,staging,prod)`—or let `env-guard` automatically infer types from example values.
* **`.gitignore` Verification:** Warns if `.env` is missing from `.gitignore`.
* **Two-Way Sync & Sanitizer (`env-guard sync`):**
  * `env-guard sync` — Appends missing keys from `.env.example` into `.env` without touching existing values.
  * `env-guard sync --init-example` — Generates a clean, sanitized `.env.example` from your live `.env` with all secrets automatically replaced by safe placeholders.
* **CI-Ready Outputs (`--format`):** Supports `text` (ANSI terminal), `json`, and `github` (native GitHub Actions `::error` PR annotations).

---

## Installation

### Prebuilt Binaries (Windows, macOS, Linux — No Go Required)

Download the latest archive directly from the [GitHub Releases](https://github.com/adhir2099/env-guard/releases/latest) page and extract `env-guard` into your `PATH`.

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

---

## Quick Start

### 1. Audit `.env` Against `.env.example`

```bash
env-guard check
# or specify custom paths and strict mode:
env-guard check --env .env.local --schema .env.example --strict
```

### 2. Scan a Repository for Leaked Secrets in `.env*` Files

```bash
env-guard scan .
```

### 3. Generate a Safe `.env.example` from Your `.env`

Automatically strips real API keys, passwords, and JWT secrets while preserving ports, booleans, and `@type` pragmas:

```bash
env-guard sync --init-example
```

### 4. Sync Missing Variables from `.env.example` into `.env`

```bash
env-guard sync
```

### 5. Print a Redacted `.env` Safe for Bug Reports / Slack

```bash
env-guard mask .env
```

---

## Schema Pragma Annotations (`.env.example`)

`env-guard` works out of the box with any standard `.env.example`, and also supports optional comment pragmas for strict schema validation:

```dotenv
# Application
APP_ENV=development # @required @type=enum(development,staging,production)
PORT=8080 # @required @type=port
APP_URL=https://example.com # @required @type=url
ENABLE_METRICS=false # @optional @type=bool

# Secrets
JWT_SECRET=your_jwt_secret_here # @required
OPENAI_API_KEY=your_openai_api_key_here # @required
```

---

## Using in GitHub Actions CI

Add `env-guard` to your workflow to prevent teammates from committing leaked secrets in `.env.example` or breaking schema syntax, with inline PR annotations:

```yaml
- name: Audit .env.example for leaked secrets
  run: |
    go install github.com/adhir2099/env-guard/cmd/env-guard@latest
    env-guard scan .env.example --format github
```

---

## Running Tests

```bash
go test -v ./...
go vet ./...
```

---

## License

Released under the [MIT License](LICENSE) by [adhir2099](https://github.com/adhir2099).
