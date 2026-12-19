package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLISubcommands(t *testing.T) {
	tmp := t.TempDir()
	var buf bytes.Buffer

	// 1. Test `demo` (creates examples and runs check, failing on missing required REDIS_URL while skipping @optional STRIPE_WEBHOOK_SECRET)
	demoDir := filepath.Join(tmp, "examples")
	err := execute([]string{"demo", demoDir}, &buf)
	if !errors.Is(err, ErrAuditFailed) {
		t.Fatalf("expected demo audit to flag missing required REDIS_URL with ErrAuditFailed, got: %v", err)
	}
	if strings.Contains(buf.String(), "STRIPE_WEBHOOK_SECRET") {
		t.Errorf("expected @optional STRIPE_WEBHOOK_SECRET to not fail audit:\n%s", buf.String())
	}

	schemaFile := filepath.Join(demoDir, ".env.example")
	sampleEnv := filepath.Join(demoDir, ".env.sample")

	// 2. Test `sync` to add missing required keys from .env.example into .env.sample
	buf.Reset()
	if err := execute([]string{"sync", "--env", sampleEnv, "--schema", schemaFile}, &buf); err != nil {
		t.Fatalf("sync failed: %v", err)
	}

	// 3. Re-run `check` — should now PASS with 0 errors!
	buf.Reset()
	if err := execute([]string{"check", "--env", sampleEnv, "--schema", schemaFile, "--gitignore=false", "--no-color"}, &buf); err != nil {
		t.Fatalf("expected check after sync to pass, got error: %v\nOutput:\n%s", err, buf.String())
	}

	// 4. Test `scan` on clean schema file
	buf.Reset()
	if err := execute([]string{"scan", schemaFile, "--no-color"}, &buf); err != nil {
		t.Fatalf("expected scan on clean schema to pass, got: %v", err)
	}

	// 5. Test `mask` on sample env file
	buf.Reset()
	if err := execute([]string{"mask", sampleEnv}, &buf); err != nil {
		t.Fatalf("mask failed: %v", err)
	}
	if !strings.Contains(buf.String(), "JWT_SECRET=loca****cret") {
		t.Errorf("expected JWT_SECRET to be masked in output:\n%s", buf.String())
	}
}

func TestCLIDiffAndIgnoreKey(t *testing.T) {
	tmp := t.TempDir()
	left := filepath.Join(tmp, ".env.staging")
	right := filepath.Join(tmp, ".env.prod")

	if err := os.WriteFile(left, []byte("APP_ENV=staging\nPORT=8080\nOPENAI_API_KEY=sk-proj-staging1234567890abcdefgh\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(right, []byte("APP_ENV=production\nPORT=8080\nOPENAI_API_KEY=sk-proj-prod999999999999999999999\nPROD_ONLY=1\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// 1. diff with default secret masking & --fail-on-diff
	var buf bytes.Buffer
	err := execute([]string{"diff", left, right, "--fail-on-diff", "--no-color"}, &buf)
	if !errors.Is(err, ErrAuditFailed) {
		t.Fatalf("expected ErrAuditFailed with --fail-on-diff, got: %v", err)
	}
	out := buf.String()
	if strings.Contains(out, "prod99999") {
		t.Errorf("diff leaked raw OPENAI_API_KEY in default masked mode:\n%s", out)
	}
	if !strings.Contains(out, "APP_ENV: staging -> production") || !strings.Contains(out, "PROD_ONLY=1") {
		t.Errorf("expected diff summary to include APP_ENV and PROD_ONLY:\n%s", out)
	}

	// 2. diff ignoring all differing keys passes even with --fail-on-diff
	buf.Reset()
	err = execute([]string{"diff", left, right, "--ignore-key", "APP_ENV,OPENAI_API_KEY", "--ignore-key", "PROD_ONLY", "--fail-on-diff", "--no-color"}, &buf)
	if err != nil {
		t.Fatalf("expected diff to pass when all differing keys are ignored, got: %v\nOutput:\n%s", err, buf.String())
	}

	// 3. scan with --ignore-key skips the leaked key
	buf.Reset()
	err = execute([]string{"scan", right, "--ignore-key", "OPENAI_API_KEY", "--no-color"}, &buf)
	if err != nil {
		t.Fatalf("expected scan to pass when OPENAI_API_KEY is ignored, got: %v\nOutput:\n%s", err, buf.String())
	}
}
