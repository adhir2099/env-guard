package main

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLISubcommands(t *testing.T) {
	tmp := t.TempDir()
	var buf bytes.Buffer

	// 1. Test `demo` (creates examples and runs check, failing on missing REDIS_URL & STRIPE_WEBHOOK_SECRET)
	demoDir := filepath.Join(tmp, "examples")
	err := execute([]string{"demo", demoDir}, &buf)
	if !errors.Is(err, ErrAuditFailed) {
		t.Fatalf("expected demo audit to flag missing keys with ErrAuditFailed, got: %v", err)
	}

	schemaFile := filepath.Join(demoDir, ".env.example")
	sampleEnv := filepath.Join(demoDir, ".env.sample")

	// 2. Test `sync` to add the missing keys from .env.example into .env.sample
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
