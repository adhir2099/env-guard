package auditor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adhir2099/env-guard/internal/dotenv"
)

func TestAuditDetectsDriftTypesAndSecrets(t *testing.T) {
	tmp := t.TempDir()
	schemaPath := filepath.Join(tmp, ".env.example")
	envPath := filepath.Join(tmp, ".env")
	gitignorePath := filepath.Join(tmp, ".gitignore")

	schemaContent := `
APP_ENV=development # @type=enum(development,staging,production)
PORT=8080 # @type=port
APP_URL=https://example.com # @required @type=url
OPENAI_API_KEY=your_openai_api_key_here # @required
REDIS_HOST=localhost
OPTIONAL_METRICS=false # @optional @type=bool
`
	envContent := `
APP_ENV=invalid_env
PORT=99999
APP_URL=
OPENAI_API_KEY=sk-proj-1234567890abcdefghijklmnop
EXTRA_SECRET_FLAG=true
`
	if err := os.WriteFile(schemaPath, []byte(schemaContent), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envPath, []byte(envContent), 0644); err != nil {
		t.Fatal(err)
	}
	// .gitignore without .env
	if err := os.WriteFile(gitignorePath, []byte("node_modules/\ndist/\n"), 0644); err != nil {
		t.Fatal(err)
	}

	rep, err := Audit(Options{
		EnvPath:        envPath,
		SchemaPath:     schemaPath,
		GitignorePath:  gitignorePath,
		CheckGitignore: true,
		ScanSecrets:    true,
	})
	if err != nil {
		t.Fatalf("Audit failed: %v", err)
	}

	if rep.Passed {
		t.Fatalf("expected Audit to fail, but it passed")
	}

	codes := make(map[string]bool)
	for _, iss := range rep.Issues {
		codes[iss.Code] = true
		if iss.Key == "OPTIONAL_METRICS" {
			t.Errorf("omitted @optional key OPTIONAL_METRICS should not produce an issue, got: %+v", iss)
		}
	}

	for _, wantCode := range []string{"TYPE_MISMATCH", "EMPTY_REQUIRED", "MISSING_KEY", "UNDOCUMENTED_KEY", "GITIGNORE_UNPROTECTED"} {
		if !codes[wantCode] {
			t.Errorf("expected issue code %q in report, got issues: %+v", wantCode, rep.Issues)
		}
	}
}

func TestAuditOptionalAndIgnoreKeys(t *testing.T) {
	tmp := t.TempDir()
	schemaPath := filepath.Join(tmp, ".env.example")
	envPath := filepath.Join(tmp, ".env")

	schemaContent := `
PORT=8080 # @required @type=port
OPTIONAL_HOOK=https://hooks.example.com # @optional @type=url
LEGACY_TOKEN=sk-proj-9a8b7c6d5e4f3g2h1i0j9k8l7m6n5o4p3q2r # @env-guard-ignore
SKIPPED_BY_FLAG=required_value # @required
`
	envContent := `
PORT=3000
LOCAL_ONLY_FLAG=1 # @ignore
`
	if err := os.WriteFile(schemaPath, []byte(schemaContent), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envPath, []byte(envContent), 0644); err != nil {
		t.Fatal(err)
	}

	rep, err := Audit(Options{
		EnvPath:        envPath,
		SchemaPath:     schemaPath,
		CheckGitignore: false,
		ScanSecrets:    true,
		IgnoreKeys:     []string{"SKIPPED_BY_FLAG"},
	})
	if err != nil {
		t.Fatalf("Audit failed: %v", err)
	}
	if !rep.Passed || len(rep.Issues) != 0 {
		t.Fatalf("expected clean pass with @optional, @env-guard-ignore, and IgnoreKeys, got: %+v", rep.Issues)
	}
}

func TestGitignoreParentTraversalAndNegation(t *testing.T) {
	repoRoot := t.TempDir()
	if err := os.Mkdir(filepath.Join(repoRoot, ".git"), 0755); err != nil {
		t.Fatal(err)
	}
	subDir := filepath.Join(repoRoot, "apps", "api")
	if err := os.MkdirAll(subDir, 0755); err != nil {
		t.Fatal(err)
	}

	envPath := filepath.Join(subDir, ".env.local")
	schemaPath := filepath.Join(subDir, ".env.example")
	if err := os.WriteFile(schemaPath, []byte("PORT=8080\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envPath, []byte("PORT=8080\n"), 0644); err != nil {
		t.Fatal(err)
	}

	// 1. Inside git repo with NO .gitignore anywhere -> should warn
	rep, err := Audit(Options{EnvPath: envPath, SchemaPath: schemaPath, CheckGitignore: true})
	if err != nil {
		t.Fatal(err)
	}
	if rep.WarningCount != 1 || rep.Issues[0].Code != "GITIGNORE_UNPROTECTED" {
		t.Fatalf("expected GITIGNORE_UNPROTECTED when repo has no .gitignore, got: %+v", rep.Issues)
	}

	// 2. Root .gitignore ignores .env* -> nested apps/api/.env.local IS protected!
	rootGI := filepath.Join(repoRoot, ".gitignore")
	if err := os.WriteFile(rootGI, []byte(".env*\n!.env.example\n"), 0644); err != nil {
		t.Fatal(err)
	}
	rep, err = Audit(Options{EnvPath: envPath, SchemaPath: schemaPath, CheckGitignore: true})
	if err != nil {
		t.Fatal(err)
	}
	if rep.WarningCount != 0 {
		t.Fatalf("expected parent .gitignore to protect nested .env.local, got: %+v", rep.Issues)
	}

	// 3. Child .gitignore explicitly negates !.env.local -> should warn again!
	childGI := filepath.Join(subDir, ".gitignore")
	if err := os.WriteFile(childGI, []byte("!.env.local\n"), 0644); err != nil {
		t.Fatal(err)
	}
	rep, err = Audit(Options{EnvPath: envPath, SchemaPath: schemaPath, CheckGitignore: true})
	if err != nil {
		t.Fatal(err)
	}
	if rep.WarningCount != 1 || rep.Issues[0].Code != "GITIGNORE_UNPROTECTED" {
		t.Fatalf("expected negation !.env.local to trigger GITIGNORE_UNPROTECTED, got: %+v", rep.Issues)
	}
}

func TestGenerateExampleAndSyncPreservesSpecialCharacters(t *testing.T) {
	tmp := t.TempDir()
	envPath := filepath.Join(tmp, ".env")
	examplePath := filepath.Join(tmp, ".env.example")

	liveEnv := `
PORT=3000
DEBUG=true
APP_TITLE="My App #1"
OPENAI_API_KEY=sk-proj-9a8b7c6d5e4f3g2h1i0j9k8l7m6n5o4p3q2r
JWT_SECRET=v8$Kp2#mQ9!xL4@zR7&wN1^bT5*yC3_hF6
`
	if err := os.WriteFile(envPath, []byte(liveEnv), 0600); err != nil {
		t.Fatal(err)
	}

	generated, count, err := GenerateExampleFromEnv(envPath)
	if err != nil {
		t.Fatalf("GenerateExampleFromEnv failed: %v", err)
	}
	if count != 5 {
		t.Errorf("expected 5 keys in generated example, got %d", count)
	}
	if strings.Contains(generated, "sk-proj-") || strings.Contains(generated, "v8$Kp2") {
		t.Errorf("generated .env.example leaked secret values:\n%s", generated)
	}
	if !strings.Contains(generated, `APP_TITLE="My App #1"`) {
		t.Errorf("expected APP_TITLE with space/# to be quoted in generated example:\n%s", generated)
	}

	// Add a required key containing spaces & '#' plus an optional key
	generated += "GREETING=\"Hello # World\"\nOPTIONAL_NOTE=skip_by_default # @optional\n"
	if err := os.WriteFile(examplePath, []byte(generated), 0644); err != nil {
		t.Fatal(err)
	}

	added, err := SyncMissingToEnv(envPath, examplePath)
	if err != nil {
		t.Fatalf("SyncMissingToEnv failed: %v", err)
	}
	if len(added) != 1 || added[0] != "GREETING" {
		t.Fatalf("expected only [GREETING] synced by default (skipping @optional), got %v", added)
	}

	// Verify synced file re-parses cleanly with intact value
	parsed, err := dotenv.ParseFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.ByKey["GREETING"].Value != "Hello # World" {
		t.Errorf("expected synced GREETING to round-trip as %q, got %q", "Hello # World", parsed.ByKey["GREETING"].Value)
	}

	// Sync again with IncludeOptional=true -> should add OPTIONAL_NOTE
	addedOpt, err := SyncMissingToEnvWithOptions(envPath, examplePath, SyncOptions{IncludeOptional: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(addedOpt) != 1 || addedOpt[0] != "OPTIONAL_NOTE" {
		t.Errorf("expected [OPTIONAL_NOTE] synced when IncludeOptional=true, got %v", addedOpt)
	}
}
