package auditor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
	}

	for _, wantCode := range []string{"TYPE_MISMATCH", "EMPTY_REQUIRED", "MISSING_KEY", "UNDOCUMENTED_KEY", "GITIGNORE_UNPROTECTED"} {
		if !codes[wantCode] {
			t.Errorf("expected issue code %q in report, got issues: %+v", wantCode, rep.Issues)
		}
	}
}

func TestGenerateExampleAndSync(t *testing.T) {
	tmp := t.TempDir()
	envPath := filepath.Join(tmp, ".env")
	examplePath := filepath.Join(tmp, ".env.example")

	liveEnv := `
PORT=3000
DEBUG=true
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
	if count != 4 {
		t.Errorf("expected 4 keys in generated example, got %d", count)
	}
	if strings.Contains(generated, "sk-proj-") || strings.Contains(generated, "v8$Kp2") {
		t.Errorf("generated .env.example leaked secret values:\n%s", generated)
	}

	// Write example with an extra NEW_FEATURE_FLAG and sync back to .env
	generated += "NEW_FEATURE_FLAG=enabled\n"
	if err := os.WriteFile(examplePath, []byte(generated), 0644); err != nil {
		t.Fatal(err)
	}

	added, err := SyncMissingToEnv(envPath, examplePath)
	if err != nil {
		t.Fatalf("SyncMissingToEnv failed: %v", err)
	}
	if len(added) != 1 || added[0] != "NEW_FEATURE_FLAG" {
		t.Errorf("expected [NEW_FEATURE_FLAG] to be synced, got %v", added)
	}
}
