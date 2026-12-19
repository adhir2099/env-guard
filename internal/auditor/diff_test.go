package auditor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDiffMasksSecretsAndReportsChanges(t *testing.T) {
	tmp := t.TempDir()
	staging := filepath.Join(tmp, ".env.staging")
	prod := filepath.Join(tmp, ".env.production")

	stagingContent := `
APP_ENV=staging
PORT=8080
SHARED_SAME=true
STAGING_ONLY=debug_mode
OPENAI_API_KEY=sk-proj-staging1234567890abcdefghij
IGNORED_FLAG=a # @env-guard-ignore
CLI_IGNORED=one
`
	prodContent := `
APP_ENV=production
PORT=8080
SHARED_SAME=true
PROD_ONLY_SECRET=v8$Kp2#mQ9!xL4@zR7&wN1^bT5*yC3_hF6
OPENAI_API_KEY=sk-proj-prod99999999999999999999999
IGNORED_FLAG=b
CLI_IGNORED=two
`
	if err := os.WriteFile(staging, []byte(stagingContent), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(prod, []byte(prodContent), 0600); err != nil {
		t.Fatal(err)
	}

	rep, err := Diff(staging, prod, DiffOptions{
		MaskSecrets: true,
		IgnoreKeys:  []string{"CLI_IGNORED"},
	})
	if err != nil {
		t.Fatalf("Diff failed: %v", err)
	}

	if !rep.HasDiff {
		t.Fatalf("expected HasDiff=true")
	}
	if rep.UnchangedCount != 2 {
		t.Errorf("expected 2 unchanged keys (PORT, SHARED_SAME), got %d", rep.UnchangedCount)
	}
	if len(rep.OnlyInLeft) != 1 || rep.OnlyInLeft[0].Key != "STAGING_ONLY" {
		t.Errorf("unexpected OnlyInLeft: %+v", rep.OnlyInLeft)
	}
	if len(rep.OnlyInRight) != 1 || rep.OnlyInRight[0].Key != "PROD_ONLY_SECRET" {
		t.Errorf("unexpected OnlyInRight: %+v", rep.OnlyInRight)
	}
	if !rep.OnlyInRight[0].Masked || strings.Contains(rep.OnlyInRight[0].Value, "Kp2#mQ9") {
		t.Errorf("expected PROD_ONLY_SECRET to be masked, got %+v", rep.OnlyInRight[0])
	}
	if len(rep.Changed) != 2 {
		t.Fatalf("expected 2 changed keys (APP_ENV, OPENAI_API_KEY), got %+v", rep.Changed)
	}

	// APP_ENV is non-sensitive -> raw values shown; OPENAI_API_KEY -> masked
	if rep.Changed[0].Key != "APP_ENV" || rep.Changed[0].LeftValue != "staging" || rep.Changed[0].RightValue != "production" || rep.Changed[0].Masked {
		t.Errorf("unexpected APP_ENV change: %+v", rep.Changed[0])
	}
	if rep.Changed[1].Key != "OPENAI_API_KEY" || !rep.Changed[1].Masked || strings.Contains(rep.Changed[1].RightValue, "prod999") {
		t.Errorf("expected OPENAI_API_KEY change to be masked, got %+v", rep.Changed[1])
	}

	// Verify MaskSecrets=false shows raw values
	rawRep, err := Diff(staging, prod, DiffOptions{MaskSecrets: false, IgnoreKeys: []string{"CLI_IGNORED"}})
	if err != nil {
		t.Fatal(err)
	}
	if rawRep.Changed[1].Masked || !strings.Contains(rawRep.Changed[1].RightValue, "prod999") {
		t.Errorf("expected raw value when MaskSecrets=false, got %+v", rawRep.Changed[1])
	}
}
