package auditor

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func BenchmarkAudit50Keys(b *testing.B) {
	tmp := b.TempDir()
	schemaPath := filepath.Join(tmp, ".env.example")
	envPath := filepath.Join(tmp, ".env")
	giPath := filepath.Join(tmp, ".gitignore")

	var schemaBuf, envBuf strings.Builder
	for i := 0; i < 46; i++ {
		fmt.Fprintf(&schemaBuf, "VAR_%02d=example_%02d\n", i, i)
		fmt.Fprintf(&envBuf, "VAR_%02d=value_%02d\n", i, i)
	}
	schemaBuf.WriteString("PORT=8080 # @required @type=port\n")
	schemaBuf.WriteString("APP_ENV=development # @required @type=enum(development,staging,production)\n")
	schemaBuf.WriteString("APP_URL=https://example.com # @required @type=url\n")
	schemaBuf.WriteString("OPENAI_API_KEY=your_openai_api_key_here # @required\n")

	envBuf.WriteString("PORT=8080\n")
	envBuf.WriteString("APP_ENV=production\n")
	envBuf.WriteString("APP_URL=https://api.example.com\n")
	envBuf.WriteString("OPENAI_API_KEY=local_dev_placeholder_key\n")

	if err := os.WriteFile(schemaPath, []byte(schemaBuf.String()), 0644); err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(envPath, []byte(envBuf.String()), 0600); err != nil {
		b.Fatal(err)
	}
	if err := os.WriteFile(giPath, []byte(".env\n"), 0644); err != nil {
		b.Fatal(err)
	}

	opts := Options{
		EnvPath:        envPath,
		SchemaPath:     schemaPath,
		GitignorePath:  giPath,
		CheckGitignore: true,
		ScanSecrets:    true,
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Audit(opts); err != nil {
			b.Fatal(err)
		}
	}
}
