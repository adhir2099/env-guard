package dotenv

import (
	"fmt"
	"strings"
	"testing"
)

func buildBenchmarkEnv(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "APP_VAR_%03d=value_%03d # @required @type=string\n", i, i)
	}
	b.WriteString("PORT=8080 # @required @type=port\n")
	b.WriteString("APP_ENV=production # @type=enum(development,staging,production)\n")
	return b.String()
}

func BenchmarkParseReader50Keys(b *testing.B) {
	payload := buildBenchmarkEnv(50)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := ParseReader(strings.NewReader(payload), ".env.bench"); err != nil {
			b.Fatal(err)
		}
	}
}
