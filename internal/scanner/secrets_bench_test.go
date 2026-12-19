package scanner

import (
	"fmt"
	"strings"
	"testing"

	"github.com/adhir2099/env-guard/internal/dotenv"
)

func BenchmarkScanDocument50Keys(b *testing.B) {
	var sb strings.Builder
	for i := 0; i < 45; i++ {
		fmt.Fprintf(&sb, "SERVICE_%02d_HOST=service-%02d.internal\n", i, i)
	}
	sb.WriteString("OPENAI_API_KEY=your_openai_api_key_here\n")
	sb.WriteString("JWT_SECRET=your_jwt_secret_here\n")
	sb.WriteString("DATABASE_URL=postgres://postgres:changeme@localhost:5432/app\n")
	sb.WriteString("LEAKED_KEY=sk-proj-9a8b7c6d5e4f3g2h1i0j9k8l7m6n5o4p3q2r\n")
	sb.WriteString("LEAKED_AWS=AKIAIOSFODNN7EXAMPLE\n")

	doc, err := dotenv.ParseReader(strings.NewReader(sb.String()), ".env.bench")
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = ScanDocument(doc)
	}
}
