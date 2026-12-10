package forensics

import (
	"os"
	"testing"
)

// TestRustProducedStoreE2E verifica, com o leitor Go, um store gerado pelo
// binário Rust real (FCF_E2E_STORE). Sem a variável, é ignorado (CI rápido).
func TestRustProducedStoreE2E(t *testing.T) {
	dir := os.Getenv("FCF_E2E_STORE")
	if dir == "" {
		t.Skip("FCF_E2E_STORE não definida")
	}
	src := Source{StoreDir: dir}
	cases, err := ListCases(src, "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	// A ingestão Rust acrescenta uma linha de caso por item; o leitor Go funde
	// as do mesmo forensic_ref (1 caso, 2 evidências seladas).
	if len(cases) != 1 || cases[0].SrcIP != "100.64.12.34" || cases[0].EvidenceHashSHA256 == "" || cases[0].Provenance == "" || len(cases[0].EvidenceIDs) != 2 {
		t.Fatalf("casos Rust lidos pelo Go: %+v", cases)
	}
	res, err := VerifyChainOfCustody(src, "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Valid || res.Checked != 2 || res.Source != "fcf-forensics" {
		t.Fatalf("cadeia Rust verificada pelo Go: %+v", res)
	}
}
