package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fcf/api/internal/auth"
)

func writeFakeForensicsBinary(t *testing.T, dir string) string {
	t.Helper()
	bin := filepath.Join(dir, "fcf-forensics-fake")
	script := "#!/bin/sh\n" +
		"test \"$1\" = dossier || exit 9\n" +
		"out=\"\"\nprev=\"\"\n" +
		"for a in \"$@\"; do if [ \"$prev\" = \"--out\" ]; then out=\"$a\"; fi; prev=\"$a\"; done\n" +
		"printf 'PK\\003\\004fake-dossier' > \"$out\"\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return bin
}

func (e *env) doRaw(t *testing.T, method, path, tok string, body any) (int, *httptest.ResponseRecorder) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	return rec.Code, rec
}

func TestForensicDossierEndpoint(t *testing.T) {
	e := newEnv(t)
	inv := e.token(t, "inv1", "tenant-a", auth.RoleForensicInvestigator, false)

	// Sem binário configurado: fail-closed 503 (nunca inventa um dossier).
	code, _ := e.do(t, "POST", "/api/v1/forensics/dossier", inv, map[string]any{
		"forensic_ref": "forensic:a", "reason": "mandado judicial",
	})
	if code != 503 {
		t.Fatalf("sem FCF_FORENSICS_BIN: esperado 503, obtido %d", code)
	}

	// Motivo em falta: 400 antes de tocar no binário/store.
	code, _ = e.do(t, "POST", "/api/v1/forensics/dossier", inv, map[string]any{
		"forensic_ref": "forensic:a", "reason": "",
	})
	if code != 400 {
		t.Fatalf("motivo em falta: esperado 400, obtido %d", code)
	}

	// Store Rust mínimo: o dossier só pode ser gerado a partir de um caso
	// selado no store Rust (o fixture Core de newEnv serve apenas ListCases).
	rustStore := t.TempDir()
	rustCase := "{\"forensic_ref\":\"forensic:a\",\"client_id\":\"tenant-a\",\"decision_id\":\"d1\",\"incident_id\":\"inc1\",\"target\":\"WS-1\",\"evidence_hash_sha256\":\"abc\",\"simulation\":false,\"evidence_ids\":[\"evidence:a1\"],\"golden_trio\":{\"src_ip\":\"198.51.100.23\",\"src_port\":\"54321\",\"timestamp_utc_ms\":\"1790000000000\"},\"opened_at_utc_ms\":1790000000000,\"closed_at_utc_ms\":0}\n"
	rustItem := "{\"evidence_id\":\"evidence:a1\",\"client_id\":\"tenant-a\",\"decision_id\":\"d1\",\"incident_id\":\"inc1\",\"forensic_ref\":\"forensic:a\",\"kind\":\"log\",\"provenance\":\"perimeter\",\"sha256_hex\":\"abc\",\"sha512_hex\":\"" + strings.Repeat("9", 128) + "\",\"simulation\":false,\"ingested_at_utc_ms\":1790000000000}\n"
	if err := os.WriteFile(filepath.Join(rustStore, "cases.jsonl"), []byte(rustCase), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rustStore, "items.jsonl"), []byte(rustItem), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rustStore, "chain.jsonl"), []byte{}, 0o600); err != nil {
		t.Fatal(err)
	}
	e.srv.cfg.ForensicsStoreDir = rustStore
	e.srv.cfg.ForensicsBin = writeFakeForensicsBinary(t, t.TempDir())

	// Caso de outro tenant: 404 (não vaza existência nem gera ZIP).
	code, _ = e.do(t, "POST", "/api/v1/forensics/dossier", inv, map[string]any{
		"forensic_ref": "forensic:b", "reason": "mandado judicial",
	})
	if code != 404 {
		t.Fatalf("caso de outro tenant: esperado 404, obtido %d", code)
	}

	// Admin sem MFA: gate forense nega (403).
	adminNoMFA := e.token(t, "adm", "tenant-a", auth.RoleAdmin, false)
	code, _ = e.do(t, "POST", "/api/v1/forensics/dossier", adminNoMFA, map[string]any{
		"forensic_ref": "forensic:a", "reason": "mandado judicial",
	})
	if code != 403 {
		t.Fatalf("admin sem MFA: esperado 403, obtido %d", code)
	}

	// Caminho feliz: ZIP fake servido com o content-type correto.
	code, rec := e.doRaw(t, "POST", "/api/v1/forensics/dossier", inv, map[string]any{
		"forensic_ref": "forensic:a", "reason": "mandado judicial",
	})
	if code != 200 {
		t.Fatalf("dossier válido: esperado 200, obtido %d body=%s", code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/zip" {
		t.Fatalf("Content-Type: esperado application/zip, obtido %q", ct)
	}
	if !strings.HasPrefix(rec.Body.String(), "PK") {
		t.Fatalf("body ZIP inesperado: %q", rec.Body.String())
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "forensic_a.dossier.zip") {
		t.Fatalf("Content-Disposition inesperado: %q", cd)
	}
}
