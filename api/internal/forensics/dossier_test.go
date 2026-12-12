package forensics

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFakeDossierBinary(t *testing.T, dir string) string {
	t.Helper()
	bin := filepath.Join(dir, "fcf-forensics-fake")
	script := "#!/bin/sh\n" +
		"test \"$1\" = dossier || exit 9\n" +
		"out=\"\"\n" +
		"prev=\"\"\n" +
		"for a in \"$@\"; do if [ \"$prev\" = \"--out\" ]; then out=\"$a\"; fi; prev=\"$a\"; done\n" +
		"printf 'PK\\003\\004fake-dossier' > \"$out\"\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return bin
}

func TestGenerateDossierFakeBinary(t *testing.T) {
	dir := t.TempDir()
	store := filepath.Join(dir, "store")
	if err := os.Mkdir(store, 0o700); err != nil {
		t.Fatal(err)
	}
	bin := writeFakeDossierBinary(t, dir)
	out, err := GenerateDossier(context.Background(), bin, store, "forensic:test", "motivo judicial")
	if err != nil {
		t.Fatalf("GenerateDossier: %v", err)
	}
	if !strings.HasPrefix(string(out), "PK") {
		t.Fatalf("ZIP fake inesperado: %q", out)
	}
}

func TestGenerateDossierUnavailableIsFailClosed(t *testing.T) {
	dir := t.TempDir()
	store := filepath.Join(dir, "store")
	if err := os.Mkdir(store, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := GenerateDossier(context.Background(), "", store, "forensic:test", "motivo"); !errors.Is(err, ErrDossierUnavailable) {
		t.Fatalf("binário vazio: esperado ErrDossierUnavailable, obtido %v", err)
	}
	if _, err := GenerateDossier(context.Background(), filepath.Join(dir, "missing"), store, "forensic:test", "motivo"); !errors.Is(err, ErrDossierUnavailable) {
		t.Fatalf("binário ausente: esperado ErrDossierUnavailable, obtido %v", err)
	}
	bin := writeFakeDossierBinary(t, dir)
	if _, err := GenerateDossier(context.Background(), bin, filepath.Join(dir, "missing-store"), "forensic:test", "motivo"); !errors.Is(err, ErrDossierUnavailable) {
		t.Fatalf("store ausente: esperado ErrDossierUnavailable, obtido %v", err)
	}
}
