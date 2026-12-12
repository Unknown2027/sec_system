package forensics

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// ErrDossierUnavailable indica uma dependência operacional ausente ou inválida.
// Os chamadores devem tratá-la como falha fechada, nunca como dossier vazio.
var ErrDossierUnavailable = errors.New("serviço de dossier indisponível")

const (
	defaultDossierTimeout = 30 * time.Second
	maxDossierBytes       = 64 << 20
	maxDossierErrorBytes  = 8 << 10
)

// GenerateDossier executa o binário Rust `fcf-forensics dossier` e devolve o ZIP
// assinado gerado. O ambiente do processo é herdado para preservar a
// configuração KEK/KMS, TSA, NTP e S3 do serviço de perícia. A referência e o
// motivo são passados como argumentos separados (sem shell), pelo que não há
// interpretação de metacaracteres. Todos os erros operacionais são
// classificados com ErrDossierUnavailable.
func GenerateDossier(ctx context.Context, binPath, storeDir, forensicRef, reason string) ([]byte, error) {
	binPath = strings.TrimSpace(binPath)
	storeDir = strings.TrimSpace(storeDir)
	forensicRef = strings.TrimSpace(forensicRef)
	reason = strings.TrimSpace(reason)
	if binPath == "" || storeDir == "" || forensicRef == "" || reason == "" {
		return nil, fmt.Errorf("%w: binário, store, forensic_ref e motivo são obrigatórios", ErrDossierUnavailable)
	}
	if len(reason) > 512 {
		return nil, fmt.Errorf("%w: motivo excede 512 caracteres", ErrDossierUnavailable)
	}
	info, err := os.Stat(binPath)
	if err != nil || info.IsDir() || info.Mode().Perm()&0o111 == 0 {
		return nil, fmt.Errorf("%w: binário forense inválido ou não executável", ErrDossierUnavailable)
	}
	if st, err := os.Stat(storeDir); err != nil || !st.IsDir() {
		return nil, fmt.Errorf("%w: store forense inválido", ErrDossierUnavailable)
	}

	tmpDir, err := os.MkdirTemp("", "fcf-forensics-dossier-*")
	if err != nil {
		return nil, fmt.Errorf("%w: criar diretório temporário", ErrDossierUnavailable)
	}
	defer os.RemoveAll(tmpDir)
	outPath := filepath.Join(tmpDir, "dossier.zip")

	runCtx := ctx
	cancel := func() {}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		runCtx, cancel = context.WithTimeout(ctx, defaultDossierTimeout)
	}
	defer cancel()

	cmd := exec.CommandContext(runCtx, binPath,
		"dossier", forensicRef,
		"--store", storeDir,
		"--out", outPath,
		"--reason", reason,
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if len(msg) > maxDossierErrorBytes {
			msg = msg[:maxDossierErrorBytes]
		}
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("%w: geração do dossier excedeu o tempo limite", ErrDossierUnavailable)
		}
		if msg != "" {
			return nil, fmt.Errorf("%w: binário forense falhou: %s", ErrDossierUnavailable, msg)
		}
		return nil, fmt.Errorf("%w: binário forense falhou: %w", ErrDossierUnavailable, err)
	}

	info, err = os.Stat(outPath)
	if err != nil || info.IsDir() || info.Size() == 0 || info.Size() > maxDossierBytes {
		return nil, fmt.Errorf("%w: dossier gerado inválido ou demasiado grande", ErrDossierUnavailable)
	}
	zipBytes, err := os.ReadFile(outPath)
	if err != nil {
		return nil, fmt.Errorf("%w: ler dossier gerado", ErrDossierUnavailable)
	}
	if len(zipBytes) == 0 || len(zipBytes) > maxDossierBytes {
		return nil, fmt.Errorf("%w: dossier gerado inválido ou demasiado grande", ErrDossierUnavailable)
	}
	return zipBytes, nil
}
