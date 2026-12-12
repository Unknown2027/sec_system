package httpapi

import (
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/fcf/api/internal/voice"
)

// Prompt 13 (INV-1): assistente de voz por tenant. Sem opt-in explícito
// (flag global FCF_VOICE_ASSISTANT_ENABLED + opt-in do tenant) o endpoint
// responde 403 antes de qualquer processamento — fail-closed.

// voiceEnabledFor resolve o opt-in do tenant a partir do env global.
// (O registo por tenant vive no JWT/flags; sem ele, o default é false.)
func (s *Server) voiceEnabledFor(tenant string) bool {
	_ = tenant
	return s.cfg.VoiceAssistantEnabled && s.voiceOptedIn(tenant)
}

// voiceOptedIn lê o opt-in persistido do tenant (store de utilizadores não
// guarda flags de voz; o opt-in vive no env por tenant via
// FCF_VOICE_TENANTS). Sem configuração explícita => false (INV-1).
func (s *Server) voiceOptedIn(tenant string) bool {
	if v := strings.TrimSpace(voiceTenantAllowlist()); v != "" {
		for _, t := range strings.Split(v, ",") {
			if strings.TrimSpace(t) == tenant {
				return true
			}
		}
		return false
	}
	// Sem allowlist configurada, o teto global sozinho não basta:
	// é preciso opt-in explícito do tenant (default desligado).
	return false
}

func voiceTenantAllowlist() string {
	return strings.TrimSpace(os.Getenv("FCF_VOICE_TENANTS"))
}

// handleVoiceCommand: único ponto de entrada de voz.
//  1. INV-1 gate (403 se desligado para o tenant);
//  2. RBAC: qualquer papel autenticado pode consultar (intenções de
//     leitura reverificam papéis sensíveis, ex.: verify_chain);
//  3. audit_log SEMPRE (intent + resumo), antes da resposta.
func (s *Server) handleVoiceCommand(w http.ResponseWriter, r *http.Request) {
	id, ok := s.needRateLimited(w, r, allRoles()...)
	if !ok {
		return
	}
	if !s.voiceEnabledFor(id.ClientID) {
		s.forbid(r.Context(), w, id, "voice_disabled", fmt.Errorf("assistente de voz desativado para este tenant (INV-1 opt-in)"))
		return
	}
	var body struct {
		Transcript string `json:"transcript"`
		AudioB64   string `json:"audio_b64,omitempty"`
		Lang       string `json:"lang,omitempty"`
	}
	if err := decode(r, &body); err != nil {
		errJSON(w, 400, "JSON inválido")
		return
	}
	transcript := strings.TrimSpace(body.Transcript)
	if transcript == "" && strings.TrimSpace(body.AudioB64) != "" {
		// Áudio sem STT configurado: recusar (nunca inventar transcrição).
		errJSON(w, 400, "áudio sem provider STT configurado (defina a transcrição textual ou ligue um provider self-hosted)")
		s.audit(r.Context(), id, "voice_command", "intent=stt_not_configured audio=present transcript=vazio")
		return
	}
	if len(transcript) > 2000 {
		transcript = transcript[:2000]
	}
	deps := voice.Deps{
		Store:             s.st,
		Core:              s.cfg.Core,
		ForensicsDir:      s.cfg.ForensicsDir,
		ForensicsStoreDir: s.cfg.ForensicsStoreDir,
	}
	resp := voice.HandleVoiceCommand(r.Context(), deps, id, transcript)
	// Audit obrigatório em toda a chamada (inclui recusas sem dados).
	summary := transcript
	if len(summary) > 120 {
		summary = summary[:120] + "…"
	}
	s.audit(r.Context(), id, "voice_command",
		fmt.Sprintf("intent=%s transcript=%q manual_confirmation=%v", resp.Intent, summary, resp.RequiresManualConfirmation))
	writeJSON(w, 200, resp)
}
