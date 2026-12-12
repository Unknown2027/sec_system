package httpapi

import (
	"context"
	"strings"
	"testing"

	"github.com/fcf/api/internal/auth"
	"github.com/fcf/api/internal/store"
)

// voiceEnv: servidor com voz ATIVA para tenant-a (env global + allowlist).
func voiceEnv(t *testing.T) *env {
	t.Helper()
	t.Setenv("FCF_VOICE_TENANTS", "tenant-a")
	e := newEnv(t)
	e.srv.cfg.VoiceAssistantEnabled = true
	seedIncidents(t, e)
	_ = e.srv.Store().SetPosture(context.Background(), "tenant-a", "dry_run")
	return e
}

func TestPrompt13VoiceDisabledByDefault(t *testing.T) {
	e := newEnv(t) // sem env, sem allowlist => desligado (INV-1)
	soc := e.token(t, "soc1", "tenant-a", auth.RoleSOCAnalyst, false)
	code, _ := e.do(t, "POST", "/api/v1/assistant/voice-command", soc,
		map[string]any{"transcript": "resume os incidentes"})
	if code != 403 {
		t.Fatalf("voz desligada deve ser 403: %d", code)
	}
	// Mesmo com env global ligado mas sem opt-in do tenant => 403.
	e.srv.cfg.VoiceAssistantEnabled = true
	code, _ = e.do(t, "POST", "/api/v1/assistant/voice-command", soc,
		map[string]any{"transcript": "resume os incidentes"})
	if code != 403 {
		t.Fatalf("sem opt-in do tenant deve ser 403: %d", code)
	}
}

func TestPrompt13VoiceReadIntentsAndAudit(t *testing.T) {
	e := voiceEnv(t)
	soc := e.token(t, "soc1", "tenant-a", auth.RoleSOCAnalyst, false)

	code, out := e.do(t, "POST", "/api/v1/assistant/voice-command", soc,
		map[string]any{"transcript": "resume os incidentes críticos"})
	if code != 200 || out["intent"] != "summary_incidents" {
		t.Fatalf("summary: %d %+v", code, out)
	}
	if data, _ := out["data"].(map[string]any); data == nil || data["critical"].(float64) != 1 {
		t.Fatalf("summary data errado: %+v", out["data"])
	}
	code, out = e.do(t, "POST", "/api/v1/assistant/voice-command", soc,
		map[string]any{"transcript": "qual é a postura de automação?"})
	if code != 200 || out["intent"] != "get_posture" {
		t.Fatalf("posture: %d %+v", code, out)
	}
	code, out = e.do(t, "POST", "/api/v1/assistant/voice-command", soc,
		map[string]any{"transcript": "abre a consola tática"})
	if code != 200 || out["intent"] != "navigate" || out["navigate_to"] != "tactical" {
		t.Fatalf("navigate: %d %+v", code, out)
	}
	// Toda a chamada fica no audit_log.
	auditHas(t, e, "tenant-a", "voice_command", "intent=summary_incidents")
	auditHas(t, e, "tenant-a", "voice_command", "intent=get_posture")
}

func TestPrompt13VoiceNeverExecutesCritical(t *testing.T) {
	e := voiceEnv(t)
	const _ = 0
	soc := e.token(t, "soc1", "tenant-a", auth.RoleSOCAnalyst, false)

	cases := map[string]string{
		"bloqueia o IP 203.0.113.9":      "block_ip",
		"isola o host WS-1042":           "isolate_endpoint",
		"aciona o kill-switch agora":     "kill_switch",
		"emite um token legal para isto": "legal_token",
	}
	for spoken, wantKind := range cases {
		code, out := e.do(t, "POST", "/api/v1/assistant/voice-command", soc,
			map[string]any{"transcript": spoken})
		if code != 200 {
			t.Fatalf("%q: %d %+v", spoken, code, out)
		}
		if out["intent"] != "prepare_action_draft" {
			t.Fatalf("%q: intent=%v (esperado draft)", spoken, out["intent"])
		}
		draft, _ := out["draft"].(map[string]any)
		if draft == nil || draft["kind"] != wantKind {
			t.Fatalf("%q: draft=%+v esperado kind=%s", spoken, draft, wantKind)
		}
		if mc, _ := out["requires_manual_confirmation"].(bool); !mc {
			t.Fatalf("%q: requires_manual_confirmation em falta", spoken)
		}
	}
	// NADA foi despachado ao Core nem houve tokens/rollbacks.
	if e.core.actions != 0 || e.core.rollbacks != 0 {
		t.Fatalf("voz despachou ao Core: actions=%d rollbacks=%d", e.core.actions, e.core.rollbacks)
	}
	inc, found, _ := e.srv.Store().Incident(context.Background(), "tenant-a", "inc-crit")
	if !found || inc.Status != "open" {
		t.Fatalf("voz alterou o estado do incidente: %+v", inc)
	}
}

func TestPrompt13VoiceForensicRBACAndTenantIsolation(t *testing.T) {
	e := voiceEnv(t)
	viewer := e.token(t, "v1", "tenant-a", auth.RoleViewer, false)
	code, out := e.do(t, "POST", "/api/v1/assistant/voice-command", viewer,
		map[string]any{"transcript": "verifica a integridade da cadeia forense"})
	if code != 200 {
		t.Fatalf("viewer verify-chain: %d %+v", code, out)
	}
	if out["intent"] != "verify_chain" {
		t.Fatalf("intent errado: %+v", out)
	}
	if strings.Contains(out["speech_text"].(string), "registos verificados") {
		t.Fatal("viewer recebeu dados forenses por voz (RBAC falhou)")
	}
	// Forensic investigator recebe o veredito.
	inv := e.token(t, "inv1", "tenant-a", auth.RoleForensicInvestigator, false)
	code, out = e.do(t, "POST", "/api/v1/assistant/voice-command", inv,
		map[string]any{"transcript": "verifica a cadeia de custódia"})
	if code != 200 || out["intent"] != "verify_chain" {
		t.Fatalf("inv verify-chain: %d %+v", code, out)
	}
	if data, _ := out["data"].(map[string]any); data == nil || data["valid"] == nil {
		t.Fatalf("inv sem dados de verificação: %+v", out["data"])
	}
	// Tenant sem opt-in => 403 mesmo com a flag global ligada.
	socB := e.token(t, "soc-b", "tenant-b", auth.RoleSOCAnalyst, false)
	code, _ = e.do(t, "POST", "/api/v1/assistant/voice-command", socB,
		map[string]any{"transcript": "resume os incidentes"})
	if code != 403 {
		t.Fatalf("tenant-b sem opt-in deve ser 403: %d", code)
	}
	// Summary do tenant-a nunca inclui incidentes do tenant-b.
	socA := e.token(t, "soc-a", "tenant-a", auth.RoleSOCAnalyst, false)
	code, out = e.do(t, "POST", "/api/v1/assistant/voice-command", socA,
		map[string]any{"transcript": "resume os incidentes abertos"})
	if code != 200 {
		t.Fatalf("summary A: %d", code)
	}
	dump := ""
	if top, _ := out["data"].(map[string]any)["top"].([]any); top != nil {
		for _, it := range top {
			dump += it.(map[string]any)["title"].(string) + ";"
		}
	}
	if strings.Contains(dump, "Segredo B") {
		t.Fatal("resumo de voz vazou incidente de outro tenant")
	}
	_ = store.Incident{}
}
