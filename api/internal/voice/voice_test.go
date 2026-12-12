package voice

import (
	"context"
	"strings"
	"testing"

	"github.com/fcf/api/internal/auth"
	"github.com/fcf/api/internal/store"
)

func TestIntentsDeterministic(t *testing.T) {
	cases := []struct {
		text string
		want string
	}{
		{"resume os incidentes críticos", "summary_incidents"},
		{"quantos alertas abertos há?", "summary_incidents"},
		{"qual é a postura de automação", "get_posture"},
		{"verifica a integridade da cadeia", "verify_chain"},
		{"estado dos agentes online", "list_agents"},
		{"abre a consola tática", "navigate"},
		{"vai para o ecrã de agentes", "navigate"},
		{"prepara um rascunho para avaliar política no WS-77", "prepare_action_draft"},
		{"bloqueia o IP 10.0.0.9", "prepare_action_draft"},
		{"liga o kill-switch", "prepare_action_draft"},
		{"emite um token legal", "prepare_action_draft"},
		{"conta-me uma piada", "unknown"},
		{"", "unknown"},
	}
	st := store.NewMemory()
	deps := Deps{Store: st}
	inv := auth.Identity{Subject: "inv", ClientID: "tenant-a", Role: auth.RoleForensicInvestigator}
	for _, c := range cases {
		resp := HandleVoiceCommand(context.Background(), deps, inv, c.text)
		if resp.Intent != c.want {
			t.Errorf("%q: intent=%q esperado %q", c.text, resp.Intent, c.want)
		}
		if resp.SpeechText == "" {
			t.Errorf("%q: speech_text vazio", c.text)
		}
		if resp.Intent == "prepare_action_draft" && !resp.RequiresManualConfirmation {
			t.Errorf("%q: draft sem requires_manual_confirmation", c.text)
		}
	}
}

func TestPrepareDraftParsesTarget(t *testing.T) {
	resp := HandleVoiceCommand(context.Background(), Deps{Store: store.NewMemory()},
		auth.Identity{Subject: "s", ClientID: "t", Role: auth.RoleSOCAnalyst},
		"prepara um rascunho para avaliar política crítica no host 203.0.113.9 com score 93%")
	if resp.Intent != "prepare_action_draft" {
		t.Fatalf("intent=%q", resp.Intent)
	}
	if resp.Draft["target"] != "203.0.113.9" {
		t.Fatalf("target=%v", resp.Draft["target"])
	}
	if resp.Draft["severity"].(int) != 2 {
		t.Fatalf("severity=%v", resp.Draft["severity"])
	}
	if ms, _ := resp.Draft["ml_score"].(float64); ms < 0.89 || ms > 0.97 {
		t.Fatalf("ml_score=%v esperado ~0.93", resp.Draft["ml_score"])
	}
}

func TestVerifyChainRBAC(t *testing.T) {
	deps := Deps{Store: store.NewMemory()}
	for _, id := range []auth.Identity{
		{Subject: "v", ClientID: "t", Role: auth.RoleViewer},
		{Subject: "s", ClientID: "t", Role: auth.RoleSOCAnalyst},
		{Subject: "a", ClientID: "t", Role: auth.RoleAdmin, MFA: false},
	} {
		resp := HandleVoiceCommand(context.Background(), deps, id, "verifica a cadeia forense")
		if strings.Contains(resp.SpeechText, "registos verificados") {
			t.Errorf("papel %s recebeu dados forenses por voz", id.Role)
		}
	}
	inv := auth.Identity{Subject: "inv", ClientID: "t", Role: auth.RoleForensicInvestigator}
	resp := HandleVoiceCommand(context.Background(), deps, inv, "verifica a cadeia forense")
	if !strings.Contains(resp.SpeechText, "registos verificados") {
		t.Errorf("forensic_investigator sem veredito: %q", resp.SpeechText)
	}
}
