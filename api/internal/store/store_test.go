package store

import (
	"context"
	"os"
	"testing"
	"time"
)

// runStoreContract exercita o contrato Store (serve para MemoryStore e,
// com FCF_TEST_DATABASE_URL, para PostgresStore).
func runStoreContract(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()
	uniq := time.Now().Format("150405.000000")
	ta, tb := "tenant-a-"+uniq, "tenant-b-"+uniq

	// Posture default "observe" + atualização + validação.
	p, err := s.Posture(ctx, ta)
	if err != nil || p.AutomationLevel != "observe" {
		t.Fatalf("posture default: %+v err=%v", p, err)
	}
	if err := s.SetPosture(ctx, ta, "auto_contain"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPosture(ctx, ta, "bogus"); err == nil {
		t.Fatal("posture inválida aceite")
	}

	// OptIns: INV-1 (enabled exige consent).
	if err := s.SetOptIn(ctx, ta, "ueba", OptIn{Enabled: true}); err == nil {
		t.Fatal("optin enabled sem consent aceite")
	}
	if err := s.SetOptIn(ctx, ta, "ueba", OptIn{Enabled: true, ConsentRecordRef: "doc-1"}); err != nil {
		t.Fatal(err)
	}
	opts, err := s.OptIns(ctx, ta)
	if err != nil || !opts["ueba"].Enabled || len(opts) != 3 {
		t.Fatalf("optins: %+v err=%v", opts, err)
	}

	// Protected assets normalizados (trim+lowercase), isolados por tenant.
	if err := s.AddProtected(ctx, ta, " DC01.Corp "); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.IsProtected(ctx, ta, "dc01.corp"); !ok {
		t.Fatal("dc01.corp devia estar protegido")
	}
	if ok, _ := s.IsProtected(ctx, tb, "dc01.corp"); ok {
		t.Fatal("isolamento tenant quebrado (protected)")
	}

	// Canaries + remoção.
	if _, err := s.AddCanary(ctx, Canary{ID: "can-1", ClientID: ta, Kind: "dns", Target: "x"}); err != nil {
		t.Fatal(err)
	}
	if cans, _ := s.Canaries(ctx, ta); len(cans) != 1 {
		t.Fatalf("canaries: %v", cans)
	}

	// Approval em duas etapas: pending invisível ao FindApproval; só após
	// ConfirmApproval por 2.º sujeito é que conta. Auto-confirmação bloqueada.
	ap := &Approval{ID: "appr-1", ClientID: ta, ActionType: "isolate_endpoint",
		Target: "10.0.0.1", Status: ApprovalPending, RequesterSubject: "a",
		Approvers: []string{"a"}, Roles: []string{"soc_analyst"}}
	if err := s.PutApproval(ctx, ap); err != nil {
		t.Fatal(err)
	}
	if _, found, _ := s.Approval(ctx, "appr-1", tb); found {
		t.Fatal("approval visível cross-tenant")
	}
	if _, found, _ := s.FindApproval(ctx, ta, "isolate_endpoint", "10.0.0.1", ""); found {
		t.Fatal("pending não deve contar como aprovado")
	}
	if _, ok, _ := s.ConfirmApproval(ctx, "appr-1", ta, "a", "soc_analyst"); ok {
		t.Fatal("auto-confirmação aceite pelo store")
	}
	conf, okc, errc := s.ConfirmApproval(ctx, "appr-1", ta, "b", "legal_approver")
	if errc != nil || !okc || conf.Status != ApprovalApproved || conf.ConfirmerSubject != "b" {
		t.Fatalf("ConfirmApproval: ok=%v err=%v conf=%+v", okc, errc, conf)
	}
	if _, found, _ := s.FindApproval(ctx, ta, "isolate_endpoint", "10.0.0.1", ""); !found {
		t.Fatal("FindApproval não encontrou aprovado")
	}
	// Users por tenant.
	if err := s.UpsertUser(ctx, User{ClientID: ta, Subject: "marta", Role: "legal_approver", MFA: true}); err != nil {
		t.Fatal(err)
	}
	if us, _ := s.Users(ctx, ta); len(us) != 1 || us[0].Subject != "marta" {
		t.Fatalf("Users: %+v", us)
	}

	// Token: desconhecido = revogado (fail-closed); revoke por token/caso.
	if rev, _ := s.TokenRevoked(ctx, "inexistente"); !rev {
		t.Fatal("token desconhecido devia contar como revogado")
	}
	if err := s.PutToken(ctx, &LegalTokenRecord{TokenID: "tok-1", ClientID: ta, CaseID: "case-1"}); err != nil {
		t.Fatal(err)
	}
	if rev, _ := s.TokenRevoked(ctx, "tok-1"); rev {
		t.Fatal("tok-1 devia estar ativo")
	}
	if n, _ := s.RevokeByCase(ctx, ta, "case-1"); n != 1 {
		t.Fatalf("RevokeByCase=%d", n)
	}
	if rev, _ := s.TokenRevoked(ctx, "tok-1"); !rev {
		t.Fatal("tok-1 devia estar revogado")
	}

	// Pending + ExpireDue marca rolled_back uma única vez.
	now := time.Now().UnixMilli()
	if err := s.PutPending(ctx, &PendingAction{ActionID: "act-1", ClientID: ta, ExpiresAt: now - 1}); err != nil {
		t.Fatal(err)
	}
	due, _ := s.ExpireDue(ctx, ta, now)
	if len(due) != 1 || !due[0].RolledBack {
		t.Fatalf("ExpireDue: %+v", due)
	}
	if due2, _ := s.ExpireDue(ctx, ta, now); len(due2) != 0 {
		t.Fatalf("ExpireDue repetido: %v", due2)
	}

	// Auditoria encadeada POR TENANT: seq 1..n, prev_hash = hash anterior.
	e1, err := s.Audit(ctx, "actor", ta, "a1", "d1")
	if err != nil {
		t.Fatal(err)
	}
	e2, err := s.Audit(ctx, "actor", ta, "a2", "d2")
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := s.Audit(ctx, "actor", tb, "b1", "d")
	if e1.Seq != 1 || e2.Seq != 2 || e2.PrevHash != e1.Hash || b1.Seq != 1 || b1.PrevHash != "" {
		t.Fatalf("cadeia por tenant quebrada: %+v %+v %+v", e1, e2, b1)
	}
	log, _ := s.AuditLog(ctx, ta)
	if len(log) != 2 || log[1].Hash != e2.Hash {
		t.Fatalf("AuditLog tenant-a: %+v", log)
	}
}

func TestMemoryStoreContract(t *testing.T) { runStoreContract(t, NewMemory()) }

func TestPostgresStoreContract(t *testing.T) {
	url := os.Getenv("FCF_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("FCF_TEST_DATABASE_URL não definido (integração Postgres omitida)")
	}
	s, err := NewPostgres(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	runStoreContract(t, s)

	// Append-only: UPDATE/DELETE em audit_log têm de falhar (trigger).
	if _, err := s.Pool().Exec(ctx, `UPDATE audit_log SET detail='x' WHERE client_id LIKE $1`, "tenant-a-%"); err == nil {
		t.Fatal("UPDATE em audit_log devia ser recusado (append-only)")
	}
	if _, err := s.Pool().Exec(ctx, `DELETE FROM audit_log WHERE client_id LIKE $1`, "tenant-a-%"); err == nil {
		t.Fatal("DELETE em audit_log devia ser recusado (append-only)")
	}
}
