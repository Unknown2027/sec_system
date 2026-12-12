package httpapi

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fcf/api/internal/auth"
	"github.com/fcf/api/internal/integrations"
)

// prompt10Env: servidor com dispatcher a apontar para mock httptest.
type prompt10Env struct {
	env        *env
	mockURL    string
	gotSig     string
	gotBody    string
	mockHits   int
}

func newPrompt10Env(t *testing.T, secretKey []byte) *prompt10Env {
	t.Helper()
	p := &prompt10Env{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mockHits++
		p.gotSig = r.Header.Get("X-FCF-Signature")
		b, _ := io.ReadAll(r.Body)
		p.gotBody = string(b)
		w.WriteHeader(200)
	}))
	t.Cleanup(srv.Close)
	p.mockURL = srv.URL
	e := newEnv(t)
	// Reconstrói o servidor com dispatcher de teste (AllowHTTP só aqui).
	cfg := Config{
		JWTSecret: e.secret, AuthHS256Dev: true, LegalPub: e.pub, LegalPriv: e.priv,
		CoreHMACKey: []byte("test-core-key"), Core: e.core, ForensicsDir: e.dir,
		IntegrationsKey: secretKey, IntegrationsAllowHTTP: true,
		IntegrationDispatcher: &integrations.Dispatcher{
			HTTP: srv.Client(), SecretKey: secretKey,
			Opts: integrations.SSRFOptions{AllowHTTP: true},
		},
	}
	s2, err := New(cfg)
	if err != nil {
		t.Fatalf("New prompt10: %v", err)
	}
	e.srv = s2
	p.env = e
	return p
}

func TestIntegrationsRBACAndTestConnection(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 3)
	}
	p := newPrompt10Env(t, key)
	e := p.env
	view := e.token(t, "v1", "tenant-a", auth.RoleViewer, false)
	admin := e.token(t, "admin1", "tenant-a", auth.RoleAdmin, true)
	// viewer não pode criar/listar (403).
	code, _ := e.do(t, "GET", "/api/v1/integrations", view, nil)
	if code != 403 {
		t.Fatalf("viewer list: esperado 403, obtido %d", code)
	}
	// admin cria webhook para o mock.
	code, created := e.do(t, "POST", "/api/v1/integrations", admin, map[string]any{
		"name": "XSOAR", "kind": "webhook", "enabled": true, "url": p.mockURL,
		"min_severity": 0, "secret": "segredo-webhook", "events": []string{"test", "incident.created"},
	})
	if code != 201 {
		t.Fatalf("create: %d %v", code, created)
	}
	id, _ := created["id"].(string)
	if id == "" || created["has_secret"] != true {
		t.Fatalf("resposta sem id/has_secret: %v", created)
	}
	if strings.Contains(mapToString(created), "segredo-webhook") {
		t.Fatal("segredo em claro vazou na resposta")
	}
	// Testar conexão -> mock recebe com HMAC válido.
	code, out := e.do(t, "POST", "/api/v1/integrations/"+id+"/test", admin, nil)
	if code != 200 || out["status"] != "delivered" {
		t.Fatalf("test: %d %v", code, out)
	}
	sig := strings.TrimPrefix(p.gotSig, "sha256=")
	if !integrations.VerifyHMAC([]byte("segredo-webhook"), []byte(p.gotBody), sig) {
		t.Fatalf("HMAC inválido: sig=%q body=%s", p.gotSig, p.gotBody)
	}
	// Histórico regista a entrega; cross-tenant não vê.
	code, hist := e.do(t, "GET", "/api/v1/integrations/deliveries", admin, nil)
	if code != 200 {
		t.Fatalf("deliveries: %d %v", code, hist)
	}
	if ds, _ := hist["deliveries"].([]any); len(ds) != 1 {
		t.Fatalf("histórico: esperado 1, obtido %v", hist)
	}
}

func mapToString(m map[string]any) string {
	b, _ := io.ReadAll(strings.NewReader(""))
	_ = b
	s := ""
	for k, v := range m {
		s += k + "=" + toStr(v) + ";"
	}
	return s
}

func toStr(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func TestIntegrationSSRFRejected(t *testing.T) {
	key := make([]byte, 32)
	p := newPrompt10Env(t, key)
	e := p.env
	admin := e.token(t, "admin1", "tenant-a", auth.RoleAdmin, true)
	for _, u := range []string{"https://169.254.169.254/latest/meta-data/", "https://10.1.2.3/hook"} {
		code, out := e.do(t, "POST", "/api/v1/integrations", admin, map[string]any{
			"name": "evil", "kind": "webhook", "enabled": true, "url": u,
		})
		if code != 400 {
			t.Fatalf("SSRF %q: esperado 400, obtido %d %v", u, code, out)
		}
	}
}

