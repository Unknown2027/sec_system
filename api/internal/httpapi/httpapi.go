package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fcf/api/internal/auth"
	"github.com/fcf/api/internal/coreclient"
	corepb "github.com/fcf/api/internal/corepb"
	"github.com/fcf/api/internal/feed"
	"github.com/fcf/api/internal/integrations"
	"github.com/fcf/api/internal/forensics"
	"github.com/fcf/api/internal/legal"
	"github.com/fcf/api/internal/licensing"
	"github.com/fcf/api/internal/observability"
	"github.com/fcf/api/internal/policy"
	"github.com/fcf/api/internal/store"
)

// Config: segredos apenas via ambiente (zero hardcoded). Sem JWT secret ou
// sem chave de assinatura, os controlos correspondentes falham fechados.
type Config struct {
	JWTSecret []byte
	// AuthHS256Dev liga o modo HS256 (dev/testes). Em produção deve ficar
	// desligado e usar-se OIDC/JWKS (Verifier). Ver FCF_ALLOW_HS256_DEV.
	AuthHS256Dev bool
	// OIDCVerifier verifica JWTs RS256/EdDSA via JWKS do IdP (produção).
	OIDCVerifier *auth.Verifier
	// SessionCookieSecure força Secure nos cookies de sessão (default true;
	// false apenas em dev HTTP local).
	SessionCookieSecure bool
	// RateLimit por IP+sub nos endpoints críticos; 0 => defaults seguros.
	RateLimitPerMinute int
	LegalPub           []byte // ed25519.PublicKey
	LegalPriv          []byte // ed25519.PrivateKey (para emitir token legal)
	CoreHMACKey        []byte // FCF_DECISION_HMAC_KEY (derivação do token do Core)
	Core               coreclient.Client
	Store              store.Store // persistência; nil => MemoryStore (dev/teste)
	DatabaseURL        string      // FCF_DATABASE_URL (PostgreSQL); usado se Store==nil
	Env                string      // FCF_ENV; "production" => fail-closed sem DB
	ForensicsDir       string      // audit sink do Core (JSONL); vazio => sem casos Core
	ForensicsStoreDir  string      // store Rust fcf-forensics (FCF_FORENSICS_STORE); vazio => auto-deteção em ForensicsDir
	ForensicsBin       string      // binário Rust fcf-forensics (FCF_FORENSICS_BIN); vazio => dossier indisponível (fail-closed)
	ActionTTLDefault   time.Duration
	// Prompt 5 (fecho): intervalo do reconciliador periódico de TTL
	// (0 => 30s por omissão em StartTTLReconciler; env
	// FCF_TTL_RECONCILE_INTERVAL_SECS).
	TTLReconcileInterval time.Duration
	// CORSOrigins: origens exatas permitidas para o browser (dashboard).
	// Vazio => CORS desativado (fail-closed para cross-origin).
	CORSOrigins []string
	// Prompt 4: hub SSE do feed de incidentes (nil => stream só com
	// snapshot+heartbeat; o watcher em cmd/fcf-api publica ingestões).
	Hub *feed.Hub
	// Prompt 4: paths JSONL do feed (telemetry.correlated / decisions).
	// Vazio => sem ingestão automática (endpoints servem o que já está no store).
	FeedCorrelatedPath string
	FeedDecisionsPath  string
	// Prompt 13 (INV-1): assistente de voz DESATIVADO por defeito; só liga
	// com consentimento explícito do tenant (env FCF_VOICE_ASSISTANT_ENABLED=1
	// + opt-in por tenant via FCF_VOICE_TENANTS; ver pacote voice).
	VoiceAssistantEnabled bool
	// Prompt 10: chave (32B) para cifrar segredos dos conectores; nil => env.
	IntegrationsKey []byte
	// Prompt 10: dispatcher/serviço injetável (testes usam httptest).
	IntegrationDispatcher *integrations.Dispatcher
	// Prompt 10: allow HTTP só para httptest local; nunca true em produção.
	IntegrationsAllowHTTP bool
	// Prompt 13 (INV-1): alertas TTS automáticos do stream — opt-in separado
	// (FCF_VOICE_TTS_ALERTS_ENABLED=1), desligado por defeito.
	VoiceTTSAlertsEnabled bool
	// Prompt 12: onboarding comercial (POST /api/v1/tenants) — opt-in via
	// FCF_TENANT_PROVISIONING_ENABLED=1; desligado por defeito (fail-closed).
	TenantProvisioningEnabled bool
	// Prompt 12: licenciamento offline Ed25519. Chave privada emite licenças
	// (FCF_LICENSE_ED25519_SEED); pública verifica (…_PUBLIC_KEY_HEX).
	LicensePriv []byte // ed25519.PrivateKey
	LicensePub  []byte // ed25519.PublicKey
}

// sessões em memória (access token do IdP NUNCA é guardado aqui; apenas o
// par cookie de sessão <-> CSRF + identidade já verificada).
const (
	sessionCookieName = "fcf_session"
	csrfCookieName    = "fcf_csrf"
	csrfHeaderName    = "X-CSRF-Token"
	sessionTTL        = 8 * time.Hour
)

type session struct {
	id        auth.Identity
	csrf      string
	expiresAt time.Time
}

type sessionStore struct {
	mu sync.Mutex
	m  map[string]*session
}

func newSessionStore() *sessionStore { return &sessionStore{m: map[string]*session{}} }

func (ss *sessionStore) create(id auth.Identity) (sid, csrf string) {
	sid = newID("sess-")
	csrf = newID("csrf-")
	ss.mu.Lock()
	defer ss.mu.Unlock()
	ss.m[sid] = &session{id: id, csrf: csrf, expiresAt: time.Now().Add(sessionTTL)}
	return sid, csrf
}

func (ss *sessionStore) get(sid string) (*session, bool) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	s, ok := ss.m[sid]
	if !ok {
		return nil, false
	}
	if time.Now().After(s.expiresAt) {
		delete(ss.m, sid)
		return nil, false
	}
	return s, true
}

func (ss *sessionStore) delete(sid string) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	delete(ss.m, sid)
}

// --- rate limiter simples (janela fixa por chave) ---------------------------

type rateLimiter struct {
	mu     sync.Mutex
	counts map[string]int
	window time.Time
	limit  int
}

func newRateLimiter(limit int) *rateLimiter {
	if limit <= 0 {
		limit = 30
	}
	return &rateLimiter{counts: map[string]int{}, window: time.Now().Truncate(time.Minute), limit: limit}
}

func (rl *rateLimiter) allow(key string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now().Truncate(time.Minute)
	if now.After(rl.window) {
		rl.counts = map[string]int{}
		rl.window = now
	}
	rl.counts[key]++
	return rl.counts[key] <= rl.limit
}

func clientIP(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		return strings.TrimSpace(strings.SplitN(xff, ",", 2)[0])
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

type Server struct {
	cfg       Config
	st        store.Store
	sessions  *sessionStore
	rateLimit *rateLimiter
	// Prompt 10: serviço de despacho SIEM/webhooks (nil => test endpoint falha fechado).
	integrations *integrations.Service
	// Prompt 5 (fecho): tenants já autenticados/vistos (descoberta para o
	// reconciliador periódico de TTL — TTL vencido não pode depender de
	// alguém fazer GET /actions/pending).
	seenTenants sync.Map // map[string]struct{}
}

// New constrói o servidor. Erro apenas por configuração de persistência
// inválida (ex.: produção sem FCF_DATABASE_URL); os handlers tratam erros
// do store como 500 fail-closed.
func New(cfg Config) (*Server, error) {
	if cfg.Core == nil {
		cfg.Core = coreclient.Offline{}
	}
	if strings.EqualFold(strings.TrimSpace(cfg.Env), "production") && cfg.AuthHS256Dev {
		return nil, fmt.Errorf("FCF_ALLOW_HS256_DEV nao pode estar ativo em producao (fail-closed: use OIDC/JWKS)")
	}
	if cfg.OIDCVerifier == nil && !cfg.AuthHS256Dev {
		return nil, fmt.Errorf("OIDC/JWKS nao configurado e HS256 dev desativado (fail-closed)")
	}
	if cfg.RateLimitPerMinute < 0 {
		return nil, fmt.Errorf("RateLimitPerMinute invalido")
	}
	if cfg.ActionTTLDefault == 0 {
		cfg.ActionTTLDefault = 15 * time.Minute
	}
	st := cfg.Store
	if st == nil {
		if strings.TrimSpace(cfg.DatabaseURL) != "" {
			pg, err := store.NewPostgres(context.Background(), cfg.DatabaseURL)
			if err != nil {
				return nil, fmt.Errorf("persistência PostgreSQL: %w", err)
			}
			st = pg
		} else if strings.EqualFold(strings.TrimSpace(cfg.Env), "production") {
			return nil, fmt.Errorf("FCF_DATABASE_URL obrigatória em produção (fail-closed: persistência em memória recusada)")
		} else {
			st = store.NewMemory()
		}
	}
	srv := &Server{
		cfg: cfg, st: st,
		sessions:  newSessionStore(),
		rateLimit: newRateLimiter(cfg.RateLimitPerMinute),
	}
	srv.integrations = srv.newIntegrationService()
	return srv, nil
}
func (s *Server) Store() store.Store { return s.st }

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
func errJSON(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
func newID(prefix string) string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

// verifyBearer verifica o JWT de acesso conforme a configuração: OIDC/JWKS
// (RS256/EdDSA) tem precedência; HS256 só quando explicitamente habilitado.
func (s *Server) verifyBearer(token string) (auth.Identity, error) {
	if s.cfg.OIDCVerifier != nil {
		return s.cfg.OIDCVerifier.Verify(token)
	}
	if !s.cfg.AuthHS256Dev {
		return auth.Identity{}, auth.ErrOIDCMissing
	}
	return auth.ParseAndVerify(s.cfg.JWTSecret, token)
}

// verifyTokenHeader lê Authorization: Bearer ...
func (s *Server) verifyTokenHeader(r *http.Request) (auth.Identity, error) {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return auth.Identity{}, auth.ErrInvalidToken
	}
	return s.verifyBearer(strings.TrimSpace(strings.TrimPrefix(h, "Bearer ")))
}

// sessionFromRequest resolve a sessão por cookie (HttpOnly) + CSRF em
// métodos mutantes. Devolve identidade e a sessão (para CSRF check).
func (s *Server) sessionFromRequest(r *http.Request) (auth.Identity, *session, error) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return auth.Identity{}, nil, auth.ErrInvalidToken
	}
	sess, ok := s.sessions.get(c.Value)
	if !ok {
		return auth.Identity{}, nil, auth.ErrInvalidToken
	}
	return sess.id, sess, nil
}

// identity resolve a identidade: Bearer (API clients) OU sessão cookie
// (dashboard). Em métodos mutantes com cookie, exige X-CSRF-Token.
func (s *Server) identity(r *http.Request) (auth.Identity, error) {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return s.verifyTokenHeader(r)
	}
	id, sess, err := s.sessionFromRequest(r)
	if err != nil {
		return auth.Identity{}, err
	}
	if isMutating(r.Method) {
		want := r.Header.Get(csrfHeaderName)
		if want == "" || subtle.ConstantTimeCompare([]byte(want), []byte(sess.csrf)) != 1 {
			return auth.Identity{}, fmt.Errorf("auth: CSRF token invalido")
		}
	}
	return id, nil
}

func isMutating(m string) bool {
	switch m {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

// cookieSecure: Secure por defeito; desligado só com SessionCookieSecure=false
// explícito E fora de produção (dev HTTP local).
func (s *Server) cookieSecure() bool {
	if strings.EqualFold(strings.TrimSpace(s.cfg.Env), "production") {
		return true
	}
	return s.cfg.SessionCookieSecure
}

func (s *Server) setSessionCookies(w http.ResponseWriter, sid, csrf string) {
	secure := s.cookieSecure()
	maxAge := int(sessionTTL.Seconds())
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName, Value: sid, Path: "/",
		HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode, MaxAge: maxAge,
	})
	// CSRF cookie NÃO é HttpOnly (o JS precisa de ler para enviar no header);
	// a proteção real é o double-submit + SameSite=Strict.
	http.SetCookie(w, &http.Cookie{
		Name: csrfCookieName, Value: csrf, Path: "/",
		HttpOnly: false, Secure: secure, SameSite: http.SameSiteStrictMode, MaxAge: maxAge,
	})
}

func (s *Server) clearSessionCookies(w http.ResponseWriter) {
	secure := s.cookieSecure()
	for _, name := range []string{sessionCookieName, csrfCookieName} {
		http.SetCookie(w, &http.Cookie{
			Name: name, Value: "", Path: "/",
			HttpOnly: name == sessionCookieName, Secure: secure,
			SameSite: http.SameSiteStrictMode, MaxAge: -1,
		})
	}
}

// tenantOnly: identidade autenticada cujo client_id == tenant pedido.
func (s *Server) tenant(id auth.Identity, want string) error {
	if want != "" && want != id.ClientID {
		return fmt.Errorf("acesso negado: tenant %q não pertence ao utilizador %q", want, id.ClientID)
	}
	return nil
}
func wantTenant(r *http.Request, id auth.Identity) string {
	if v := strings.TrimSpace(r.URL.Query().Get("client_id")); v != "" {
		return v
	}
	if v := strings.TrimSpace(r.Header.Get("X-Client-Id")); v != "" {
		return v
	}
	return id.ClientID
}

// audit regista no store; a falha é apenas logada (a auditoria nunca deve
// mascarar a resposta já decidida, mas em produção com Postgres deve persistir).
func (s *Server) audit(ctx context.Context, id auth.Identity, action, detail string) {
	if _, err := s.st.Audit(ctx, id.Subject, id.ClientID, action, detail); err != nil {
		fmt.Fprintf(os.Stderr, "fcf-api: auditoria %s falhou: %v\n", action, err)
	}
}

// storeErr escreve 500 quando a persistência falha (fail-closed).
func (s *Server) storeErr(w http.ResponseWriter, op string, err error) {
	fmt.Fprintf(os.Stderr, "fcf-api: store %s: %v\n", op, err)
	errJSON(w, http.StatusInternalServerError, "falha de persistência (fail-closed)")
}

// maxBodyBytes limita cada pedido JSON (defesa contra abuso/DoS num control
// plane interno; payloads legítimos são pequenos — actions/tokens/approvals).
const maxBodyBytes = 1 << 20 // 1 MiB

func decode(r *http.Request, v any) error {
	defer r.Body.Close()
	r.Body = http.MaxBytesReader(nil, r.Body, maxBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	// Um único objeto JSON por pedido: qualquer conteúdo extra é erro.
	if dec.More() {
		return fmt.Errorf("payload JSON com conteúdo extra após o objeto")
	}
	return nil
}

// forbid escreve 403 e regista a tentativa na auditoria.
func (s *Server) forbid(ctx context.Context, w http.ResponseWriter, id auth.Identity, action string, err error) {
	s.audit(ctx, id, action+"_denied", err.Error())
	errJSON(w, http.StatusForbidden, err.Error())
}
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]string{"status": "ok"})
	})
	// Prompt 11: /metrics também na porta principal (o servidor dedicado em
	// FCF_METRICS_ADDR é o preferido em produção para scrape externo).
	mux.Handle("/metrics", observability.Handler())
	mux.HandleFunc("GET /api/v1/posture", s.handleGetPosture)
	mux.HandleFunc("PUT /api/v1/posture", s.handlePutPosture)
	mux.HandleFunc("GET /api/v1/optins", s.handleGetOptins)
	mux.HandleFunc("PUT /api/v1/optins/{module}", s.handlePutOptin)
	mux.HandleFunc("GET /api/v1/flags/feature_flags", s.handleFeatureFlags)
	mux.HandleFunc("GET /api/v1/protected-assets", s.handleListProtected)
	mux.HandleFunc("POST /api/v1/protected-assets", s.handleAddProtected)
	mux.HandleFunc("DELETE /api/v1/protected-assets", s.handleDeleteProtected)
	mux.HandleFunc("GET /api/v1/canaries", s.handleListCanaries)
	mux.HandleFunc("POST /api/v1/canaries", s.handleCreateCanary)
	mux.HandleFunc("DELETE /api/v1/canaries/{id}", s.handleDeleteCanary)
	mux.HandleFunc("POST /api/v1/policy/evaluate", s.handleEvaluate)
	mux.HandleFunc("POST /api/v1/auth/session", s.handleCreateSession)
	mux.HandleFunc("GET /api/v1/auth/session", s.handleGetSession)
	mux.HandleFunc("DELETE /api/v1/auth/session", s.handleDeleteSession)
	mux.HandleFunc("GET /api/v1/users", s.handleListUsers)
	mux.HandleFunc("PUT /api/v1/users", s.handleUpsertUser)
	mux.HandleFunc("DELETE /api/v1/users", s.handleDeleteUser)
	mux.HandleFunc("POST /api/v1/approvals", s.handleCreateApproval)
	mux.HandleFunc("GET /api/v1/approvals", s.handleListPendingApprovals)
	mux.HandleFunc("POST /api/v1/approvals/{id}/confirm", s.handleConfirmApproval)
	mux.HandleFunc("POST /api/v1/legal/tokens", s.handleIssueLegalToken)
	mux.HandleFunc("POST /api/v1/actions", s.handleAction)
	mux.HandleFunc("GET /api/v1/actions/pending", s.handlePendingActions)
	mux.HandleFunc("POST /api/v1/kill-switch", s.handleKillSwitch)
	mux.HandleFunc("GET /api/v1/agents", s.handleListAgents)
	mux.HandleFunc("GET /api/v1/forensics/cases", s.handleForensicCases)
	mux.HandleFunc("GET /api/v1/forensics/verify-chain", s.handleForensicVerify)
	mux.HandleFunc("POST /api/v1/forensics/export", s.handleForensicExport)
	mux.HandleFunc("POST /api/v1/forensics/dossier", s.handleForensicDossier)
	mux.HandleFunc("GET /api/v1/audit", s.handleAudit)
	// Prompt 12: onboarding comercial + licenciamento + relatório executivo.
	mux.HandleFunc("POST /api/v1/tenants", s.handleCreateTenant)
	mux.HandleFunc("GET /api/v1/tenants/{client_id}", s.handleGetTenant)
	mux.HandleFunc("GET /api/v1/tenants/{client_id}/plan", s.handleGetTenantPlan)
	mux.HandleFunc("PUT /api/v1/tenants/{client_id}/plan", s.handlePutTenantPlan)
	mux.HandleFunc("POST /api/v1/tenants/{client_id}/license", s.handleIssueLicense)
	mux.HandleFunc("GET /api/v1/reports/executive", s.handleExecutiveReport)
	// Prompt 4: feed real de incidentes + stream SSE.
	mux.HandleFunc("GET /api/v1/incidents", s.handleListIncidents)
	mux.HandleFunc("GET /api/v1/incidents/{id}", s.handleGetIncident)
	mux.HandleFunc("PATCH /api/v1/incidents/{id}/status", s.handlePatchIncidentStatus)
	mux.HandleFunc("GET /api/v1/stream", s.handleStream)
	// Prompt 13: assistente de voz (fail-closed INV-1; nunca executa ações).
	mux.HandleFunc("POST /api/v1/assistant/voice-command", s.handleVoiceCommand)
	// Prompt 10: integrações SIEM/SOAR (admin-only) + histórico/DLQ.
	mux.HandleFunc("GET /api/v1/integrations", s.handleListIntegrations)
	mux.HandleFunc("POST /api/v1/integrations", s.handleCreateIntegration)
	mux.HandleFunc("PUT /api/v1/integrations/{id}", s.handleUpdateIntegration)
	mux.HandleFunc("DELETE /api/v1/integrations/{id}", s.handleDeleteIntegration)
	mux.HandleFunc("POST /api/v1/integrations/{id}/test", s.handleTestIntegration)
	mux.HandleFunc("GET /api/v1/integrations/deliveries", s.handleListDeliveries)
	mux.HandleFunc("GET /api/v1/integrations/dead-letters", s.handleDeadLetters)
	return s.cors(mux)
}

// cors aplica CORS apenas às origens configuradas (lista exata; sem
// curinga). Sem origens configuradas, CORS fica desativado.
func (s *Server) cors(next http.Handler) http.Handler {
	allowed := map[string]bool{}
	for _, o := range s.cfg.CORSOrigins {
		o = strings.TrimSpace(o)
		if o != "" {
			allowed[o] = true
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin == "" || !allowed[origin] {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Add("Vary", "Origin")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Client-Id, X-CSRF-Token")
		w.Header().Set("Access-Control-Max-Age", "600")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// --- Autenticação + RBAC por endpoint (papéis exatos, sem herança) --------
// posture GET: qualquer papel autenticado do tenant.
// posture PUT / optins PUT / protected POST+DELETE / canaries POST+DELETE:
//   admin (e soc_analyst apenas para posture/optins/canaries).
// approvals POST: soc_analyst|legal_approver. legal tokens POST: legal_approver|admin.
// actions POST: incident_responder|soc_analyst|admin (+legal gate p/ externas).
// forensics: forensic_investigator|admin com MFA.

func (s *Server) auth(r *http.Request) (auth.Identity, bool) {
	id, err := s.identity(r)
	if err != nil {
		return auth.Identity{}, false
	}
	if id.ClientID != "" {
		s.seenTenants.Store(id.ClientID, struct{}{})
	}
	return id, true
}

// seenTenantList devolve os tenants descobertos (autenticados) mais os
// explicitamente registados (reconciliador/testes), ordenados.
func (s *Server) seenTenantList() []string {
	out := []string{}
	s.seenTenants.Range(func(k, _ any) bool {
		if t, ok := k.(string); ok && t != "" {
			out = append(out, t)
		}
		return true
	})
	sort.Strings(out)
	return out
}
func (s *Server) need(w http.ResponseWriter, r *http.Request, roles ...auth.Role) (auth.Identity, bool) {
	id, ok := s.auth(r)
	if !ok {
		errJSON(w, 401, "não autenticado (JWT inválido/ausente)")
		return id, false
	}
	for _, want := range roles {
		if id.HasRole(want) {
			return id, true
		}
	}
	s.forbid(r.Context(), w, id, "rbac", fmt.Errorf("papel %q não autorizado", id.Role))
	return id, false
}

// needRateLimited = need + rate-limit por (path, IP, sub) nos endpoints críticos.
func (s *Server) needRateLimited(w http.ResponseWriter, r *http.Request, roles ...auth.Role) (auth.Identity, bool) {
	id, ok := s.need(w, r, roles...)
	if !ok {
		return id, false
	}
	key := r.URL.Path + "|" + clientIP(r) + "|" + id.Subject
	if !s.rateLimit.allow(key) {
		w.Header().Set("Retry-After", "60")
		errJSON(w, http.StatusTooManyRequests, "rate limit excedido (tente de novo no próximo minuto)")
		return id, false
	}
	return id, true
}

// --- Sessão (cookie HttpOnly + CSRF) ---------------------------------------
// Fluxo SSO/OIDC: o browser autentica no IdP e chama POST /auth/session com
// o access token UMA vez; o servidor verifica (OIDC/JWKS ou HS256 dev) e
// emite cookie de sessão. O JWT nunca é persistido no browser.

func (s *Server) handleCreateSession(w http.ResponseWriter, r *http.Request) {
	var body struct {
		AccessToken string `json:"access_token"`
	}
	if err := decode(r, &body); err != nil {
		errJSON(w, 400, "JSON inválido")
		return
	}
	tok := strings.TrimSpace(body.AccessToken)
	if tok == "" {
		errJSON(w, 400, "access_token obrigatório")
		return
	}
	// rate-limit pré-auth por IP (anti brute-force de tokens forjados)
	if !s.rateLimit.allow("auth/session|ip|" + clientIP(r)) {
		w.Header().Set("Retry-After", "60")
		errJSON(w, http.StatusTooManyRequests, "rate limit excedido")
		return
	}
	id, err := s.verifyBearer(tok)
	if err != nil {
		errJSON(w, 401, "não autenticado (JWT inválido/ausente)")
		return
	}
	sid, csrf := s.sessions.create(id)
	s.setSessionCookies(w, sid, csrf)
	s.audit(r.Context(), id, "session_create", "cookie+csrf emitidos (JWT não persistido)")
	writeJSON(w, 201, map[string]any{
		"subject": id.Subject, "client_id": id.ClientID, "role": string(id.Role), "mfa": id.MFA,
		"csrf_token": csrf,
	})
}

func (s *Server) handleGetSession(w http.ResponseWriter, r *http.Request) {
	id, sess, err := s.sessionFromRequest(r)
	if err != nil {
		// fallback Bearer (útil para clientes API sem cookie)
		if bid, berr := s.verifyTokenHeader(r); berr == nil {
			writeJSON(w, 200, map[string]any{
				"subject": bid.Subject, "client_id": bid.ClientID,
				"role": string(bid.Role), "mfa": bid.MFA, "csrf_token": "",
			})
			return
		}
		errJSON(w, 401, "não autenticado (JWT inválido/ausente)")
		return
	}
	writeJSON(w, 200, map[string]any{
		"subject": id.Subject, "client_id": id.ClientID,
		"role": string(id.Role), "mfa": id.MFA, "csrf_token": sess.csrf,
	})
}

func (s *Server) handleDeleteSession(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		s.sessions.delete(c.Value)
	}
	s.clearSessionCookies(w)
	writeJSON(w, 200, map[string]any{"status": "logged_out"})
}

// --- Gestão básica de utilizadores/papéis (apenas admin com MFA) -----------

func (s *Server) needAdminMFA(w http.ResponseWriter, r *http.Request) (auth.Identity, bool) {
	id, ok := s.need(w, r, auth.RoleAdmin)
	if !ok {
		return id, false
	}
	if !id.MFA {
		s.forbid(r.Context(), w, id, "users_admin_mfa", fmt.Errorf("gestão de utilizadores exige admin com MFA"))
		return id, false
	}
	return id, true
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	id, ok := s.needAdminMFA(w, r)
	if !ok {
		return
	}
	users, err := s.st.Users(r.Context(), id.ClientID)
	if err != nil {
		s.storeErr(w, "users", err)
		return
	}
	writeJSON(w, 200, map[string]any{"client_id": id.ClientID, "users": users})
}

func (s *Server) handleUpsertUser(w http.ResponseWriter, r *http.Request) {
	id, ok := s.needAdminMFA(w, r)
	if !ok {
		return
	}
	var body struct {
		Subject string `json:"sub"`
		Role    string `json:"role"`
		MFA     bool   `json:"mfa"`
	}
	if err := decode(r, &body); err != nil {
		errJSON(w, 400, "JSON inválido")
		return
	}
	subject := strings.TrimSpace(body.Subject)
	role := auth.Role(strings.TrimSpace(body.Role))
	if subject == "" || !role.Valid() {
		errJSON(w, 400, "sub e role válidos obrigatórios")
		return
	}
	u := store.User{ClientID: id.ClientID, Subject: subject, Role: string(role), MFA: body.MFA}
	if err := s.st.UpsertUser(r.Context(), u); err != nil {
		s.storeErr(w, "users", err)
		return
	}
	s.audit(r.Context(), id, "user_upsert", fmt.Sprintf("sub=%s role=%s mfa=%v", subject, role, body.MFA))
	writeJSON(w, 201, u)
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	id, ok := s.needAdminMFA(w, r)
	if !ok {
		return
	}
	subject := strings.TrimSpace(r.URL.Query().Get("sub"))
	if subject == "" {
		errJSON(w, 400, "sub obrigatório (query ?sub=...)")
		return
	}
	removed, err := s.st.DeleteUser(r.Context(), id.ClientID, subject)
	if err != nil {
		s.storeErr(w, "users", err)
		return
	}
	s.audit(r.Context(), id, "user_delete", "sub="+subject)
	writeJSON(w, 200, map[string]any{"removed": removed, "sub": subject})
}

// --- Prompt 3: sincronização dinâmica de políticas (API → Core) --------------
//
// Após cada mutação deconfiguração (postura, opt-ins, ativos protegidos,
// canaries) o Control Plane constrói o snapshot COMPLETO do tenant a
// partir do store e envia-o ao Core via SyncTenantPolicy (best-effort,
// síncrono com timeout curto): o Core persiste a revisão antes de
// responder (INV-2) e aplica-a no RuleEngine/ContainmentActionService.
// Falha de sync NÃO mascara a mutação (já auditada) mas é auditada como
// policy_sync_failed para reconciliação posterior.
func (s *Server) syncPolicyToCore(ctx context.Context, id auth.Identity, tenant, source string) {
	if s.cfg.Core == nil {
		return
	}
	policy, err := s.buildTenantPolicy(ctx, tenant)
	if err != nil {
		s.audit(ctx, id, "policy_sync_failed", fmt.Sprintf("tenant=%s source=%s build: %v", tenant, source, err))
		return
	}
	sctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	resp, err := s.cfg.Core.SyncTenantPolicy(sctx, &corepb.SyncTenantPolicyRequest{
		Policy: policy,
		Source: "api:" + source,
	})
	if err != nil {
		s.audit(ctx, id, "policy_sync_failed", fmt.Sprintf("tenant=%s source=%s: %v", tenant, source, err))
		return
	}
	if resp.Status == "synced" {
		s.audit(ctx, id, "policy_sync_ok", fmt.Sprintf("tenant=%s revision=%d source=%s", tenant, resp.Revision, source))
	} else {
		s.audit(ctx, id, "policy_sync_failed", fmt.Sprintf("tenant=%s status=%s revision=%d detail=%s", tenant, resp.Status, resp.Revision, resp.Detail))
	}
}

// buildTenantPolicy monta o snapshot completo do tenant a partir do store.
func (s *Server) buildTenantPolicy(ctx context.Context, tenant string) (*corepb.TenantPolicy, error) {
	pos, err := s.st.Posture(ctx, tenant)
	if err != nil {
		return nil, err
	}
	opts, err := s.st.OptIns(ctx, tenant)
	if err != nil {
		return nil, err
	}
	prot, err := s.st.ProtectedAssets(ctx, tenant)
	if err != nil {
		return nil, err
	}
	cans, err := s.st.Canaries(ctx, tenant)
	if err != nil {
		return nil, err
	}
	mkOptIn := func(module string) *corepb.OptInPolicy {
		o := opts[module] // zero-value se ausente (fail-closed INV-1/INV-5)
		return &corepb.OptInPolicy{Enabled: o.Enabled, ConsentRecordRef: o.ConsentRecordRef}
	}
	canaryPolicies := make([]*corepb.CanaryPolicy, 0, len(cans))
	var tarpitPorts []uint32
	honeypots, canaryTokens, anyActive := false, false, false
	for _, c := range cans {
		canaryPolicies = append(canaryPolicies, &corepb.CanaryPolicy{
			Id: c.ID, Kind: c.Kind, Target: c.Target, Active: c.Active,
		})
		if c.Active {
			anyActive = true
			kind := strings.ToLower(c.Kind)
			switch {
			case strings.Contains(kind, "honeypot"):
				honeypots = true
			case strings.Contains(kind, "token"), strings.Contains(kind, "canary"):
				canaryTokens = true
			}
			if strings.Contains(kind, "tarpit") {
				if p, perr := strconv.ParseUint(strings.TrimSpace(c.Target), 10, 32); perr == nil {
					tarpitPorts = append(tarpitPorts, uint32(p))
				}
			}
		}
	}
	deceptionEnabled := anyActive
	return &corepb.TenantPolicy{
		ClientId:        tenant,
		AutomationLevel: pos.AutomationLevel,
		Ueba:            mkOptIn("ueba"),
		Dlp:             mkOptIn("dlp"),
		NetworkTraffic:  mkOptIn("network_traffic"),
		ProtectedAssets: prot,
		Canaries:        canaryPolicies,
		Deception: &corepb.DeceptionPolicy{
			Enabled:      deceptionEnabled,
			Honeypots:    honeypots,
			CanaryTokens: canaryTokens,
			Tarpit:       len(tarpitPorts) > 0,
			TarpitPorts:  tarpitPorts,
		},
		Revision:    0, // Core atribui vigente+1 (monotônico)
		UpdatedAtMs: time.Now().UnixMilli(),
	}, nil
}

// handleListAgents: inventário de agentes registados no Core (tenant do
// chamador). Sem Core (Offline) => 502 fail-closed (nunca inventa agentes).
func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleViewer, auth.RoleSOCAnalyst, auth.RoleIncidentResponder, auth.RoleForensicInvestigator, auth.RoleLegalApprover, auth.RoleAdmin)
	if !ok {
		return
	}
	t := wantTenant(r, id)
	if err := s.tenant(id, t); err != nil {
		s.forbid(r.Context(), w, id, "agents_cross_tenant", err)
		return
	}
	lctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	resp, err := s.cfg.Core.ListAgents(lctx, &corepb.ListAgentsRequest{ClientId: t})
	if err != nil {
		s.audit(r.Context(), id, "agents_list_failed", err.Error())
		errJSON(w, http.StatusBadGateway, "core indisponível para listar agentes (fail-closed)")
		return
	}
	agents := resp.Agents
	if agents == nil {
		agents = []*corepb.AgentInfo{}
	}
	writeJSON(w, 200, map[string]any{"client_id": t, "agents": agents})
}

func (s *Server) handleGetPosture(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleViewer, auth.RoleSOCAnalyst, auth.RoleIncidentResponder, auth.RoleForensicInvestigator, auth.RoleLegalApprover, auth.RoleAdmin)
	if !ok {
		return
	}
	t := wantTenant(r, id)
	if err := s.tenant(id, t); err != nil {
		s.forbid(r.Context(), w, id, "posture_cross_tenant", err)
		return
	}
	p, err := s.st.Posture(r.Context(), t)
	if err != nil {
		s.storeErr(w, "posture", err)
		return
	}
	writeJSON(w, 200, p)
}
func (s *Server) handlePutPosture(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleAdmin, auth.RoleSOCAnalyst)
	if !ok {
		return
	}
	var body struct {
		ClientID        string `json:"client_id"`
		AutomationLevel string `json:"automation_level"`
	}
	if err := decode(r, &body); err != nil {
		errJSON(w, 400, "JSON inválido")
		return
	}
	t := body.ClientID
	if t == "" {
		t = id.ClientID
	}
	if err := s.tenant(id, t); err != nil {
		s.forbid(r.Context(), w, id, "posture_cross_tenant", err)
		return
	}
	if err := s.st.SetPosture(r.Context(), t, body.AutomationLevel); err != nil {
		errJSON(w, 400, err.Error())
		return
	}
	s.audit(r.Context(), id, "posture_update", "automation="+body.AutomationLevel)
	s.syncPolicyToCore(r.Context(), id, t, "posture_update")
	p, err := s.st.Posture(r.Context(), t)
	if err != nil {
		s.storeErr(w, "posture", err)
		return
	}
	writeJSON(w, 200, p)
}
func (s *Server) handleGetOptins(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleViewer, auth.RoleSOCAnalyst, auth.RoleIncidentResponder, auth.RoleForensicInvestigator, auth.RoleLegalApprover, auth.RoleAdmin)
	if !ok {
		return
	}
	t := wantTenant(r, id)
	if err := s.tenant(id, t); err != nil {
		s.forbid(r.Context(), w, id, "optins_cross_tenant", err)
		return
	}
	opt, err := s.st.OptIns(r.Context(), t)
	if err != nil {
		s.storeErr(w, "optins", err)
		return
	}
	writeJSON(w, 200, map[string]any{"client_id": t, "optins": opt})
}
func (s *Server) handlePutOptin(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleAdmin, auth.RoleSOCAnalyst)
	if !ok {
		return
	}
	module := r.PathValue("module")
	var body struct {
		ClientID         string `json:"client_id"`
		Enabled          bool   `json:"enabled"`
		ConsentRecordRef string `json:"consent_record_ref"`
	}
	if err := decode(r, &body); err != nil {
		errJSON(w, 400, "JSON inválido")
		return
	}
	t := body.ClientID
	if t == "" {
		t = id.ClientID
	}
	if err := s.tenant(id, t); err != nil {
		s.forbid(r.Context(), w, id, "optin_cross_tenant", err)
		return
	}
	o := store.OptIn{Enabled: body.Enabled, ConsentRecordRef: body.ConsentRecordRef}
	if err := s.st.SetOptIn(r.Context(), t, module, o); err != nil {
		errJSON(w, 400, err.Error())
		return
	}
	s.audit(r.Context(), id, "optin_update", fmt.Sprintf("%s enabled=%v consent=%s", module, o.Enabled, o.ConsentRecordRef))
	s.syncPolicyToCore(r.Context(), id, t, "optin_update:"+module)
	writeJSON(w, 200, map[string]any{"client_id": t, "module": module, "optin": o})
}
func (s *Server) handleFeatureFlags(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleViewer, auth.RoleSOCAnalyst, auth.RoleIncidentResponder, auth.RoleForensicInvestigator, auth.RoleLegalApprover, auth.RoleAdmin)
	if !ok {
		return
	}
	t := wantTenant(r, id)
	if err := s.tenant(id, t); err != nil {
		s.forbid(r.Context(), w, id, "flags_cross_tenant", err)
		return
	}
	opt, err := s.st.OptIns(r.Context(), t)
	if err != nil {
		s.storeErr(w, "optins", err)
		return
	}
	prot, err := s.st.ProtectedAssets(r.Context(), t)
	if err != nil {
		s.storeErr(w, "protected_assets", err)
		return
	}
	pos, err := s.st.Posture(r.Context(), t)
	if err != nil {
		s.storeErr(w, "posture", err)
		return
	}
	mk := func(o store.OptIn) map[string]any {
		m := map[string]any{"enabled": o.Enabled}
		if o.ConsentRecordRef != "" {
			m["consent_record_ref"] = o.ConsentRecordRef
		}
		return m
	}
	writeJSON(w, 200, map[string]any{
		"version": "1", "client_id": t,
		// Prompt 12: edição jurídica do tenant (standard_b2b por omissão).
		"edition": func() string {
			if ed := s.editionOf(t); ed != "" {
				return ed
			}
			return licensing.EditionStandardB2B
		}(),
		"monitoring":       map[string]any{"ueba": mk(opt["ueba"]), "dlp": mk(opt["dlp"]), "network_traffic": mk(opt["network_traffic"])},
		"containment":      map[string]any{"protected_assets": prot},
		"automation_level": pos.AutomationLevel,
		// Prompt 13 (INV-1): desligado por defeito em qualquer tenant.
		"voice_assistant": map[string]any{
			"enabled":            s.voiceEnabledFor(t),
			"tts_alerts_enabled": s.cfg.VoiceTTSAlertsEnabled && s.voiceEnabledFor(t),
		},
	})
}

// --- Ativos protegidos e canaries ------------------------------------------

func (s *Server) handleListProtected(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleViewer, auth.RoleSOCAnalyst, auth.RoleIncidentResponder, auth.RoleForensicInvestigator, auth.RoleLegalApprover, auth.RoleAdmin)
	if !ok {
		return
	}
	t := wantTenant(r, id)
	if err := s.tenant(id, t); err != nil {
		s.forbid(r.Context(), w, id, "protected_cross_tenant", err)
		return
	}
	prot, err := s.st.ProtectedAssets(r.Context(), t)
	if err != nil {
		s.storeErr(w, "protected_assets", err)
		return
	}
	writeJSON(w, 200, map[string]any{"client_id": t, "protected_assets": prot})
}
func (s *Server) handleAddProtected(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleAdmin)
	if !ok {
		return
	}
	var body struct {
		ClientID string `json:"client_id"`
		Asset    string `json:"asset"`
	}
	if err := decode(r, &body); err != nil || strings.TrimSpace(body.Asset) == "" {
		errJSON(w, 400, "asset obrigatório")
		return
	}
	t := body.ClientID
	if t == "" {
		t = id.ClientID
	}
	if err := s.tenant(id, t); err != nil {
		s.forbid(r.Context(), w, id, "protected_cross_tenant", err)
		return
	}
	if err := s.st.AddProtected(r.Context(), t, body.Asset); err != nil {
		s.storeErr(w, "protected_assets", err)
		return
	}
	s.audit(r.Context(), id, "protected_asset_add", body.Asset)
	s.syncPolicyToCore(r.Context(), id, t, "protected_asset_add")
	prot, err := s.st.ProtectedAssets(r.Context(), t)
	if err != nil {
		s.storeErr(w, "protected_assets", err)
		return
	}
	writeJSON(w, 200, map[string]any{"client_id": t, "protected_assets": prot})
}
func (s *Server) handleDeleteProtected(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleAdmin)
	if !ok {
		return
	}
	asset := strings.TrimSpace(r.URL.Query().Get("asset"))
	if asset == "" {
		errJSON(w, 400, "asset obrigatório (query ?asset=)")
		return
	}
	t := wantTenant(r, id)
	if err := s.tenant(id, t); err != nil {
		s.forbid(r.Context(), w, id, "protected_cross_tenant", err)
		return
	}
	if _, err := s.st.RemoveProtected(r.Context(), t, asset); err != nil {
		s.storeErr(w, "protected_assets", err)
		return
	}
	s.audit(r.Context(), id, "protected_asset_remove", asset)
	s.syncPolicyToCore(r.Context(), id, t, "protected_asset_remove")
	prot, err := s.st.ProtectedAssets(r.Context(), t)
	if err != nil {
		s.storeErr(w, "protected_assets", err)
		return
	}
	writeJSON(w, 200, map[string]any{"client_id": t, "protected_assets": prot})
}
func (s *Server) handleListCanaries(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleViewer, auth.RoleSOCAnalyst, auth.RoleIncidentResponder, auth.RoleForensicInvestigator, auth.RoleLegalApprover, auth.RoleAdmin)
	if !ok {
		return
	}
	t := wantTenant(r, id)
	if err := s.tenant(id, t); err != nil {
		s.forbid(r.Context(), w, id, "canary_cross_tenant", err)
		return
	}
	cans, err := s.st.Canaries(r.Context(), t)
	if err != nil {
		s.storeErr(w, "canaries", err)
		return
	}
	writeJSON(w, 200, map[string]any{"client_id": t, "canaries": cans})
}
func (s *Server) handleCreateCanary(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleAdmin, auth.RoleSOCAnalyst)
	if !ok {
		return
	}
	var body struct {
		ClientID string `json:"client_id"`
		Kind     string `json:"kind"`
		Target   string `json:"target"`
		Active   *bool  `json:"active"`
	}
	if err := decode(r, &body); err != nil {
		errJSON(w, 400, "JSON inválido")
		return
	}
	t := body.ClientID
	if t == "" {
		t = id.ClientID
	}
	if err := s.tenant(id, t); err != nil {
		s.forbid(r.Context(), w, id, "canary_cross_tenant", err)
		return
	}
	// Prompt 12: Deception é módulo vendável (plano pro+).
	if !s.moduleGate(w, r, id, t, licensing.ModuleDeception) {
		return
	}
	kind := strings.TrimSpace(body.Kind)
	if kind == "" {
		kind = "canary"
	}
	active := true
	if body.Active != nil {
		active = *body.Active
	}
	c, err := s.st.AddCanary(r.Context(), store.Canary{ID: newID("can-"), ClientID: t, Kind: kind, Target: body.Target, Active: active})
	if err != nil {
		s.storeErr(w, "canaries", err)
		return
	}
	s.audit(r.Context(), id, "canary_create", c.ID+" kind="+kind+" target="+body.Target)
	s.syncPolicyToCore(r.Context(), id, t, "canary_create")
	writeJSON(w, 201, c)
}
func (s *Server) handleDeleteCanary(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleAdmin, auth.RoleSOCAnalyst)
	if !ok {
		return
	}
	t := wantTenant(r, id)
	if err := s.tenant(id, t); err != nil {
		s.forbid(r.Context(), w, id, "canary_cross_tenant", err)
		return
	}
	removed, err := s.st.RemoveCanary(r.Context(), t, r.PathValue("id"))
	if err != nil {
		s.storeErr(w, "canaries", err)
		return
	}
	if !removed {
		errJSON(w, 404, "canary não encontrado neste tenant")
		return
	}
	s.audit(r.Context(), id, "canary_delete", r.PathValue("id"))
	s.syncPolicyToCore(r.Context(), id, t, "canary_delete")
	writeJSON(w, 200, map[string]string{"status": "deleted"})
}

// --- Policy Engine ----------------------------------------------------------

func (s *Server) handleEvaluate(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleSOCAnalyst, auth.RoleIncidentResponder, auth.RoleAdmin)
	if !ok {
		return
	}
	var body struct {
		ClientID    string        `json:"client_id"`
		Target      string        `json:"target"`
		CanaryTouch bool          `json:"canary_touch"`
		MLScore     float64       `json:"ml_score"`
		Severity    int           `json:"severity"`
		Kind        string        `json:"kind"`
		Rules       []policy.Rule `json:"rules,omitempty"`
	}
	if err := decode(r, &body); err != nil {
		errJSON(w, 400, "JSON inválido")
		return
	}
	t := body.ClientID
	if t == "" {
		t = id.ClientID
	}
	if err := s.tenant(id, t); err != nil {
		s.forbid(r.Context(), w, id, "policy_cross_tenant", err)
		return
	}
	rules := body.Rules
	if len(rules) == 0 {
		rules = []policy.Rule{policy.DefaultRule()}
	}
	// Prompt 12: sem módulo ML Scoring (quando enforced), o ml_score do
	// pedido é ignorado (0) — nunca dispara regra por score não licenciado.
	mlScore := body.MLScore
	if plan, enforced := s.resolvePlan(t); enforced && plan != nil && !plan.HasModule(licensing.ModuleMLScoring) {
		if mlScore != 0 {
			s.audit(r.Context(), id, "license_module_denied", fmt.Sprintf("tenant=%s module=%s (ml_score ignorado)", t, licensing.ModuleMLScoring))
		}
		mlScore = 0
	}
	facts := policy.Facts{ClientID: t, Target: body.Target, CanaryTouch: body.CanaryTouch, MLScore: mlScore, Severity: body.Severity, Kind: body.Kind}
	pos, err := s.st.Posture(r.Context(), t)
	if err != nil {
		s.storeErr(w, "posture", err)
		return
	}
	isProt, err := s.st.IsProtected(r.Context(), t, body.Target)
	if err != nil {
		s.storeErr(w, "protected_assets", err)
		return
	}
	plan := policy.Evaluate(rules, facts, pos.AutomationLevel, isProt)
	s.audit(r.Context(), id, "policy_evaluate", fmt.Sprintf("rule=%s actions=%v observe=%v", plan.MatchedRuleID, plan.Actions, plan.ObserveOnly))
	writeJSON(w, 200, plan)
}

// --- Gate Jurídico: aprovações (4 olhos), tokens legais, ações, kill-switch -

// handleCreateApproval: etapa 1 do 4-olhos. Cria um pedido PENDING vinculado
// ao requester autenticado. NUNCA aceita `approvers`/`roles` declarados pelo
// chamador (seriam forjáveis): a confirmação exige uma 2.ª identidade real.
func (s *Server) handleCreateApproval(w http.ResponseWriter, r *http.Request) {
	id, ok := s.needRateLimited(w, r, auth.RoleSOCAnalyst, auth.RoleLegalApprover)
	if !ok {
		return
	}
	var body struct {
		ClientID   string   `json:"client_id"`
		ActionType string   `json:"action_type"`
		Target     string   `json:"target"`
		CaseID     string   `json:"case_id"`
		Approvers  []string `json:"approvers,omitempty"`
		Roles      []string `json:"roles,omitempty"`
	}
	if err := decode(r, &body); err != nil {
		errJSON(w, 400, "JSON inválido")
		return
	}
	// Contrato 4-olhos: `approvers`/`roles` declarados pelo chamador são
	// EXPRESSAMENTE rejeitados (400) — seriam auto-aprovação forjável.
	if len(body.Approvers) > 0 || len(body.Roles) > 0 {
		errJSON(w, 400, "approvers/roles declarados pelo chamador nao sao aceites: use POST /approvals (pending) + POST /approvals/{id}/confirm por uma 2a identidade autenticada")
		s.audit(r.Context(), id, "approval_rejected", "approvers/roles declarados pelo chamador")
		return
	}
	t := body.ClientID
	if t == "" {
		t = id.ClientID
	}
	if err := s.tenant(id, t); err != nil {
		s.forbid(r.Context(), w, id, "approval_cross_tenant", err)
		return
	}
	actionType := strings.TrimSpace(body.ActionType)
	target := strings.TrimSpace(body.Target)
	if actionType == "" || target == "" {
		errJSON(w, 400, "action_type e target obrigatórios")
		return
	}
	ap := &store.Approval{
		ID: newID("appr-"), ClientID: t, ActionType: actionType,
		Target: target, CaseID: strings.TrimSpace(body.CaseID),
		Status: store.ApprovalPending, RequesterSubject: id.Subject,
		Approvers: []string{id.Subject}, Roles: []string{string(id.Role)},
		CreatedAt: time.Now().UnixMilli(),
	}
	if err := s.st.PutApproval(r.Context(), ap); err != nil {
		s.storeErr(w, "approvals", err)
		return
	}
	s.audit(r.Context(), id, "approval_create", ap.ID+" "+ap.ActionType+" -> "+ap.Target+" (pending, requester="+id.Subject+")")
	writeJSON(w, 201, ap)
}

// handleListPendingApprovals: fila para o 2.º aprovador (tenant do chamador).
func (s *Server) handleListPendingApprovals(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleSOCAnalyst, auth.RoleLegalApprover, auth.RoleAdmin)
	if !ok {
		return
	}
	list, err := s.st.PendingApprovals(r.Context(), id.ClientID)
	if err != nil {
		s.storeErr(w, "approvals", err)
		return
	}
	if list == nil {
		list = []*store.Approval{}
	}
	writeJSON(w, 200, map[string]any{"client_id": id.ClientID, "approvals": list})
}

// handleConfirmApproval: etapa 2 do 4-olhos. Exige um SEGUNDO utilizador
// autenticado distinto do requester, mesmo tenant, papel
// soc_analyst/legal_approver e MFA==true. Só então status=approved.
func (s *Server) handleConfirmApproval(w http.ResponseWriter, r *http.Request) {
	id, ok := s.needRateLimited(w, r, auth.RoleSOCAnalyst, auth.RoleLegalApprover)
	if !ok {
		return
	}
	approvalID := strings.TrimSpace(r.PathValue("id"))
	if approvalID == "" {
		errJSON(w, 400, "id da aprovação obrigatório")
		return
	}
	ap, found, err := s.st.Approval(r.Context(), approvalID, id.ClientID)
	if err != nil {
		s.storeErr(w, "approvals", err)
		return
	}
	if !found {
		errJSON(w, 404, "aprovação não encontrada neste tenant")
		return
	}
	if ap.Status != store.ApprovalPending {
		errJSON(w, 409, "aprovação já não está pendente (status="+ap.Status+")")
		return
	}
	// --- a regra de 4 olhos propriamente dita ---
	if id.Subject == ap.RequesterSubject {
		s.forbid(r.Context(), w, id, "approval_self_confirm",
			fmt.Errorf("4-olhos: o utilizador %q é o requester e não pode auto-aprovar", id.Subject))
		return
	}
	if !id.MFA {
		s.forbid(r.Context(), w, id, "approval_confirm_mfa",
			fmt.Errorf("4-olhos: confirmação exige MFA==true"))
		return
	}
	confirmed, ok2, err := s.st.ConfirmApproval(r.Context(), approvalID, id.ClientID, id.Subject, string(id.Role))
	if err != nil {
		s.storeErr(w, "approvals", err)
		return
	}
	if !ok2 || confirmed == nil {
		errJSON(w, 409, "aprovação não pôde ser confirmada (já processada ou confirmer inválido)")
		return
	}
	s.audit(r.Context(), id, "approval_confirm", approvalID+" requester="+ap.RequesterSubject+" confirmer="+id.Subject)
	writeJSON(w, 200, confirmed)
}
func (s *Server) handleIssueLegalToken(w http.ResponseWriter, r *http.Request) {
	id, ok := s.needRateLimited(w, r, auth.RoleLegalApprover, auth.RoleAdmin)
	if !ok {
		return
	}
	var body struct {
		ClientID       string   `json:"client_id"`
		CaseID         string   `json:"case_id"`
		Jurisdiction   string   `json:"jurisdiction"`
		Techniques     []string `json:"techniques"`
		ScopeAllowlist []string `json:"scope_allowlist"`
		NotBeforeMs    int64    `json:"not_before_ms"`
		ExpiresAtMs    int64    `json:"expires_at_ms"`
		ApprovalID     string   `json:"approval_id"`
		TTLSeconds     int64    `json:"ttl_seconds"`
	}
	if err := decode(r, &body); err != nil {
		errJSON(w, 400, "JSON inválido")
		return
	}
	t := body.ClientID
	if t == "" {
		t = id.ClientID
	}
	if err := s.tenant(id, t); err != nil {
		s.forbid(r.Context(), w, id, "legal_token_cross_tenant", err)
		return
	}
	// Prompt 12 (req. 3): edição padrão B2B não emite tokens da Camada 3.
	if s.hackBackBlockedByEdition(t) {
		s.audit(r.Context(), id, "legal_gate_denied", "edition standard_b2b nao expoe Camada 3 (emissao recusada)")
		errJSON(w, 403, "Gate Jurídico: edição comercial padrão (standard_b2b) não expõe a Camada 3 — contra-ofensiva externa indisponível")
		return
	}
	if len(s.cfg.LegalPriv) == 0 {
		errJSON(w, 503, "FCF_LEGAL_ED25519_SEED nao configurado (fail-closed)")
		return
	}
	if len(body.ScopeAllowlist) == 0 {
		errJSON(w, 400, "scope_allowlist estrita obrigatória (IPs/CIDRs)")
		return
	}
	for _, e := range body.ScopeAllowlist {
		if !legal.ValidateScopeEntry(e) {
			errJSON(w, 400, "scope_allowlist com entrada inválida: "+e)
			return
		}
	}
	if len(body.Techniques) == 0 {
		errJSON(w, 400, "techniques: pelo menos uma técnica permitida")
		return
	}
	exp := body.ExpiresAtMs
	if exp == 0 {
		ttl := body.TTLSeconds
		if ttl <= 0 {
			ttl = 3600
		}
		exp = time.Now().Add(time.Duration(ttl) * time.Second).UnixMilli()
	}
	nb := body.NotBeforeMs
	if nb == 0 {
		nb = time.Now().UnixMilli()
	}
	if exp <= nb {
		errJSON(w, 400, "janela inválida: expires_at deve ser posterior a not_before")
		return
	}
	claims := legal.Claims{
		TokenID: newID("ltok-"), CaseID: body.CaseID, ClientID: t,
		Jurisdiction: body.Jurisdiction, Techniques: body.Techniques,
		ScopeAllowlist: body.ScopeAllowlist, NotBeforeMs: nb, ExpiresAtMs: exp,
		IssuedBy: id.Subject, ApprovalID: body.ApprovalID,
	}
	tok, err := legal.Issue(s.cfg.LegalPriv, claims)
	if err != nil {
		errJSON(w, 503, err.Error())
		return
	}
	if err := s.st.PutToken(r.Context(), &store.LegalTokenRecord{TokenID: claims.TokenID, ClientID: t, CaseID: body.CaseID, IssuedAtMs: nb, ExpiresAtMs: exp}); err != nil {
		s.storeErr(w, "legal_tokens", err)
		return
	}
	s.audit(r.Context(), id, "legal_token_issue", fmt.Sprintf("token=%s caso=%s jurisdicao=%s", claims.TokenID, body.CaseID, body.Jurisdiction))
	writeJSON(w, 201, map[string]any{"token": tok, "claims": claims})
}

func (s *Server) handleAction(w http.ResponseWriter, r *http.Request) {
	id, ok := s.needRateLimited(w, r, auth.RoleIncidentResponder, auth.RoleSOCAnalyst, auth.RoleAdmin)
	if !ok {
		return
	}
	var body struct {
		ClientID        string            `json:"client_id"`
		DecisionID      string            `json:"decision_id"`
		CaseID          string            `json:"case_id"`
		ActionType      string            `json:"action_type"`
		Target          string            `json:"target"`
		Params          map[string]string `json:"params,omitempty"`
		LegalToken      string            `json:"legal_token,omitempty"`
		ApprovalID      string            `json:"approval_id,omitempty"`
		TTLSeconds      int64             `json:"ttl_seconds,omitempty"`
		CaptureForensic bool              `json:"capture_forensic,omitempty"`
	}
	if err := decode(r, &body); err != nil {
		errJSON(w, 400, "JSON inválido")
		return
	}
	t := body.ClientID
	if t == "" {
		t = id.ClientID
	}
	if err := s.tenant(id, t); err != nil {
		s.forbid(r.Context(), w, id, "action_cross_tenant", err)
		return
	}
	actionType := strings.TrimSpace(body.ActionType)
	target := strings.TrimSpace(body.Target)
	if actionType == "" || target == "" {
		errJSON(w, 400, "action_type e target obrigatórios")
		return
	}
	isProt, err := s.st.IsProtected(r.Context(), t, target)
	if err != nil {
		s.storeErr(w, "protected_assets", err)
		return
	}
	if policy.ProtectionSensitive[actionType] && isProt {
		s.audit(r.Context(), id, "action_blocked_protected", actionType+" -> "+target)
		errJSON(w, 403, "ativo crítico protegido: ação recusada")
		return
	}
	pos, err := s.st.Posture(r.Context(), t)
	if err != nil {
		s.storeErr(w, "posture", err)
		return
	}
	level := pos.AutomationLevel
	if level == "observe" {
		s.audit(r.Context(), id, "action_observe_only", actionType+" -> "+target)
		writeJSON(w, 200, map[string]any{"status": "observe_only", "action_type": actionType, "target": target})
		return
	}
	var caseID string
	var expiresAtMs int64
	if legal.RequiresLegalGate(actionType) {
		// Prompt 12 (req. 3): edição B2B padrão recusa a Camada 3 mesmo com
		// token (o Core volta a verificar — defesa em profundidade).
		if s.hackBackBlockedByEdition(t) {
			s.audit(r.Context(), id, "legal_gate_denied", "edition nao autoriza Camada 3 para "+actionType)
			errJSON(w, 403, "Gate Jurídico: edição comercial padrão (standard_b2b) não expõe a Camada 3")
			return
		}
		if strings.TrimSpace(body.LegalToken) == "" {
			s.audit(r.Context(), id, "legal_gate_denied", "token legal ausente para "+actionType)
			errJSON(w, 403, "Gate Jurídico: token de autorização legal obrigatório")
			return
		}
		claims, err := legal.Verify(s.cfg.LegalPub, body.LegalToken, t, time.Now())
		if err != nil {
			s.audit(r.Context(), id, "legal_gate_denied", err.Error())
			errJSON(w, 403, "Gate Jurídico: "+err.Error())
			return
		}
		revoked, terr := s.st.TokenRevoked(r.Context(), claims.TokenID)
		if terr != nil {
			s.storeErr(w, "legal_tokens", terr)
			return
		}
		if revoked {
			s.audit(r.Context(), id, "legal_gate_denied", "token revogado")
			errJSON(w, 403, "Gate Jurídico: token revogado")
			return
		}
		if !claims.TechniqueAllowed(actionType) {
			s.audit(r.Context(), id, "legal_gate_denied", "técnica não permitida: "+actionType)
			errJSON(w, 403, "Gate Jurídico: técnica não autorizada neste token")
			return
		}
		if !legal.InScope(claims.ScopeAllowlist, target) {
			s.audit(r.Context(), id, "legal_gate_denied", "alvo fora do scope_allowlist: "+target)
			errJSON(w, 403, "Gate Jurídico: alvo fora do scope_allowlist")
			return
		}
		ap, found, aerr := s.st.FindApproval(r.Context(), t, actionType, target, claims.CaseID)
		if aerr != nil {
			s.storeErr(w, "approvals", aerr)
			return
		}
		if body.ApprovalID != "" {
			byID, foundID, aerr := s.st.Approval(r.Context(), body.ApprovalID, t)
			if aerr != nil {
				s.storeErr(w, "approvals", aerr)
				return
			}
			if foundID && byID.ActionType == actionType && byID.Target == target && byID.Status == store.ApprovalApproved {
				ap, found = byID, true
			}
		}
		if !found || ap == nil || ap.Status != store.ApprovalApproved || len(ap.Approvers) < 2 || ap.RequesterSubject == "" || ap.RequesterSubject == ap.ConfirmerSubject {
			s.audit(r.Context(), id, "legal_gate_denied", "aprovação dupla (4 olhos) ausente/insuficiente")
			errJSON(w, 403, "Gate Jurídico: aprovação dupla (4 olhos) obrigatória")
			return
		}
		caseID = claims.CaseID
		expiresAtMs = claims.ExpiresAtMs
	}
	if level == "dry_run" {
		s.audit(r.Context(), id, "action_dry_run_recorded", actionType+" -> "+target)
		writeJSON(w, 200, map[string]any{"status": "dry_run_recorded", "action_type": actionType, "target": target, "case_id": caseID})
		return
	}
	s.dispatchAction(w, r, id, t, body.DecisionID, actionType, target, body.Params, caseID, expiresAtMs, body.TTLSeconds, body.CaptureForensic)
}

func (s *Server) dispatchAction(w http.ResponseWriter, r *http.Request, id auth.Identity, t, decisionID, actionType, target string, params map[string]string, caseID string, expiresAtMs, ttlSeconds int64, captureForensic bool) {
	ttl := ttlSeconds
	if ttl <= 0 {
		ttl = int64(s.cfg.ActionTTLDefault.Seconds())
	}
	if expiresAtMs == 0 {
		expiresAtMs = time.Now().Add(time.Duration(ttl) * time.Second).UnixMilli()
	}
	// Prompt 5: o TTL pedido pela API vai nos params (fonte que o Core
	// honra em `resolve_ttl_seconds`); sem pedido, o Core aplica o seu default
	// real (3600s) ou 0 em dry-run — nunca inventamos TTL aqui.
	coreParams := params
	if ttlSeconds > 0 {
		coreParams = make(map[string]string, len(params)+1)
		for k, v := range params {
			coreParams[k] = v
		}
		if _, ok := coreParams["ttl_seconds"]; !ok {
			coreParams["ttl_seconds"] = fmt.Sprintf("%d", ttlSeconds)
		}
	}
	dispatch := func(at, tgt string) (*corepb.ActionPlanResult, error) {
		req := &corepb.ContainmentActionRequest{
			DecisionId: decisionID, ActionType: at, Target: tgt, Params: coreParams, ClientId: t,
		}
		if legal.RequiresLegalGate(at) {
			if len(s.cfg.CoreHMACKey) == 0 {
				return nil, fmt.Errorf("FCF_DECISION_HMAC_KEY nao configurada (fail-closed)")
			}
			ct, err := legal.CoreToken(s.cfg.CoreHMACKey, caseID, at, tgt, expiresAtMs)
			if err != nil {
				return nil, err
			}
			req.LegalAuthorizationToken = ct
			req.ScopeAllowlist = []string{tgt}
			req.RollbackPlan = "kill-switch: revogar token legal e RollbackAction(case_id)"
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		return s.cfg.Core.RequestContainmentAction(ctx, req)
	}
	res, err := dispatch(actionType, target)
	if err != nil {
		s.audit(r.Context(), id, "action_dispatch_error", err.Error())
		errJSON(w, 502, "fcf-core: "+err.Error())
		return
	}
	if res.GetStatus() == "rejected" {
		s.audit(r.Context(), id, "action_rejected_by_core", res.GetReversibilityPlan())
		errJSON(w, 403, "fcf-core rejeitou: "+res.GetReversibilityPlan())
		return
	}
	expMs := time.Now().Add(time.Duration(ttl) * time.Second).UnixMilli()
	if err := s.st.PutPending(r.Context(), &store.PendingAction{
		ActionID: res.GetActionId(), ClientID: t, DecisionID: decisionID,
		CaseID: caseID, ActionType: actionType, Target: target, ExpiresAt: expMs,
	}); err != nil {
		s.storeErr(w, "pending_actions", err)
		return
	}
	s.audit(r.Context(), id, "action_dispatched", fmt.Sprintf("%s -> %s action_id=%s", actionType, target, res.GetActionId()))
	isProt, perr := s.st.IsProtected(r.Context(), t, target)
	if captureForensic && actionType != "capture_forensic_snapshot" && perr == nil && !isProt {
		if fres, ferr := dispatch("capture_forensic_snapshot", target); ferr == nil {
			if err := s.st.PutPending(r.Context(), &store.PendingAction{
				ActionID: fres.GetActionId(), ClientID: t, DecisionID: decisionID,
				ActionType: "capture_forensic_snapshot", Target: target, ExpiresAt: expMs,
			}); err != nil {
				s.storeErr(w, "pending_actions", err)
				return
			}
			s.audit(r.Context(), id, "forensic_snapshot_dispatched", fres.GetActionId()+" ref="+fres.GetForensicRef())
		}
	}
	// Prompt 5: expõe o modo/TTL efetivos devolvidos pelo Core
	// (dry_run=false + queued_for_agent = ordem real enfileirada).
	// `expires_at_ms` mantém o ledger local do Control Plane quando o Core
	// não devolve expiração (dry-run legado: 0).
	coreExpires := res.GetExpiresAtMs()
	if coreExpires == 0 {
		coreExpires = expMs
	}
	writeJSON(w, 200, map[string]any{
		"status": res.GetStatus(), "action_id": res.GetActionId(), "case_id": caseID,
		"forensic_ref": res.GetForensicRef(), "reversible": res.GetReversible(),
		"dry_run": res.GetDryRun(), "ttl_seconds": res.GetTtlSeconds(),
		"expires_at_ms": coreExpires,
	})
}

// expireTenant reconcilia TTL vencido de UM tenant: ExpireDue marca
// rolled_back no ledger local (uma única vez — idempotente) e cada
// expiração é propagada ao Core (RollbackAction) para a ordem assinada
// de rollback chegar ao agente. Devolve nº de expirações propagadas.
func (s *Server) expireTenant(ctx context.Context, id auth.Identity, t string) int {
	due, derr := s.st.ExpireDue(ctx, t, time.Now().UnixMilli())
	if derr != nil || len(due) == 0 {
		return 0
	}
	for _, p := range due {
		s.audit(ctx, id, "action_ttl_expired", p.ActionID+" "+p.ActionType+" -> "+p.Target)
		rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_, _ = s.cfg.Core.RollbackAction(rctx, &corepb.RollbackRequest{
			ActionId: p.ActionID, ClientId: t,
			Reason: "ttl expirado (ledger de reversibilidade)",
		})
		cancel()
	}
	return len(due)
}

// reconcileAllTenants corre expireTenant para todos os tenants
// descobertos (autenticados) — usado pelo reconciliador periódico.
func (s *Server) reconcileAllTenants(ctx context.Context) int {
	total := 0
	for _, t := range s.seenTenantList() {
		id := auth.Identity{Subject: "ttl-reconciler", ClientID: t}
		total += s.expireTenant(ctx, id, t)
	}
	return total
}

// StartTTLReconciler lança a goroutine periódica (Prompt 5 fecho):
// expira TTL vencido e propaga rollback ao Core SEM depender de
// GET /actions/pending. Intervalo: cfg.TTLReconcileInterval
// (0 => 30s). Devolve a função de cancelamento (testes/shutdown).
func (s *Server) StartTTLReconciler(ctx context.Context) context.CancelFunc {
	interval := s.cfg.TTLReconcileInterval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if n := s.reconcileAllTenants(ctx); n > 0 {
					fmt.Fprintf(os.Stderr, "fcf-api: TTL reconciler expirou %d ação(ões)\n", n)
				}
			}
		}
	}()
	return cancel
}

// handlePendingActions: Ledger de Reversibilidade (ações registadas no
// Core com TTL), sempre filtrado pelo tenant do JWT.
func (s *Server) handlePendingActions(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleViewer, auth.RoleSOCAnalyst, auth.RoleIncidentResponder, auth.RoleForensicInvestigator, auth.RoleLegalApprover, auth.RoleAdmin)
	if !ok {
		return
	}
	t := wantTenant(r, id)
	if err := s.tenant(id, t); err != nil {
		s.forbid(r.Context(), w, id, "ledger_cross_tenant", err)
		return
	}
	// Prompt 5 (certificação+fecho): TTL vencido não pode continuar
	// "pendente". Reconciliação imediata aqui (GET) E periódica em
	// background (StartTTLReconciler) — esta é só o atalho interativo.
	s.expireTenant(r.Context(), id, t)
	acts, err := s.st.Pending(r.Context(), t)
	if err != nil {
		s.storeErr(w, "pending_actions", err)
		return
	}
	writeJSON(w, 200, map[string]any{"client_id": t, "actions": acts})
}
func (s *Server) handleKillSwitch(w http.ResponseWriter, r *http.Request) {
	id, ok := s.needRateLimited(w, r, auth.RoleAdmin, auth.RoleIncidentResponder, auth.RoleLegalApprover)
	if !ok {
		return
	}
	var body struct {
		ClientID   string `json:"client_id"`
		TokenID    string `json:"token_id"`
		CaseID     string `json:"case_id"`
		ActionID   string `json:"action_id"`
		DecisionID string `json:"decision_id"`
		Reason     string `json:"reason"`
	}
	if err := decode(r, &body); err != nil {
		errJSON(w, 400, "JSON inválido")
		return
	}
	t := body.ClientID
	if t == "" {
		t = id.ClientID
	}
	if err := s.tenant(id, t); err != nil {
		s.forbid(r.Context(), w, id, "killswitch_cross_tenant", err)
		return
	}
	reason := body.Reason
	if reason == "" {
		reason = "kill-switch via Control Plane"
	}
	revoked := 0
	if body.TokenID != "" {
		okR, err := s.st.RevokeToken(r.Context(), body.TokenID)
		if err != nil {
			s.storeErr(w, "legal_tokens", err)
			return
		}
		if okR {
			revoked++
		}
	}
	if body.CaseID != "" {
		n, err := s.st.RevokeByCase(r.Context(), t, body.CaseID)
		if err != nil {
			s.storeErr(w, "legal_tokens", err)
			return
		}
		revoked += n
	}
	s.audit(r.Context(), id, "kill_switch", fmt.Sprintf("tokens_revogados=%d case=%s action=%s decision=%s motivo=%s", revoked, body.CaseID, body.ActionID, body.DecisionID, reason))
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	rb, err := s.cfg.Core.RollbackAction(ctx, &corepb.RollbackRequest{
		ActionId: body.ActionID, DecisionId: body.DecisionID, CaseId: body.CaseID, ClientId: t, Reason: reason,
	})
	if err != nil {
		// Token já revogado localmente; rollback no Core indisponível.
		writeJSON(w, 200, map[string]any{
			"status": "revoked_local_core_unavailable", "tokens_revoked": revoked,
			"core_error": err.Error(),
		})
		return
	}
	// Certificação P5: marca no ledger local TODOS os action_ids revertidos
	// (o pedido pode vir por decision/case sem action_id explícito).
	idsToMark := rb.GetActionIds()
	if len(idsToMark) == 0 && body.ActionID != "" {
		idsToMark = []string{body.ActionID}
	}
	for _, aid := range idsToMark {
		if err := s.st.MarkRolledBack(r.Context(), aid, t); err != nil {
			s.storeErr(w, "pending_actions", err)
			return
		}
	}
	writeJSON(w, 200, map[string]any{
		"status": rb.GetStatus(), "rolled_back": rb.GetRolledBack(),
		"action_ids": rb.GetActionIds(), "tokens_revoked": revoked, "detail": rb.GetDetail(),
	})
}

// --- Forensics + auditoria ---------------------------------------------------

func (s *Server) forensicGate(w http.ResponseWriter, r *http.Request) (auth.Identity, string, bool) {
	id, ok := s.need(w, r, auth.RoleForensicInvestigator, auth.RoleAdmin)
	if !ok {
		return id, "", false
	}
	if id.Role == auth.RoleAdmin && !id.MFA {
		s.forbid(r.Context(), w, id, "forensics_admin_mfa", fmt.Errorf("admin exige MFA para endpoints forenses"))
		return id, "", false
	}
	t := wantTenant(r, id)
	if err := s.tenant(id, t); err != nil {
		s.forbid(r.Context(), w, id, "forensics_cross_tenant", err)
		return id, "", false
	}
	return id, t, true
}

// forensicsSource resolve a origem forense: store Rust (FCF_FORENSICS_STORE)
// tem precedência sobre o audit sink do Core (FCF_FORENSICS_DIR).
func (s *Server) forensicsSource() forensics.Source {
	return forensics.Source{StoreDir: s.cfg.ForensicsStoreDir, CoreDir: s.cfg.ForensicsDir}
}

func (s *Server) handleForensicCases(w http.ResponseWriter, r *http.Request) {
	id, t, ok := s.forensicGate(w, r)
	if !ok {
		return
	}
	cases, err := forensics.ListCases(s.forensicsSource(), t)
	if err != nil {
		errJSON(w, 500, err.Error())
		return
	}
	s.audit(r.Context(), id, "forensics_list", fmt.Sprintf("%d casos", len(cases)))
	writeJSON(w, 200, map[string]any{"client_id": t, "cases": cases})
}
func (s *Server) handleForensicVerify(w http.ResponseWriter, r *http.Request) {
	id, t, ok := s.forensicGate(w, r)
	if !ok {
		return
	}
	res, err := forensics.VerifyChainOfCustody(s.forensicsSource(), t)
	if err != nil {
		errJSON(w, 500, err.Error())
		return
	}
	s.audit(r.Context(), id, "forensics_verify_chain", res.Source+" "+res.Detail)
	writeJSON(w, 200, res)
}
func (s *Server) handleForensicExport(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleForensicInvestigator, auth.RoleAdmin)
	if !ok {
		return
	}
	if id.Role == auth.RoleAdmin && !id.MFA {
		s.forbid(r.Context(), w, id, "forensics_admin_mfa", fmt.Errorf("admin exige MFA para exportar evidências"))
		return
	}
	var body struct {
		ClientID string `json:"client_id"`
		Reason   string `json:"reason"`
	}
	if err := decode(r, &body); err != nil {
		errJSON(w, 400, "JSON inválido")
		return
	}
	t := body.ClientID
	if t == "" {
		t = id.ClientID
	}
	if err := s.tenant(id, t); err != nil {
		s.forbid(r.Context(), w, id, "forensics_cross_tenant", err)
		return
	}
	if strings.TrimSpace(body.Reason) == "" {
		errJSON(w, 400, "motivo da exportação obrigatório (registo de auditoria)")
		return
	}
	// Prompt 12: Forensics Pro é módulo vendável (enterprise).
	if !s.moduleGate(w, r, id, t, licensing.ModuleForensicsPro) {
		return
	}
	bundle, err := forensics.BuildBundle(s.forensicsSource(), t)
	if err != nil {
		errJSON(w, 500, err.Error())
		return
	}
	// Quem exportou e porquê: registo imutável antes de devolver o bundle.
	s.audit(r.Context(), id, "forensics_export", fmt.Sprintf("bundle=%s casos=%d motivo=%s", bundle.BundleHash, len(bundle.Cases), body.Reason))
	writeJSON(w, 200, bundle)
}
func (s *Server) handleForensicDossier(w http.ResponseWriter, r *http.Request) {
	id, t, ok := s.forensicGate(w, r)
	if !ok {
		return
	}
	// Prompt 12: dossier judicial exige Forensics Pro (quando enforced).
	if !s.moduleGate(w, r, id, t, licensing.ModuleForensicsPro) {
		return
	}
	var body struct {
		ClientID    string `json:"client_id"`
		ForensicRef string `json:"forensic_ref"`
		Reason      string `json:"reason"`
	}
	if err := decode(r, &body); err != nil {
		errJSON(w, 400, "JSON inválido")
		return
	}
	if body.ClientID != "" && body.ClientID != t {
		s.forbid(r.Context(), w, id, "forensics_cross_tenant", fmt.Errorf("client_id diverge do tenant autenticado"))
		return
	}
	forensicRef := strings.TrimSpace(body.ForensicRef)
	reason := strings.TrimSpace(body.Reason)
	if forensicRef == "" {
		errJSON(w, 400, "forensic_ref obrigatório")
		return
	}
	if reason == "" {
		errJSON(w, 400, "motivo da exportação obrigatório (registo de cadeia de custódia)")
		return
	}
	if len(forensicRef) > 256 || len(reason) > 512 {
		errJSON(w, 400, "forensic_ref ou motivo demasiado longo")
		return
	}
	if strings.TrimSpace(s.cfg.ForensicsBin) == "" {
		s.audit(r.Context(), id, "forensics_dossier_unavailable", "FCF_FORENSICS_BIN não configurado ref="+forensicRef)
		errJSON(w, 503, "FCF_FORENSICS_BIN não configurado (fail-closed)")
		return
	}

	// Confirmar posse no tenant antes de invocar qualquer binário. Um ref de
	// outro tenant é indistinguível de um ref inexistente (404).
	cases, err := forensics.ListCases(s.forensicsSource(), t)
	if err != nil {
		s.audit(r.Context(), id, "forensics_dossier_failed", err.Error()+" ref="+forensicRef)
		errJSON(w, 500, "falha ao confirmar posse do caso forense")
		return
	}
	found := false
	for _, c := range cases {
		if c.ForensicRef == forensicRef && c.ClientID == t {
			found = true
			break
		}
	}
	if !found {
		s.audit(r.Context(), id, "forensics_dossier_not_found", "ref="+forensicRef)
		errJSON(w, 404, "caso forense não encontrado neste tenant")
		return
	}
	storeDir := s.forensicsSource().RustDir()
	if storeDir == "" {
		s.audit(r.Context(), id, "forensics_dossier_unavailable", "store Rust não encontrado ref="+forensicRef)
		errJSON(w, 503, "store forense Rust não encontrado (fail-closed)")
		return
	}

	zipBytes, err := forensics.GenerateDossier(r.Context(), s.cfg.ForensicsBin, storeDir, forensicRef, reason)
	if err != nil {
		s.audit(r.Context(), id, "forensics_dossier_failed", err.Error()+" ref="+forensicRef)
		if errors.Is(err, forensics.ErrDossierUnavailable) {
			errJSON(w, 503, "falha ao gerar dossier judicial (fail-closed)")
			return
		}
		errJSON(w, 500, "falha ao gerar dossier judicial")
		return
	}

	s.audit(r.Context(), id, "forensics_dossier_export", fmt.Sprintf("ref=%s bytes=%d motivo=%s", forensicRef, len(zipBytes), reason))
	filename := sanitizeDossierFilename(forensicRef) + ".dossier.zip"
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+filename+"\"")
	w.Header().Set("Content-Length", strconv.Itoa(len(zipBytes)))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(200)
	_, _ = w.Write(zipBytes)
}

func sanitizeDossierFilename(s string) string {
	var b strings.Builder
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
			b.WriteRune(c)
		default:
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return "dossier"
	}
	return out
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleAdmin, auth.RoleForensicInvestigator)
	if !ok {
		return
	}
	t := wantTenant(r, id)
	if err := s.tenant(id, t); err != nil {
		s.forbid(r.Context(), w, id, "audit_cross_tenant", err)
		return
	}
	entries, err := s.st.AuditLog(r.Context(), t)
	if err != nil {
		s.storeErr(w, "audit_log", err)
		return
	}
	writeJSON(w, 200, map[string]any{"client_id": t, "entries": entries})
}

func envBool(name string) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(name)))
	return v == "1" || v == "true" || v == "yes"
}

// ConfigFromEnv constrói a Config a partir do ambiente (zero hardcoded).
// OIDC: FCF_OIDC_JWKS_URL (+ FCF_OIDC_ISSUER, FCF_OIDC_AUDIENCE).
// HS256 dev: FCF_ALLOW_HS256_DEV=1 (proibido em produção). Cookie Secure
// por defeito; desligar só em dev HTTP: FCF_SESSION_COOKIE_SECURE=0.
// Rate-limit: FCF_RATE_LIMIT_PER_MINUTE (0 => 30/min).
func ConfigFromEnv() Config {
	cfg := Config{
		JWTSecret:           []byte(strings.TrimSpace(os.Getenv("FCF_JWT_SECRET"))),
		AuthHS256Dev:        envBool("FCF_ALLOW_HS256_DEV"),
		SessionCookieSecure: true,
		DatabaseURL:         strings.TrimSpace(os.Getenv("FCF_DATABASE_URL")),
		Env:                 strings.TrimSpace(os.Getenv("FCF_ENV")),
		ForensicsDir:        os.Getenv("FCF_FORENSICS_DIR"),
		ForensicsStoreDir:   os.Getenv("FCF_FORENSICS_STORE"),
		ForensicsBin:        strings.TrimSpace(os.Getenv("FCF_FORENSICS_BIN")),
		// Prompt 4: feed JSONL (paths dos artefactos publicados nos tópicos).
		FeedCorrelatedPath: strings.TrimSpace(os.Getenv("FCF_INCIDENT_FEED_CORRELATED")),
		FeedDecisionsPath:  strings.TrimSpace(os.Getenv("FCF_INCIDENT_FEED_DECISIONS")),
		// Prompt 13 (INV-1): voz desligada por defeito; env só levanta o
		// teto global — o opt-in por tenant continua obrigatório no handler.
		VoiceAssistantEnabled: envBool("FCF_VOICE_ASSISTANT_ENABLED"),
		VoiceTTSAlertsEnabled: envBool("FCF_VOICE_TTS_ALERTS_ENABLED"),
	}
	// Prompt 10: chave de cifragem dos segredos dos conectores (32B via env;
	// passphrase longa é derivada por SHA256 no pacote integrations).
	if k := strings.TrimSpace(os.Getenv("FCF_INTEGRATIONS_KEY")); k != "" {
		if b, err := hex.DecodeString(k); err == nil && len(b) == 32 {
			cfg.IntegrationsKey = b
		} else if sum := sha256.Sum256([]byte(k)); true {
			cfg.IntegrationsKey = sum[:]
		}
	}
	if v := strings.TrimSpace(os.Getenv("FCF_SESSION_COOKIE_SECURE")); v != "" {
		cfg.SessionCookieSecure = envBool("FCF_SESSION_COOKIE_SECURE")
	}
	if v := strings.TrimSpace(os.Getenv("FCF_RATE_LIMIT_PER_MINUTE")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			cfg.RateLimitPerMinute = n
		}
	}
	if jwks := strings.TrimSpace(os.Getenv("FCF_OIDC_JWKS_URL")); jwks != "" {
		if v, err := auth.NewVerifier(jwks,
			strings.TrimSpace(os.Getenv("FCF_OIDC_ISSUER")),
			strings.TrimSpace(os.Getenv("FCF_OIDC_AUDIENCE"))); err == nil {
			cfg.OIDCVerifier = v
		} else {
			fmt.Fprintf(os.Stderr, "fcf-api: OIDC/JWKS invalido: %v (fail-closed)\n", err)
		}
	}
	if v := strings.TrimSpace(os.Getenv("FCF_CORS_ORIGINS")); v != "" {
		for _, o := range strings.Split(v, ",") {
			cfg.CORSOrigins = append(cfg.CORSOrigins, strings.TrimSpace(o))
		}
	}
	if seed := strings.TrimSpace(os.Getenv("FCF_LEGAL_ED25519_SEED")); seed != "" {
		if pub, priv, err := auth.PublicKeyFromSeed(seed); err == nil {
			cfg.LegalPub = pub
			cfg.LegalPriv = priv
		}
	}
	cfg.CoreHMACKey = legal.CoreKeyFromEnv()
	if v := strings.TrimSpace(os.Getenv("FCF_ACTION_TTL_SECONDS")); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			cfg.ActionTTLDefault = time.Duration(n) * time.Second
		}
	}
	if v := strings.TrimSpace(os.Getenv("FCF_TTL_RECONCILE_INTERVAL_SECS")); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			cfg.TTLReconcileInterval = time.Duration(n) * time.Second
		}
	}
	// Prompt 12: onboarding comercial + licenciamento offline (fail-closed).
	cfg.TenantProvisioningEnabled = envBool("FCF_TENANT_PROVISIONING_ENABLED")
	if seed := strings.TrimSpace(os.Getenv("FCF_LICENSE_ED25519_SEED")); seed != "" {
		if pub, priv, err := auth.PublicKeyFromSeed(seed); err == nil {
			cfg.LicensePub = pub
			cfg.LicensePriv = priv
		} else {
			fmt.Fprintf(os.Stderr, "fcf-api: FCF_LICENSE_ED25519_SEED invalido: %v (fail-closed)\n", err)
		}
	}
	if hx := strings.TrimSpace(os.Getenv("FCF_LICENSE_PUBLIC_KEY_HEX")); hx != "" {
		if b, err := hex.DecodeString(hx); err == nil && len(b) == 32 {
			cfg.LicensePub = b
		} else {
			fmt.Fprintf(os.Stderr, "fcf-api: FCF_LICENSE_PUBLIC_KEY_HEX invalido (ignorado)\n")
		}
	}
	return cfg
}

var _ = sha256.Size // sha256 usado via forensics/legal; mantido p/ extensões
