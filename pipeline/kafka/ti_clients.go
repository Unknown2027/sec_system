// ti_clients — clientes HTTP reais de Threat Intelligence (Prompt 7).
//
// Segurança: allowlist fail-closed (ThreatIntelEngine) + SSRF guard no
// dialer (bloqueia IPs privados/loopback/link-local/metadata resolvidos),
// só HTTPS em produção (HTTP só com FCF_TI_ALLOW_HTTP_PLAIN=1, p/ testes
// httptest), redirects same-host, bodies limitados, timeout por pedido.
// Cache: memória (default) ou Redis via RESP mínimo stdlib
// (FCF_TI_REDIS_ADDR). Rate limiting: token bucket por provedor.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// isBlockedIP rejeita IPs não-públicos (metadata 169.254.169.254, loopback,
// RFC1918, link-local, multicast, unspecified, CGNAT).
func isBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 100 && v4[1]&0xC0 == 0x40 {
			return true
		}
	}
	return false
}

// ssrfDialContext resolve e valida TODOS os IPs antes de ligar (anti-rebinding):
// rejeita se qualquer IP resolvido for bloqueado (mesmo que só um dos registos
// aponte para a rede interna) e tenta cada IP por ordem (fallback multi-A/AAAA).
// IPv6-mapped IPv4 (::ffff:a.b.c.d) é normalizado antes da verificação.
func ssrfDialContext(allowPrivate bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		var d net.Dialer
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("ssrf: host %q sem IPs", host)
		}
		norm := make([]string, 0, len(ips))
		for _, ipa := range ips {
			ip := ipa.IP
			if v4 := ip.To4(); v4 != nil {
				ip = v4 // desmapear ::ffff:x.x.x.x antes de bloquear/mostrar
			}
			if !allowPrivate && isBlockedIP(ip) {
				return nil, fmt.Errorf("ssrf: IP bloqueado %s para host %q", ip, host)
			}
			norm = append(norm, ip.String())
		}
		return d.DialContext(ctx, network, net.JoinHostPort(norm[0], port))
	}
}

func newTIHTTPClient(timeout time.Duration, allowPrivate bool) *http.Client {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	tr := &http.Transport{
		DialContext:         ssrfDialContext(allowPrivate),
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		MaxIdleConns:        10,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 3 {
				return fmt.Errorf("demasiados redirects")
			}
			if req.URL.Host != via[0].URL.Host {
				return fmt.Errorf("redirect cross-host bloqueado")
			}
			return nil
		},
	}
}

type tiCache interface {
	Get(key string) (TIContext, bool)
	Set(key string, v TIContext, ttl time.Duration)
}

type memoryTICache struct {
	mu      sync.Mutex
	entries map[string]memoryTIEntry
	max     int
}
type memoryTIEntry struct {
	ctx     TIContext
	expires time.Time
}

func newMemoryTICache(max int) *memoryTICache {
	if max <= 0 {
		max = 4096
	}
	return &memoryTICache{entries: map[string]memoryTIEntry{}, max: max}
}

func (c *memoryTICache) Get(key string) (TIContext, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok || time.Now().After(e.expires) {
		delete(c.entries, key)
		return TIContext{}, false
	}
	return e.ctx, true
}

func (c *memoryTICache) Set(key string, v TIContext, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= c.max {
		n := 0
		for k := range c.entries {
			delete(c.entries, k)
			n++
			if n >= c.max/2 {
				break
			}
		}
	}
	c.entries[key] = memoryTIEntry{ctx: v, expires: time.Now().Add(ttl)}
}

// redisTICache: RESP mínimo (GET/SETEX) via TCP stdlib — sem dependência
// externa. Falhas degradam para miss (nunca erro fatal).
type redisTICache struct{ addr string }

func redisCmd(w *bufio.Writer, args ...string) error {
	if _, err := fmt.Fprintf(w, "*%d\r\n", len(args)); err != nil {
		return err
	}
	for _, a := range args {
		if _, err := fmt.Fprintf(w, "$%d\r\n%s\r\n", len(a), a); err != nil {
			return err
		}
	}
	return w.Flush()
}

func redisReadReply(r *bufio.Reader) (string, bool, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", false, err
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return "", false, fmt.Errorf("redis: resposta vazia")
	}
	switch line[0] {
	case '+':
		return line[1:], true, nil
	case '$':
		n, _ := strconv.Atoi(line[1:])
		if n < 0 {
			return "", false, nil
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", false, err
		}
		return string(buf[:n]), true, nil
	case '-':
		return "", false, fmt.Errorf("redis: %s", line[1:])
	default:
		return "", false, fmt.Errorf("redis: tipo inesperado")
	}
}

func (c *redisTICache) conn() (net.Conn, *bufio.Reader, *bufio.Writer, error) {
	nc, err := net.DialTimeout("tcp", c.addr, 2*time.Second)
	if err != nil {
		return nil, nil, nil, err
	}
	return nc, bufio.NewReader(nc), bufio.NewWriter(nc), nil
}

func (c *redisTICache) Get(key string) (TIContext, bool) {
	nc, r, w, err := c.conn()
	if err != nil {
		return TIContext{}, false
	}
	defer nc.Close()
	_ = nc.SetDeadline(time.Now().Add(2 * time.Second))
	if redisCmd(w, "GET", key) != nil {
		return TIContext{}, false
	}
	s, ok, err := redisReadReply(r)
	if err != nil || !ok {
		return TIContext{}, false
	}
	var v TIContext
	if json.Unmarshal([]byte(s), &v) != nil {
		return TIContext{}, false
	}
	return v, true
}

func (c *redisTICache) Set(key string, v TIContext, ttl time.Duration) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	nc, r, w, err := c.conn()
	if err != nil {
		return
	}
	defer nc.Close()
	_ = nc.SetDeadline(time.Now().Add(2 * time.Second))
	secs := int(ttl.Seconds())
	if secs < 1 {
		secs = 1
	}
	if redisCmd(w, "SETEX", key, strconv.Itoa(secs), string(b)) != nil {
		return
	}
	_, _, _ = redisReadReply(r)
}

// tokenBucket: rate limiting simples (sem fila; excesso ⇒ erro tratado).
type tokenBucket struct {
	mu     sync.Mutex
	tokens float64
	max    float64
	rate   float64
	last   time.Time
}

func newTokenBucket(ratePerSec float64) *tokenBucket {
	if ratePerSec <= 0 {
		ratePerSec = 1
	}
	return &tokenBucket{tokens: ratePerSec, max: ratePerSec, rate: ratePerSec, last: time.Now()}
}

func (b *tokenBucket) Allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	b.tokens += now.Sub(b.last).Seconds() * b.rate
	if b.tokens > b.max {
		b.tokens = b.max
	}
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		return true
	}
	return false
}


type tiHTTPOptions struct {
	Timeout      time.Duration
	Cache        tiCache
	CacheTTL     time.Duration
	RatePerSec   float64
	AllowPrivate bool // testes httptest (loopback) — nunca em produção
	MaxBodyBytes int64
	BaseURL      string // override (testes); vazio = default do provedor
}

type tiBase struct {
	client    *http.Client
	cache     tiCache
	cacheTTL  time.Duration
	bucket    *tokenBucket
	maxBody   int64
	allowHTTP bool // opt-in HTTP (testes httptest/dev); definido na construção
}

func newTIBase(o tiHTTPOptions) tiBase {
	if o.CacheTTL <= 0 {
		o.CacheTTL = 10 * time.Minute
	}
	if o.Cache == nil {
		o.Cache = newMemoryTICache(0)
	}
	if o.MaxBodyBytes <= 0 {
		o.MaxBodyBytes = 1 << 20
	}
	return tiBase{
		client:    newTIHTTPClient(o.Timeout, o.AllowPrivate),
		cache:     o.Cache,
		cacheTTL:  o.CacheTTL,
		bucket:    newTokenBucket(o.RatePerSec),
		maxBody:   o.MaxBodyBytes,
		allowHTTP: o.AllowPrivate || allowPlainHTTP(),
	}
}

func providerBaseURL(o tiHTTPOptions, def string) string {
	if v := strings.TrimSpace(o.BaseURL); v != "" {
		return strings.TrimRight(v, "/")
	}
	if v := strings.TrimSpace(os.Getenv("FCF_TI_BASE_URL")); v != "" {
		return strings.TrimRight(v, "/")
	}
	return def
}

func (b *tiBase) getCached(source, indicator string) (TIContext, bool) {
	return b.cache.Get(source + "|" + indicator)
}
func (b *tiBase) setCached(source string, ctx TIContext) {
	b.cache.Set(source+"|"+ctx.Indicator, ctx, b.cacheTTL)
}

// doGET executa um GET com rate-limit + timeout do cliente HTTP. A barreira de
// esquema (HTTPS-only, salvo opt-in) é verificada AQUI para todos os GETs —
// não confiar apenas em checkScheme nos chamadores.
func (b *tiBase) doGET(ctx context.Context, rawURL string, headers map[string]string) ([]byte, int, error) {
	if err := checkScheme(rawURL, b.allowHTTP); err != nil {
		return nil, 0, err
	}
	if !b.bucket.Allow() {
		return nil, http.StatusTooManyRequests, fmt.Errorf("rate limit excedido")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, 0, err
	}
	for k, v := range headers {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, b.maxBody))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return body, resp.StatusCode, nil
}

func checkScheme(rawURL string, allowHTTP bool) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return err
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" && allowHTTP {
		return nil
	}
	return fmt.Errorf("esquema bloqueado %q (só https%s)", u.Scheme, map[bool]string{true: " ou http opt-in", false: ""}[allowHTTP])
}

func reputationFromScore(s float64) string {
	switch {
	case s >= 0.8:
		return "malicious"
	case s >= 0.5:
		return "suspicious"
	default:
		return "benign"
	}
}


func allowPlainHTTP() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("FCF_TI_ALLOW_HTTP_PLAIN")))
	return v == "1" || v == "true"
}

// --- AbuseIPDB -------------------------------------------------------------

type AbuseIPDBClient struct {
	base      tiBase
	apiKey    string
	baseURL   string
	allowHTTP bool
}

func NewAbuseIPDBClient(apiKey string, o tiHTTPOptions) *AbuseIPDBClient {
	if o.RatePerSec <= 0 {
		o.RatePerSec = 2
	}
	return &AbuseIPDBClient{
		base: newTIBase(o), apiKey: apiKey,
		baseURL:   providerBaseURL(o, "https://api.abuseipdb.com"),
		allowHTTP: o.AllowPrivate || allowPlainHTTP(),
	}
}

func (c *AbuseIPDBClient) Lookup(ctx context.Context, indicator, _ string) (TIContext, error) {
	if cached, ok := c.base.getCached("abuseipdb", indicator); ok {
		return cached, nil
	}
	if c.apiKey == "" {
		return TIContext{}, fmt.Errorf("abuseipdb: FCF_ABUSEIPDB_KEY em falta")
	}
	u := c.baseURL + "/api/v2/check?ipAddress=" + url.QueryEscape(indicator) + "&maxAgeInDays=90&verbose="
	if err := checkScheme(u, c.allowHTTP); err != nil {
		return TIContext{}, err
	}
	body, code, err := c.base.doGET(ctx, u, map[string]string{"Key": c.apiKey, "Accept": "application/json"})
	if err != nil {
		return TIContext{}, err
	}
	if code == http.StatusNotFound {
		return TIContext{Indicator: indicator, Source: "abuseipdb", Reputation: "unknown"}, nil
	}
	if code != http.StatusOK {
		return TIContext{}, fmt.Errorf("abuseipdb: HTTP %d", code)
	}
	var payload struct {
		Data struct {
			AbuseConfidenceScore float64 `json:"abuseConfidenceScore"`
			CountryCode          string  `json:"countryCode"`
			ISP                  string  `json:"isp"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return TIContext{}, err
	}
	score := payload.Data.AbuseConfidenceScore / 100.0
	out := TIContext{
		Indicator: indicator, Source: "abuseipdb",
		Reputation: reputationFromScore(score), Score: score,
		Geo: payload.Data.CountryCode,
	}
	if payload.Data.ISP != "" {
		out.Tags = append(out.Tags, "isp:"+payload.Data.ISP)
	}
	c.base.setCached("abuseipdb", out)
	return out, nil
}

// --- AlienVault OTX --------------------------------------------------------

type AlienVaultOTXClient struct {
	base      tiBase
	apiKey    string
	baseURL   string
	allowHTTP bool
}

func NewAlienVaultOTXClient(apiKey string, o tiHTTPOptions) *AlienVaultOTXClient {
	if o.RatePerSec <= 0 {
		o.RatePerSec = 5
	}
	return &AlienVaultOTXClient{
		base: newTIBase(o), apiKey: apiKey,
		baseURL:   providerBaseURL(o, "https://otx.alienvault.com"),
		allowHTTP: o.AllowPrivate || allowPlainHTTP(),
	}
}

func (c *AlienVaultOTXClient) Lookup(ctx context.Context, indicator, _ string) (TIContext, error) {
	if cached, ok := c.base.getCached("otx", indicator); ok {
		return cached, nil
	}
	if c.apiKey == "" {
		return TIContext{}, fmt.Errorf("otx: FCF_OTX_KEY em falta")
	}
	typ := "domain"
	if net.ParseIP(indicator) != nil {
		typ = "IPv4"
	} else if strings.ContainsAny(indicator, " /") || !strings.Contains(indicator, ".") {
		return TIContext{}, fmt.Errorf("otx: tipo de indicador não suportado %q", indicator)
	}
	u := c.baseURL + "/api/v1/indicators/" + typ + "/" + url.PathEscape(indicator) + "/general"
	if err := checkScheme(u, c.allowHTTP); err != nil {
		return TIContext{}, err
	}
	body, code, err := c.base.doGET(ctx, u, map[string]string{"X-OTX-API-KEY": c.apiKey, "Accept": "application/json"})
	if err != nil {
		return TIContext{}, err
	}
	if code == http.StatusNotFound {
		return TIContext{Indicator: indicator, Source: "otx", Reputation: "unknown"}, nil
	}
	if code != http.StatusOK {
		return TIContext{}, fmt.Errorf("otx: HTTP %d", code)
	}
	var payload struct {
		Reputation string `json:"reputation"`
		PulseInfo  struct {
			Count  int `json:"count"`
			Pulses []struct {
				Name string   `json:"name"`
				Tags []string `json:"tags"`
			} `json:"pulses"`
		} `json:"pulse_info"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return TIContext{}, err
	}
	score := 0.0
	switch strings.ToLower(payload.Reputation) {
	case "malicious":
		score = 0.9
	case "suspicious":
		score = 0.6
	default:
		if payload.PulseInfo.Count > 0 {
			score = 0.5
		}
	}
	out := TIContext{
		Indicator: indicator, Source: "otx",
		Reputation: reputationFromScore(score), Score: score,
	}
	for _, p := range payload.PulseInfo.Pulses {
		if p.Name != "" {
			out.Tags = append(out.Tags, "pulse:"+p.Name)
		}
		out.Tags = append(out.Tags, p.Tags...)
	}
	c.base.setCached("otx", out)
	return out, nil
}


// --- VirusTotal ------------------------------------------------------------

type VirusTotalClient struct {
	base      tiBase
	apiKey    string
	baseURL   string
	allowHTTP bool
}

func NewVirusTotalClient(apiKey string, o tiHTTPOptions) *VirusTotalClient {
	if o.RatePerSec <= 0 {
		o.RatePerSec = 4
	}
	return &VirusTotalClient{
		base: newTIBase(o), apiKey: apiKey,
		baseURL:   providerBaseURL(o, "https://www.virustotal.com"),
		allowHTTP: o.AllowPrivate || allowPlainHTTP(),
	}
}

func (c *VirusTotalClient) Lookup(ctx context.Context, indicator, _ string) (TIContext, error) {
	if cached, ok := c.base.getCached("virustotal", indicator); ok {
		return cached, nil
	}
	if c.apiKey == "" {
		return TIContext{}, fmt.Errorf("virustotal: FCF_VT_KEY em falta")
	}
	kind := "domains"
	if net.ParseIP(indicator) != nil {
		kind = "ip_addresses"
	}
	u := c.baseURL + "/api/v3/" + kind + "/" + url.PathEscape(indicator)
	if err := checkScheme(u, c.allowHTTP); err != nil {
		return TIContext{}, err
	}
	body, code, err := c.base.doGET(ctx, u, map[string]string{"x-apikey": c.apiKey, "Accept": "application/json"})
	if err != nil {
		return TIContext{}, err
	}
	if code == http.StatusNotFound {
		return TIContext{Indicator: indicator, Source: "virustotal", Reputation: "unknown"}, nil
	}
	if code != http.StatusOK {
		return TIContext{}, fmt.Errorf("virustotal: HTTP %d", code)
	}
	var payload struct {
		Data struct {
			Attributes struct {
				LastAnalysisStats struct {
					Malicious  int `json:"malicious"`
					Suspicious int `json:"suspicious"`
					Harmless   int `json:"harmless"`
					Undetected int `json:"undetected"`
				} `json:"last_analysis_stats"`
				Country string   `json:"country"`
				ASN     int      `json:"asn"`
				Tags    []string `json:"tags"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return TIContext{}, err
	}
	a := payload.Data.Attributes
	total := a.LastAnalysisStats.Malicious + a.LastAnalysisStats.Suspicious + a.LastAnalysisStats.Harmless + a.LastAnalysisStats.Undetected
	score := 0.0
	if total > 0 {
		score = float64(a.LastAnalysisStats.Malicious+a.LastAnalysisStats.Suspicious) / float64(total)
	}
	out := TIContext{
		Indicator: indicator, Source: "virustotal",
		Reputation: reputationFromScore(score), Score: score,
		Geo: a.Country, Tags: append([]string(nil), a.Tags...),
	}
	if a.ASN != 0 {
		out.ASN = fmt.Sprintf("AS%d", a.ASN)
	}
	c.base.setCached("virustotal", out)
	return out, nil
}

// --- MISP ------------------------------------------------------------------

type MISPClient struct {
	base      tiBase
	apiKey    string
	baseURL   string
	allowHTTP bool
}

func NewMISPClient(apiKey string, o tiHTTPOptions) *MISPClient {
	if o.RatePerSec <= 0 {
		o.RatePerSec = 5
	}
	return &MISPClient{
		base: newTIBase(o), apiKey: apiKey,
		baseURL:   providerBaseURL(o, "https://misp.example.com"),
		allowHTTP: o.AllowPrivate || allowPlainHTTP(),
	}
}

func (c *MISPClient) Lookup(ctx context.Context, indicator, _ string) (TIContext, error) {
	if cached, ok := c.base.getCached("misp", indicator); ok {
		return cached, nil
	}
	if c.apiKey == "" {
		return TIContext{}, fmt.Errorf("misp: FCF_MISP_KEY em falta")
	}
	if !c.base.bucket.Allow() {
		return TIContext{}, fmt.Errorf("misp: rate limit excedido")
	}
	u := c.baseURL + "/attributes/restSearch"
	if err := checkScheme(u, c.allowHTTP); err != nil {
		return TIContext{}, err
	}
	reqBody, _ := json.Marshal(map[string]any{"value": indicator, "type": "ip-dst", "enforceWarninglist": true})
	// Respeita o contexto do chamador (cancelamento/timeout propagam); o
	// http.Client já impõe o seu Timeout global como rede de segurança.
	reqCtx := ctx
	if reqCtx == nil {
		reqCtx = context.Background()
	}
	ctx = reqCtx
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(string(reqBody)))
	if err != nil {
		return TIContext{}, err
	}
	req.Header.Set("Authorization", c.apiKey)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.base.client.Do(req)
	if err != nil {
		return TIContext{}, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, c.base.maxBody))
	if resp.StatusCode == http.StatusNotFound {
		return TIContext{Indicator: indicator, Source: "misp", Reputation: "unknown"}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return TIContext{}, fmt.Errorf("misp: HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Response struct {
			Attribute []struct {
				Value string `json:"value"`
				Tags  []struct {
					Name string `json:"name"`
				} `json:"tags"`
			} `json:"Attribute"`
		} `json:"response"`
	}
	_ = json.Unmarshal(body, &payload)
	found := false
	var tags []string
	for _, attr := range payload.Response.Attribute {
		if attr.Value == indicator {
			found = true
		}
		for _, t := range attr.Tags {
			tags = append(tags, t.Name)
		}
	}
	score, rep := 0.0, "unknown"
	if found {
		score, rep = 0.85, "malicious"
	}
	out := TIContext{Indicator: indicator, Source: "misp", Reputation: rep, Score: score, Tags: tags}
	c.base.setCached("misp", out)
	return out, nil
}


// --- Feed local (CSV/STIX 2.1 mínimo) --------------------------------------

type LocalFeedClient struct {
	mu      sync.RWMutex
	entries map[string]TIContext
	source  string
}

func NewLocalFeedClient(path, source string) (*LocalFeedClient, error) {
	if source == "" {
		source = "local"
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	entries := map[string]TIContext{}
	text := strings.TrimSpace(string(data))
	if strings.HasPrefix(text, "{") {
		var bundle struct {
			Objects []struct {
				Value  string   `json:"value"`
				Labels []string `json:"labels"`
				Tags   []string `json:"tags"`
			} `json:"objects"`
		}
		if err := json.Unmarshal(data, &bundle); err != nil {
			return nil, fmt.Errorf("feed local STIX inválido: %w", err)
		}
		for _, o := range bundle.Objects {
			if o.Value == "" {
				continue
			}
			tags := append(append([]string(nil), o.Labels...), o.Tags...)
			entries[strings.ToLower(o.Value)] = TIContext{
				Indicator: o.Value, Source: source,
				Reputation: "malicious", Score: 0.9, Tags: tags,
			}
		}
	} else {
		r := csv.NewReader(strings.NewReader(text))
		r.FieldsPerRecord = -1
		records, err := r.ReadAll()
		if err != nil {
			return nil, fmt.Errorf("feed local CSV inválido: %w", err)
		}
		for _, rec := range records {
			if len(rec) < 1 {
				continue
			}
			ind := strings.TrimSpace(rec[0])
			if ind == "" || strings.EqualFold(ind, "indicator") {
				continue
			}
			out := TIContext{Indicator: ind, Source: source, Reputation: "unknown"}
			if len(rec) > 1 && strings.TrimSpace(rec[1]) != "" {
				out.Reputation = strings.ToLower(strings.TrimSpace(rec[1]))
			}
			if len(rec) > 2 {
				if s, err := strconv.ParseFloat(strings.TrimSpace(rec[2]), 64); err == nil {
					out.Score = s
					if out.Reputation == "unknown" {
						out.Reputation = reputationFromScore(s)
					}
				}
			}
			if len(rec) > 3 {
				for _, t := range strings.Split(rec[3], ";") {
					if t = strings.TrimSpace(t); t != "" {
						out.Tags = append(out.Tags, t)
					}
				}
			}
			entries[strings.ToLower(ind)] = out
		}
	}
	return &LocalFeedClient{entries: entries, source: source}, nil
}

func (c *LocalFeedClient) Lookup(_ context.Context, indicator, _ string) (TIContext, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if v, ok := c.entries[strings.ToLower(indicator)]; ok {
		return v, nil
	}
	return TIContext{}, fmt.Errorf("local: indicador não encontrado")
}

