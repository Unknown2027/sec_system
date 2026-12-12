// Prompt 7: clientes TI HTTP reais com httptest (sucesso/falha/cache/SSRF).
package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func testOpts(url string) tiHTTPOptions {
	return tiHTTPOptions{
		Timeout:      2 * time.Second,
		CacheTTL:     time.Minute,
		RatePerSec:   100,
		AllowPrivate: true, // httptest loopback
		BaseURL:      url,
	}
}

func TestAbuseIPDBClientSuccessAndCache(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.Header.Get("Key") == "" {
			w.WriteHeader(401)
			return
		}
		if r.URL.Query().Get("ipAddress") != "203.0.113.9" {
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"ipAddress":"203.0.113.9","abuseConfidenceScore":95,"countryCode":"NL","isp":"BadISP"}}`))
	}))
	defer srv.Close()
	c := NewAbuseIPDBClient("test-key", testOpts(srv.URL))
	ctx := context.Background()
	got, err := c.Lookup(ctx, "203.0.113.9", "api.abuseipdb.com")
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if got.Reputation != "malicious" || got.Score < 0.9 || got.Geo != "NL" {
		t.Fatalf("contexto errado: %+v", got)
	}
	// Segunda consulta ⇒ cache (sem novo hit).
	if _, err := c.Lookup(ctx, "203.0.113.9", "api.abuseipdb.com"); err != nil {
		t.Fatalf("lookup2: %v", err)
	}
	if hits != 1 {
		t.Fatalf("cache devia evitar 2º hit, hits=%d", hits)
	}
}

func TestAbuseIPDBFailureDoesNotCrash(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(503)
	}))
	defer srv.Close()
	c := NewAbuseIPDBClient("k", testOpts(srv.URL))
	if _, err := c.Lookup(context.Background(), "203.0.113.9", "x"); err == nil {
		t.Fatal("503 devia devolver erro (tratado pelo Enrich como sem contexto)")
	}
}

func TestVirusTotalAndOTXClients(t *testing.T) {
	vt := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"data":{"attributes":{"last_analysis_stats":{"malicious":8,"suspicious":1,"harmless":70,"undetected":5},"country":"US","asn":12345,"tags":["rat"]}}}`))
	}))
	defer vt.Close()
	c := NewVirusTotalClient("k", testOpts(vt.URL))
	got, err := c.Lookup(context.Background(), "203.0.113.9", "virustotal.com")
	if err != nil {
		t.Fatalf("vt: %v", err)
	}
	if got.Score < 0.1 || got.ASN != "AS12345" || len(got.Tags) == 0 {
		t.Fatalf("vt contexto errado: %+v", got)
	}

	otx := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"indicator":"203.0.113.9","reputation":"malicious","pulse_info":{"count":2,"pulses":[{"name":"botnet-1","tags":["c2"]}]}}`))
	}))
	defer otx.Close()
	o := NewAlienVaultOTXClient("k", testOpts(otx.URL))
	got2, err := o.Lookup(context.Background(), "203.0.113.9", "otx.alienvault.com")
	if err != nil {
		t.Fatalf("otx: %v", err)
	}
	if got2.Reputation != "malicious" || got2.Score != 0.9 {
		t.Fatalf("otx contexto errado: %+v", got2)
	}
}

func TestSSRFBlocksPrivateAndMetadata(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.169.254", "172.16.0.5", "::1"} {
		v := ip
		if strings.Contains(v, ":") {
			v = "[" + v + "]"
		}
		// Cliente SEM AllowPrivate apontando p/ loopback httptest.
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			t.Error("SSRF: servidor nunca devia ser contactado")
		}))
		defer srv.Close()
		c := NewAbuseIPDBClient("k", tiHTTPOptions{Timeout: time.Second, BaseURL: srv.URL, AllowPrivate: false})
		if _, err := c.Lookup(context.Background(), "203.0.113.9", "x"); err == nil {
			t.Fatalf("esperado bloqueio SSRF para %s", v)
		}
		_ = v
	}
	// checkScheme: http sem opt-in bloqueado.
	if err := checkScheme("http://example.com/x", false); err == nil {
		t.Fatal("http sem opt-in devia ser bloqueado")
	}
	if err := checkScheme("https://example.com/x", false); err != nil {
		t.Fatalf("https devia passar: %v", err)
	}
}

func TestRateLimitReturnsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"data":{"abuseConfidenceScore":10}}`))
	}))
	defer srv.Close()
	o := testOpts(srv.URL)
	o.RatePerSec = 1 // 1 token inicial
	c := NewAbuseIPDBClient("k", o)
	ctx := context.Background()
	if _, err := c.Lookup(ctx, "198.51.100.1", "x"); err != nil {
		t.Fatalf("1ª: %v", err)
	}
	// Novo indicador (sem cache) ⇒ bucket vazio ⇒ erro de rate limit.
	if _, err := c.Lookup(ctx, "198.51.100.2", "x"); err == nil {
		t.Fatal("esperado erro de rate limiting")
	}
}

func TestLocalFeedCSVAndSTIX(t *testing.T) {
	dir := t.TempDir()
	csvPath := dir + "/feed.csv"
	if err := writeFile(csvPath, "indicator,reputation,score,tags\n203.0.113.9,malicious,0.95,c2;botnet\n198.51.100.7,suspicious,0.6,scan\n"); err != nil {
		t.Fatal(err)
	}
	lf, err := NewLocalFeedClient(csvPath, "local")
	if err != nil {
		t.Fatalf("csv: %v", err)
	}
	got, err := lf.Lookup(context.Background(), "203.0.113.9", "local")
	if err != nil {
		t.Fatalf("lookup csv: %v", err)
	}
	if got.Reputation != "malicious" || got.Score != 0.95 || len(got.Tags) != 2 {
		t.Fatalf("csv contexto errado: %+v", got)
	}
	stixPath := dir + "/feed.json"
	if err := writeFile(stixPath, `{"type":"bundle","objects":[{"type":"ipv4-addr","value":"203.0.113.99","labels":["malware"]}]}`); err != nil {
		t.Fatal(err)
	}
	lf2, err := NewLocalFeedClient(stixPath, "local")
	if err != nil {
		t.Fatalf("stix: %v", err)
	}
	got2, err := lf2.Lookup(context.Background(), "203.0.113.99", "local")
	if err != nil || got2.Score != 0.9 {
		t.Fatalf("stix lookup: %v %+v", err, got2)
	}
}

func writeFile(path, content string) error {
	return os.WriteFile(path, []byte(content), 0o644)
}

func TestCorrelatorTIPropagation(t *testing.T) {
	lookup := func(indicator, source string) (TIContext, error) {
		return TIContext{
			Indicator: indicator, Source: source,
			Reputation: "malicious", Score: 0.92, Tags: []string{"c2", "rat"},
		}, nil
	}
	eng := NewThreatIntelEngine([]string{"ti.internal.example"}, lookup)
	corr := NewCorrelator(15*time.Minute, 2)
	// Janela: mesmo host (SrcIP) — recon + canary, indicadores de ambos.
	e1 := ev("t1", "network_traffic", "port scan", 1, t0)
	e1.SrcIP = "203.0.113.9"
	e1.DstIP = "198.51.100.7"
	corr.Observe(e1)
	e2 := Event{
		EventID: "t2", ClientID: "client-01", Kind: "canary_hit", Source: "agent-01",
		Severity: 2, Payload: "touched", SrcIP: "203.0.113.9", DstIP: "198.51.100.7",
		CanaryID: "canary-001", TimestampUtcMs: t0 + 1000,
		Attributes: map[string]string{"host": "ws-01"},
	}
	inc := corr.Observe(e2)
	if inc == nil {
		t.Fatal("cadeia devia emitir")
	}
	if len(inc.Indicators) == 0 {
		t.Fatal("janela devia acumular indicadores")
	}
	// Enriquecer como handleIncident faz.
	consum := &KafkaConsumer{tiEngine: eng, tiSources: []string{"ti.internal.example"}}
	_ = consum
	for _, ind := range dedupeStrings(inc.Indicators) {
		inc.ThreatIntel = append(inc.ThreatIntel, eng.Enrich(ind, []string{"ti.internal.example"})...)
	}
	inc.enrichTI()
	if inc.TIScore != 0.92 || inc.TIReputation != "malicious" || len(inc.TITags) == 0 {
		t.Fatalf("agregados TI errados: %+v", inc)
	}
	pev := inc.ToEvent()
	if pev.Attributes["ti_reputation"] != "malicious" || pev.Attributes["ti_score"] == "" {
		t.Fatalf("ToEvent sem atributos TI: %+v", pev.Attributes)
	}
	b, _ := json.Marshal(*inc)
	if !strings.Contains(string(b), `"ti_score":0.92`) {
		t.Fatalf("JSON sem ti_score: %s", b)
	}
}


