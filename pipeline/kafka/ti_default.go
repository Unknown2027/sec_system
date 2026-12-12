// ti_default — lookup TI por defeito (Prompt 7): roteia por host da
// allowlist para o provedor correspondente, com cache/rate-limit/SSRF.
package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"
)

// tiProvider é a interface comum dos clientes TI (Lookup por indicador).
type tiProvider interface {
	Lookup(ctx context.Context, indicator, source string) (TIContext, error)
}

// DefaultTILookup constrói clientes por env e devolve um TILookup que
// despacha por host (case-insensitive). Hosts desconhecidos ⇒ erro
// (tratado como sem contexto pelo Enrich; allowlist já filtrou antes).
//
// Env: FCF_ABUSEIPDB_KEY, FCF_OTX_KEY, FCF_VT_KEY, FCF_MISP_KEY,
// FCF_TI_LOCAL_FEED (path CSV/STIX), FCF_TI_REDIS_ADDR (cachepartilhada),
// FCF_TI_TIMEOUT_SECS, FCF_TI_ALLOW_HTTP_PLAIN=1 (testes/dev).
func DefaultTILookup() TILookup {
	timeout := time.Duration(IntEnv("FCF_TI_TIMEOUT_SECS", 5)) * time.Second
	var cache tiCache = newMemoryTICache(0)
	if addr := strings.TrimSpace(os.Getenv("FCF_TI_REDIS_ADDR")); addr != "" {
		cache = &redisTICache{addr: addr}
	}
	opts := tiHTTPOptions{Timeout: timeout, Cache: cache, CacheTTL: 10 * time.Minute}
	providers := map[string]tiProvider{}
	if k := os.Getenv("FCF_ABUSEIPDB_KEY"); k != "" {
		providers["api.abuseipdb.com"] = NewAbuseIPDBClient(k, opts)
		providers["abuseipdb"] = providers["api.abuseipdb.com"]
	}
	if k := os.Getenv("FCF_OTX_KEY"); k != "" {
		providers["otx.alienvault.com"] = NewAlienVaultOTXClient(k, opts)
		providers["otx.alienvault"] = providers["otx.alienvault.com"]
	}
	if k := os.Getenv("FCF_VT_KEY"); k != "" {
		providers["www.virustotal.com"] = NewVirusTotalClient(k, opts)
		providers["virustotal.com"] = providers["www.virustotal.com"]
	}
	if k := os.Getenv("FCF_MISP_KEY"); k != "" {
		host := tiMISPHost()
		providers[host] = NewMISPClient(k, opts)
		providers["misp"] = providers[host]
	}
	if path := strings.TrimSpace(os.Getenv("FCF_TI_LOCAL_FEED")); path != "" {
		if lf, err := NewLocalFeedClient(path, "local"); err == nil {
			providers["local"] = lf
		}
	}
	return func(indicator, source string) (TIContext, error) {
		host := strings.ToLower(strings.TrimSpace(source))
		p, ok := providers[host]
		if !ok {
			return TIContext{}, fmt.Errorf("ti: sem provedor configurado para %q", source)
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		return p.Lookup(ctx, indicator, source)
	}
}

func tiMISPHost() string {
	if v := strings.TrimSpace(os.Getenv("FCF_MISP_HOST")); v != "" {
		return strings.ToLower(v)
	}
	return "misp.example.com"
}
