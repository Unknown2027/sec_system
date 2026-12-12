package integrations

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)


// IsBlockedIP: loopback, privado, link-local, multicast, unspecified e
// metadata cloud (169.254.169.254 já cai em link-local; explícito p/ clarity).
func IsBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip.Equal(net.ParseIP("169.254.169.254")) || ip.Equal(net.ParseIP("fd00:ec2::254")) {
		return true
	}
	// CGNAT 100.64.0.0/10 e documentation TEST-NET não são rotáveis p/ SIEM
	// públicos; bloquear também (defesa em profundidade).
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 100 && (v4[1]&0xC0) == 0x40 {
			return true
		}
		if v4[0] == 192 && v4[1] == 0 && v4[2] == 0 {
			return true
		}
		if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
			return true
		}
	}
	return false
}

// ValidateURLSyntax: HTTPS obrigatório, sem userinfo, host presente.
// allowHTTP só para testes com httptest (nunca em produção via handlers).
func ValidateURLSyntax(raw string, allowHTTP bool) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("url vazia")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("url inválida: %w", err)
	}
	if u.User != nil {
		return nil, fmt.Errorf("url com userinfo recusada (segredos não vão na URL)")
	}
	if metadataHosts[strings.ToLower(u.Hostname())] {
		return nil, fmt.Errorf("host metadata recusado")
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && allowHTTP:
	default:
		return nil, fmt.Errorf("scheme %q recusado (apenas https)", u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("url sem host")
	}
	// IP literal já bloqueado é recusado na sintaxe (sem DNS).
	// allowHTTP (só testes httptest) salta APENAS loopback — metadata/
	// link-local/privados continuam recusados sempre.
	if ip := net.ParseIP(u.Hostname()); ip != nil && IsBlockedIP(ip) && !(allowHTTP && ip.IsLoopback()) {
		return nil, fmt.Errorf("IP literal bloqueado (privado/metadata/loopback): %s", ip)
	}
	return u, nil
}

// SSRFOptions permite injetar resolver/dialer em testes.
type SSRFOptions struct {
	AllowHTTP    bool // só testes httptest
	LookupIP     func(ctx context.Context, host string) ([]net.IP, error)
	DialContext  func(ctx context.Context, network, addr string) (net.Conn, error)
	HTTPTimeout  time.Duration
	MaxRedirects int
}

func (o SSRFOptions) lookup(ctx context.Context, host string) ([]net.IP, error) {
	if o.LookupIP != nil {
		return o.LookupIP(ctx, host)
	}
	return net.DefaultResolver.LookupIP(ctx, "ip", host)
}

// SafeDialContext resolve e valida TODOS os IPs; só faz dial para IP público
// validado (anti DNS-rebinding/TOCTOU: o transporte usa este dialer).
func (o SSRFOptions) SafeDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		ips, err = o.lookup(ctx, host)
		if err != nil {
			return nil, err
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("host %q sem IPs", host)
	}
	for _, ip := range ips {
		if IsBlockedIP(ip) {
			return nil, fmt.Errorf("SSRF: IP bloqueado para host %q: %s", host, ip)
		}
	}
	dial := o.DialContext
	if dial == nil {
		d := &net.Dialer{Timeout: 5 * time.Second}
		dial = d.DialContext
	}
	// Dial apenas para o primeiro IP validado (todos foram validados acima).
	target := net.JoinHostPort(ips[0].String(), port)
	conn, err := dial(ctx, network, target)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// ValidateURLFull: sintaxe + resolução DNS e bloqueio de IPs (chamar antes
// de persistir e novamente no envio via dialer seguro).
func ValidateURLFull(ctx context.Context, raw string, opts SSRFOptions) error {
	u, err := ValidateURLSyntax(raw, opts.AllowHTTP)
	if err != nil {
		return err
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); ip != nil {
		return nil // literal público já validado
	}
	ips, err := opts.lookup(ctx, host)
	if err != nil {
		return fmt.Errorf("resolver %q: %w", host, err)
	}
	if len(ips) == 0 {
		return fmt.Errorf("host %q sem IPs", host)
	}
	for _, ip := range ips {
		if IsBlockedIP(ip) {
			return fmt.Errorf("SSRF: host %q resolve para IP bloqueado %s", host, ip)
		}
	}
	return nil
}

// metadataHosts bloqueados por nome (defesa além do IP).
var metadataHosts = map[string]bool{
	"metadata.google.internal": true, "metadata": true, "instance-data": true,
}
