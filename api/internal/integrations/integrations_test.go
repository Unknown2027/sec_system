package integrations

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testEvent() Event {
	return Event{Type: "incident.created", ClientID: "tenant-a", Severity: 2,
		Title: "Ransomware burst", Detail: "140 files", IncidentID: "inc-1",
		OccurredAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Fields:     map[string]any{"host": "dc01", "source_ip": "203.0.113.9"}}
}

func TestHMACSignVerify(t *testing.T) {
	sec := []byte("segredo-teste")
	payload := []byte(`{"hello":"world"}`)
	sig := SignHMAC(sec, payload)
	if !VerifyHMAC(sec, payload, sig) {
		t.Fatal("assinatura válida recusada")
	}
	if VerifyHMAC(sec, []byte(`{"hello":"evil"}`), sig) {
		t.Fatal("payload adulterado aceite")
	}
	if VerifyHMAC([]byte("outro"), payload, sig) {
		t.Fatal("segredo errado aceite")
	}
}

func TestFormats(t *testing.T) {
	ev := testEvent()
	s := FormatSyslogRFC5424(ev, "fcf-host", "fcf-siem")
	if !strings.HasPrefix(s, "<") || !strings.Contains(s, "incident.created") {
		t.Fatalf("syslog inválido: %s", s)
	}
	cef := FormatCEF(ev, "", "", "")
	if !strings.HasPrefix(cef, "CEF:0|FCF|") || !strings.Contains(cef, "host=dc01") {
		t.Fatalf("CEF inválido: %s", cef)
	}
	leef := FormatLEEF(ev, "", "", "")
	if !strings.HasPrefix(leef, "LEEF:2.0|FCF|") || !strings.Contains(leef, "incidentId=inc-1") {
		t.Fatalf("LEEF inválido: %s", leef)
	}
}

func TestSSRFBlocks(t *testing.T) {
	bad := []string{"http://example.com/hook", "https://169.254.169.254/latest",
		"https://10.0.0.5/hook", "https://[::1]/hook", "https://metadata.google.internal/"}
	for _, u := range bad {
		if _, err := ValidateURLSyntax(u, false); err == nil {
			t.Fatalf("URL %q devia ser recusada", u)
		}
	}
	if _, err := ValidateURLSyntax("https://8.8.8.8/hook", false); err != nil {
		t.Fatalf("IP público recusado: %v", err)
	}
	// Host que resolve para IP privado (DNS rebinding simulado).
	ctx := context.Background()
	opts := SSRFOptions{LookupIP: func(_ context.Context, _ string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("192.168.1.1")}, nil
	}}
	if err := ValidateURLFull(ctx, "https://evil.example.com/hook", opts); err == nil {
		t.Fatal("host privado devia ser recusado")
	}
}

func TestWebhookHMACMockServer(t *testing.T) {
	secret := "segredo-webhook"
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	enc, err := EncryptSecret(key, secret)
	if err != nil {
		t.Fatal(err)
	}
	var gotSig, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("X-FCF-Signature")
		b := make([]byte, 4096)
		n, _ := r.Body.Read(b)
		gotBody = string(b[:n])
		w.WriteHeader(200)
	}))
	defer srv.Close()
	// httptest é 127.0.0.1: AllowHTTP + resolver/dialer de teste contornam SSRF.
	d := &Dispatcher{SecretKey: key, Opts: SSRFOptions{AllowHTTP: true,
		LookupIP: func(_ context.Context, _ string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		}}}
	// Em testes, ignora bloqueio de loopback via HTTP client direto.
	d.HTTP = srv.Client()
	c := Connector{ID: "wh-1", ClientID: "tenant-a", Name: "XSOAR", Kind: KindWebhook,
		Enabled: true, URL: srv.URL, SecretEnc: enc}
	res := d.Deliver(context.Background(), c, testEvent())
	if res.Err != nil || res.HTTPStatus != 200 {
		t.Fatalf("entrega: %+v err=%v", res, res.Err)
	}
	sig := strings.TrimPrefix(gotSig, "sha256=")
	if !VerifyHMAC([]byte(secret), []byte(gotBody), sig) {
		t.Fatalf("HMAC inválido no mock: sig=%q body=%s", gotSig, gotBody)
	}
	var decoded Event
	if err := json.Unmarshal([]byte(gotBody), &decoded); err != nil || decoded.IncidentID != "inc-1" {
		t.Fatalf("payload inválido: %v", err)
	}
}

