package auth

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

var (
	ErrOIDCMissing      = errors.New("auth: OIDC/JWKS nao configurado (fail-closed)")
	ErrUnknownKey       = errors.New("auth: kid desconhecido no JWKS")
	ErrBadSignatureOIDC = errors.New("auth: assinatura OIDC invalida")
	ErrWrongIssuer      = errors.New("auth: issuer invalido")
	ErrWrongAudience    = errors.New("auth: audience invalida")
)

// Verifier verifica JWTs assimétricos (RS256/PS256/EdDSA) via JWKS do IdP.
type Verifier struct {
	jwksURL  string
	issuer   string
	audience string
	client   *http.Client
	mu       sync.Mutex
	keys     map[string]crypto.PublicKey
	fetched  time.Time
	ttl      time.Duration
}

// NewVerifier cria um verificador JWKS. issuer/audience vazios são
// opcionais (se definidos, são exigidos). Sem URL => ErrOIDCMissing.
func NewVerifier(jwksURL, issuer, audience string) (*Verifier, error) {
	if strings.TrimSpace(jwksURL) == "" {
		return nil, ErrOIDCMissing
	}
	return &Verifier{
		jwksURL: jwksURL, issuer: strings.TrimSpace(issuer), audience: strings.TrimSpace(audience),
		client: &http.Client{Timeout: 10 * time.Second}, keys: map[string]crypto.PublicKey{},
		ttl: 10 * time.Minute,
	}, nil
}

// KeysForTest injeta chaves públicas (testes unitários sem servidor JWKS).
func (v *Verifier) KeysForTest(m map[string]crypto.PublicKey) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.keys = m
	v.fetched = time.Now()
}

type jwk struct {
	KID string `json:"kid"`
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
}

func b64decode(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

func (v *Verifier) refresh() error {
	req, err := http.NewRequest(http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return err
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return fmt.Errorf("auth: fetch JWKS: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("auth: JWKS HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	var doc struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return fmt.Errorf("auth: JWKS inválido: %w", err)
	}
	keys := map[string]crypto.PublicKey{}
	for _, k := range doc.Keys {
		pub, err := jwkToKey(k)
		if err != nil || k.KID == "" {
			continue
		}
		keys[k.KID] = pub
	}
	if len(keys) == 0 {
		return errors.New("auth: JWKS sem chaves utilizáveis")
	}
	v.mu.Lock()
	v.keys = keys
	v.fetched = time.Now()
	v.mu.Unlock()
	return nil
}

func jwkToKey(k jwk) (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		nb, err := b64decode(k.N)
		if err != nil {
			return nil, err
		}
		eb, err := b64decode(k.E)
		if err != nil {
			return nil, err
		}
		e := 0
		for _, b := range eb {
			e = e<<8 | int(b)
		}
		if e == 0 {
			return nil, errors.New("auth: RSA exponent 0")
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: e}, nil
	case "OKP":
		if k.Crv != "" && k.Crv != "Ed25519" {
			return nil, fmt.Errorf("auth: curva %q não suportada", k.Crv)
		}
		xb, err := b64decode(k.X)
		if err != nil {
			return nil, err
		}
		if len(xb) != ed25519.PublicKeySize {
			return nil, errors.New("auth: chave Ed25519 com tamanho inválido no JWKS")
		}
		return ed25519.PublicKey(xb), nil
	default:
		return nil, fmt.Errorf("auth: kty %q não suportado", k.Kty)
	}
}

func (v *Verifier) key(kid string) (crypto.PublicKey, error) {
	v.mu.Lock()
	stale := time.Since(v.fetched) > v.ttl || v.fetched.IsZero()
	k, ok := v.keys[kid]
	hasKeys := len(v.keys) > 0
	v.mu.Unlock()
	if ok && !stale {
		return k, nil
	}
	// Só faz fetch se não há chaves utilizáveis; com chaves já carregadas um
	// kid desconhecido é rejeitado sem rede (evita DoS/refresh storms e
	// mantém testes herméticos). Chaves stale são refrescadas uma vez.
	if !hasKeys || stale {
		if err := v.refresh(); err != nil {
			if ok {
				return k, nil // chave ainda válida em cache
			}
			return nil, err
		}
		v.mu.Lock()
		k, ok = v.keys[kid]
		v.mu.Unlock()
		if ok {
			return k, nil
		}
		if hasKeys {
			return nil, ErrUnknownKey
		}
		return nil, ErrUnknownKey
	}
	return nil, ErrUnknownKey
}

func verifyRSA(pub *rsa.PublicKey, alg, signingInput string, sig []byte) error {
	switch alg {
	case "RS256":
		h := sha256.Sum256([]byte(signingInput))
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], sig)
	case "PS256":
		h := sha256.Sum256([]byte(signingInput))
		return rsa.VerifyPSS(pub, crypto.SHA256, h[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto, Hash: crypto.SHA256})
	default:
		return ErrWrongAlgorithm
	}
}

// Verify valida assinatura, alg (RS256/PS256/EdDSA conforme kid), iss/aud/exp.
func (v *Verifier) Verify(token string) (Identity, error) {
	if v == nil {
		return Identity{}, ErrOIDCMissing
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Identity{}, ErrInvalidToken
	}
	headerRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Identity{}, ErrInvalidToken
	}
	var hdr struct {
		Alg string `json:"alg"`
		KID string `json:"kid"`
	}
	if json.Unmarshal(headerRaw, &hdr) != nil || hdr.KID == "" {
		return Identity{}, ErrInvalidToken
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Identity{}, ErrInvalidToken
	}
	pub, err := v.key(hdr.KID)
	if err != nil {
		return Identity{}, err
	}
	signingInput := parts[0] + "." + parts[1]
	switch key := pub.(type) {
	case *rsa.PublicKey:
		if hdr.Alg != "RS256" && hdr.Alg != "PS256" {
			return Identity{}, ErrWrongAlgorithm
		}
		if verifyRSA(key, hdr.Alg, signingInput, sig) != nil {
			return Identity{}, ErrBadSignatureOIDC
		}
	case ed25519.PublicKey:
		if hdr.Alg != "EdDSA" {
			return Identity{}, ErrWrongAlgorithm
		}
		if !ed25519.Verify(key, []byte(signingInput), sig) {
			return Identity{}, ErrBadSignatureOIDC
		}
	default:
		return Identity{}, ErrInvalidToken
	}
	payloadRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Identity{}, ErrInvalidToken
	}
	var claims oidcClaims
	if json.Unmarshal(payloadRaw, &claims) != nil {
		return Identity{}, ErrInvalidToken
	}
	now := time.Now().Unix()
	if claims.ExpiresAt > 0 && now > claims.ExpiresAt {
		return Identity{}, ErrExpiredToken
	}
	if v.issuer != "" && claims.Issuer != v.issuer {
		return Identity{}, ErrWrongIssuer
	}
	if v.audience != "" && !claims.Aud.contains(v.audience) {
		return Identity{}, ErrWrongAudience
	}
	role := Role(claims.Role)
	if strings.TrimSpace(claims.Subject) == "" || strings.TrimSpace(claims.ClientID) == "" || !role.Valid() {
		return Identity{}, ErrMissingIdentity
	}
	mfa := claims.MFA || claims.AMRContainsMFA()
	return Identity{Subject: claims.Subject, ClientID: strings.TrimSpace(claims.ClientID), Role: role, MFA: mfa}, nil
}

type audList []string

func (a *audList) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		*a = []string{s}
		return nil
	}
	return json.Unmarshal(b, (*[]string)(a))
}
func (a audList) contains(want string) bool {
	for _, s := range a {
		if s == want {
			return true
		}
	}
	return false
}

type oidcClaims struct {
	Subject   string   `json:"sub"`
	ClientID  string   `json:"client_id"`
	Role      string   `json:"role"`
	MFA       bool     `json:"mfa"`
	AMR       []string `json:"amr"`
	ExpiresAt int64    `json:"exp"`
	Issuer    string   `json:"iss"`
	Aud       audList  `json:"aud"`
}

func (c oidcClaims) AMRContainsMFA() bool {
	for _, s := range c.AMR {
		if s == "mfa" || s == "otp" || s == "hwk" || s == "fpt" {
			return true
		}
	}
	return false
}

