package integrations

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

// Segredos em repouso: AES-256-GCM com chave FCF_INTEGRATIONS_KEY (hex 32B
// ou passphrase -> SHA256). Sem chave configurada, EncryptSecret gera chave
// efémera de processo apenas quando WithEphemeralKey (testes/dev); em
// produção o handler exige a env e falha fechado.
const secretEnv = "FCF_INTEGRATIONS_KEY"

func keyFromEnv() ([]byte, error) {
	raw := strings.TrimSpace(os.Getenv(secretEnv))
	if raw == "" {
		return nil, fmt.Errorf("%s não configurado (fail-closed)", secretEnv)
	}
	if b, err := hex.DecodeString(raw); err == nil && len(b) == 32 {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(raw); err == nil && len(b) == 32 {
		return b, nil
	}
	sum := sha256.Sum256([]byte(raw))
	return sum[:], nil
}

// EncryptSecret cifra plaintext (base64(nonce||ct)). key=nil usa a env.
func EncryptSecret(key []byte, plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	k := key
	if k == nil {
		var err error
		k, err = keyFromEnv()
		if err != nil {
			return "", err
		}
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(ct), nil
}

// DecryptSecret descifra valor produzido por EncryptSecret.
func DecryptSecret(key []byte, enc string) (string, error) {
	if enc == "" {
		return "", nil
	}
	k := key
	if k == nil {
		var err error
		k, err = keyFromEnv()
		if err != nil {
			return "", err
		}
	}
	raw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return "", fmt.Errorf("segredo cifrado inválido: %w", err)
	}
	block, err := aes.NewCipher(k)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", fmt.Errorf("segredo cifrado demasiado curto")
	}
	pt, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	if err != nil {
		return "", fmt.Errorf("descifrar segredo: %w", err)
	}
	return string(pt), nil
}

// MaskURL esconde userinfo/query sensível para respostas/logs.
func MaskURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if i := strings.Index(raw, "?"); i >= 0 {
		return raw[:i] + "?***"
	}
	if i := strings.Index(raw, "@"); i >= 0 {
		if j := strings.Index(raw, "://"); j >= 0 && i > j {
			return raw[:j+3] + "***@" + raw[i+1:]
		}
	}
	return raw
}

