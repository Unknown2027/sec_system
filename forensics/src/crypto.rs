//! Etapa 2 + Prompt 9 — Primitivas criptográficas: SHA-256/512, envelope
//! encryption (BYOK/KMS por cliente) e assinatura Ed25519 do ledger.
//!
//! Envelope: DEK aleatória cifra o blob (ChaCha20-Poly1305); a DEK é embrulhada
//! pela **KEK do tenant** através de `KeyProvider`:
//!  - `EnvKeyProvider` (dev): KEK 32B em env `FCF_FORENSICS_BYOK_<CLIENT_ID>`
//!    (ou `FCF_FORENSICS_BYOK_KEY` single-tenant) — wrap local como antes.
//!  - `VaultTransitKeyProvider`: Vault Transit `encrypt`/`decrypt` (KEK no Vault;
//!    a app só vê ciphertext do embrulho + key_id). Token só de env/file.
//!  - `AwsKmsKeyProvider`: KMS `GenerateDataKey`/`Decrypt` (SigV4 manual em
//!    `enterprise`); credenciais só de env (`AWS_ACCESS_KEY_ID` …).
//! **INV-F4:** com provedor externo a KEK nunca reside na aplicação nem em
//! ficheiros de configuração — só o DEK embrulhado trafega/transita.
//! Sem chave/credenciais o serviço recusa cifrar/descifrar (fail-closed).

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use hmac::Hmac;
use rand::RngCore;
use sha2::{Digest, Sha256, Sha512};
use std::collections::BTreeMap;

pub type HmacSha256 = Hmac<Sha256>;

/// SHA-256 hex (minúsculas) de `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// SHA-512 hex (minúsculas) de `data`.
pub fn sha512_hex(data: &[u8]) -> String {
    hex::encode(Sha512::digest(data))
}

/// HMAC-SHA256 hex com `key` (mesma convenção do Core: `hmac256:<hex>`).
pub fn hmac256_hex(key: &[u8], msg: &[u8]) -> String {
    use hmac::Mac as _;
    let mut mac = <HmacSha256 as hmac::Mac>::new_from_slice(key).expect("HMAC aceita qualquer chave");
    mac.update(msg);
    hex::encode(mac.finalize().into_bytes())
}

const NONCE_LEN: usize = 12; // ChaCha20-Poly1305 (96-bit)

fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut buf);
    buf
}

/// Resultado da cifra em repouso de um blob.
#[derive(Clone, Debug)]
pub struct SealedBlob {
    /// Ciphertext + tag AEAD (nonce separado).
    pub ciphertext: Vec<u8>,
    /// Nonce aleatório (12 bytes, base64).
    pub nonce_b64: String,
    /// DEK embrulhada com a KEK do cliente (hex) — para descifra posterior.
    pub wrapped_dek_hex: String,
    /// `key_id` da KEK usada (BYOK).
    pub key_id: String,
}

/// Interface real de provedor de chaves (Prompt 9): a KEK vive **no provedor**
/// externo (Vault/KMS) ou, só em dev, em memória a partir de env. O emissor
/// nunca conhece a KEK — recebe/devolve apenas DEK embrulhada opaca.
pub trait KeyProvider: Send + Sync {
    /// Embrulha `dek` pela KEK do tenant ⇒ (embrulho_hex|"vault:v1:…", key_id).
    fn wrap_dek(&self, client_id: &str, dek: &[u8]) -> anyhow::Result<(String, String)>;
    /// Desembrulha `wrapped` (formato devisto por `wrap_dek`) ⇒ DEK.
    fn unwrap_dek(&self, client_id: &str, wrapped: &str) -> anyhow::Result<Vec<u8>>;
    /// `key_id` público da KEK do tenant (sem segredo).
    fn key_id_for(&self, client_id: &str) -> Option<String>;
    /// Há chave configurada para o tenant? (gate fail-closed INV-F4 — barato, sem rede).
    fn has_key(&self, client_id: &str) -> bool {
        self.key_id_for(client_id).is_some()
    }
    /// Nome do provedor p/ auditoria (`env` | `vault-transit` | `aws-kms`).
    fn provider_name(&self) -> &'static str;
}

/// Provider dev (Env): KEKs 32B em memória lidas de env — **apenas desenvolvimento**.
pub struct EnvKeyProvider {
    keys: BTreeMap<String, (String, [u8; 32])>, // client_id -> (key_id, kek)
}

/// Compat histórica: `KeyProvider` era o struct dev — agora é a trait.
impl EnvKeyProvider {
    /// Constrói a partir do ambiente. `default_client` pode registar a sua
    /// chave em `FCF_FORENSICS_BYOK_KEY` (hex) quando não há sufixo por tenant.
    pub fn from_env() -> Self {
        let mut keys = BTreeMap::new();
        if let Ok(v) = std::env::var("FCF_FORENSICS_BYOK_KEY") {
            if let Ok(bytes) = hex::decode(v.trim()) {
                if bytes.len() == 32 {
                    let mut kek = [0u8; 32];
                    kek.copy_from_slice(&bytes);
                    keys.insert("*".to_string(), ("env:FCF_FORENSICS_BYOK_KEY".into(), kek));
                }
            }
        }
        // Chaves nomeadas: FCF_FORENSICS_BYOK_<CLIENT_ID> (qualquer sufixo em env).
        for (name, value) in std::env::vars() {
            if let Some(client) = name.strip_prefix("FCF_FORENSICS_BYOK_") {
                if client == "KEY" {
                    continue;
                }
                if let Ok(bytes) = hex::decode(value.trim()) {
                    if bytes.len() == 32 {
                        let mut kek = [0u8; 32];
                        kek.copy_from_slice(&bytes);
                        keys.insert(client.to_lowercase(), ("env:".to_string() + &name, kek));
                    }
                }
            }
        }
        Self { keys }
    }

    /// Provider explícito (testes / injeção).
    pub fn from_map(map: BTreeMap<String, ([u8; 32], String)>) -> Self {
        let keys = map
            .into_iter()
            .map(|(c, (k, id))| (c.to_lowercase(), (id, k)))
            .collect();
        Self { keys }
    }

    /// KEK do cliente (`key_id`, chave). Fallback `"*"` para dev single-tenant.
    pub fn kek_for(&self, client_id: &str) -> Option<(String, [u8; 32])> {
        self.keys
            .get(&client_id.to_lowercase())
            .cloned()
            .or_else(|| self.keys.get("*").cloned())
    }

    pub fn has_key(&self, client_id: &str) -> bool {
        self.kek_for(client_id).is_some()
    }
}

impl KeyProvider for EnvKeyProvider {
    fn wrap_dek(&self, client_id: &str, dek: &[u8]) -> anyhow::Result<(String, String)> {
        let (key_id, kek) = self
            .kek_for(client_id)
            .ok_or_else(|| anyhow::anyhow!("sem chave BYOK para o tenant '{client_id}' (fail-closed)"))?;
        let wrap_nonce = random_bytes(NONCE_LEN);
        let wrap_cipher = ChaCha20Poly1305::new(Key::from_slice(&kek));
        let wrapped = wrap_cipher
            .encrypt(Nonce::from_slice(&wrap_nonce), Payload { msg: dek, aad: b"fcf-forensics:dek-wrap" })
            .map_err(|e| anyhow::anyhow!("wrap da DEK falhou: {e}"))?;
        let mut out = wrap_nonce;
        out.extend_from_slice(&wrapped);
        Ok((hex::encode(out), key_id))
    }

    fn unwrap_dek(&self, client_id: &str, wrapped: &str) -> anyhow::Result<Vec<u8>> {
        let (_key_id, kek) = self
            .kek_for(client_id)
            .ok_or_else(|| anyhow::anyhow!("sem chave BYOK para o tenant '{client_id}'"))?;
        let raw = hex::decode(wrapped)?;
        if raw.len() < NONCE_LEN + 16 {
            anyhow::bail!("DEK embrulhada corrompida");
        }
        let (wrap_nonce, wrap_ct) = raw.split_at(NONCE_LEN);
        let wrap_cipher = ChaCha20Poly1305::new(Key::from_slice(&kek));
        wrap_cipher
            .decrypt(Nonce::from_slice(wrap_nonce), Payload { msg: wrap_ct, aad: b"fcf-forensics:dek-wrap" })
            .map_err(|e| anyhow::anyhow!("unwrap da DEK falhou (chave/AAD errado?): {e}"))
    }

    fn key_id_for(&self, client_id: &str) -> Option<String> {
        self.kek_for(client_id).map(|(id, _)| id)
    }

    fn provider_name(&self) -> &'static str {
        "env"
    }
}

/// HashiCorp Vault Transit: KEK gerada/mantida no Vault (transit engine);
/// a app recebe/devolve apenas `"vault:v1:<base64>"` + `key_id` público.
/// Token: env `FCF_VAULT_TOKEN` ou ficheiro `FCF_VAULT_TOKEN_FILE` (nunca config-repo).
pub struct VaultTransitKeyProvider {
    addr: String,
    transit_key: String,
    token: String,
    key_id: String,
}

impl VaultTransitKeyProvider {
    pub fn new(addr: String, transit_key: String, token: String) -> Self {
        let key_id = format!("vault:{}/transit/keys/{}", addr.trim_end_matches('/'), transit_key);
        Self { addr: addr.trim_end_matches('/').to_string(), transit_key, token, key_id }
    }

    /// Lê configuração de env: `FCF_VAULT_ADDR`, `FCF_VAULT_TRANSIT_KEY` (ou
    /// `FCF_FORENSICS_VAULT_KEY`), token de `FCF_VAULT_TOKEN[_FILE]`.
    pub fn from_env() -> anyhow::Result<Self> {
        let addr = std::env::var("FCF_VAULT_ADDR")
            .map_err(|_| anyhow::anyhow!("FCF_VAULT_ADDR não definido"))?;
        let transit_key = std::env::var("FCF_VAULT_TRANSIT_KEY")
            .or_else(|_| std::env::var("FCF_FORENSICS_VAULT_KEY"))
            .map_err(|_| anyhow::anyhow!("FCF_VAULT_TRANSIT_KEY não definido"))?;
        let token = match std::env::var("FCF_VAULT_TOKEN") {
            Ok(t) if !t.trim().is_empty() => t.trim().to_string(),
            _ => {
                let file = std::env::var("FCF_VAULT_TOKEN_FILE")
                    .map_err(|_| anyhow::anyhow!("FCF_VAULT_TOKEN/FCF_VAULT_TOKEN_FILE não definido"))?;
                std::fs::read_to_string(&file)?.trim().to_string()
            }
        };
        Ok(Self::new(addr, transit_key, token))
    }

    fn call(&self, op: &str, plaintext_b64: &str) -> anyhow::Result<String> {
        let url = format!("{}/v1/transit/{op}/{}", self.addr, self.transit_key);
        // Transit: encrypt recebe `plaintext`, decrypt recebe `ciphertext`.
        let in_field = if op == "encrypt" { "plaintext" } else { "ciphertext" };
        let body = serde_json::json!({ in_field: plaintext_b64 }).to_string();
        let headers = vec![
            ("X-Vault-Token".to_string(), self.token.clone()),
            ("Content-Type".to_string(), "application/json".into()),
        ];
        let (status, resp) = crate::enterprise::request_json("POST", &url, &headers, Some(body.as_bytes()))?;
        crate::enterprise::expect_2xx(status, &format!("Vault Transit {op}"), &resp)?;
        let v: serde_json::Value = serde_json::from_slice(&resp)
            .map_err(|e| anyhow::anyhow!("resposta Vault Transit inválida: {e}"))?;
        let field = if op == "encrypt" { "ciphertext" } else { "plaintext" };
        v["data"][field]
            .as_str()
            .map(|s| s.to_string())
            .ok_or_else(|| anyhow::anyhow!("Vault Transit {op}: campo data.{field} ausente"))
    }
}

impl KeyProvider for VaultTransitKeyProvider {
    fn wrap_dek(&self, _client_id: &str, dek: &[u8]) -> anyhow::Result<(String, String)> {
        let ct = self.call("encrypt", &B64.encode(dek))?;
        Ok((ct, self.key_id.clone()))
    }

    fn unwrap_dek(&self, _client_id: &str, wrapped: &str) -> anyhow::Result<Vec<u8>> {
        if !wrapped.starts_with("vault:") {
            anyhow::bail!("embrulho Vault esperado (vault:v1:…), recebido outro formato");
        }
        let pt_b64 = self.call("decrypt", wrapped)?;
        B64.decode(pt_b64.trim())
            .map_err(|e| anyhow::anyhow!("plaintext Vault não é base64 válido: {e}"))
    }

    fn key_id_for(&self, _client_id: &str) -> Option<String> {
        Some(self.key_id.clone())
    }

    fn provider_name(&self) -> &'static str {
        "vault-transit"
    }
}

/// AWS KMS: `Encrypt`/`Decrypt` da DEK (SigV4 manual). Credenciais só de env
/// (`AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`, `AWS_REGION`); chave via
/// `FCF_KMS_KEY_ID` (ARN/id/alias). Endpoint sobrescrevível `FCF_KMS_ENDPOINT`.
pub struct AwsKmsKeyProvider {
    region: String,
    key_id: String,
    access_key: String,
    secret_key: String,
    session_token: Option<String>,
    endpoint: String,
}

impl AwsKmsKeyProvider {
    pub fn new(region: String, key_id: String, access_key: String, secret_key: String, session_token: Option<String>, endpoint: Option<String>) -> Self {
        let endpoint = endpoint.unwrap_or_else(|| format!("https://kms.{region}.amazonaws.com/"));
        Self { region, key_id, access_key, secret_key, session_token, endpoint }
    }

    pub fn from_env() -> anyhow::Result<Self> {
        let region = std::env::var("AWS_REGION")
            .or_else(|_| std::env::var("AWS_DEFAULT_REGION"))
            .unwrap_or_else(|_| "us-east-1".into());
        let key_id = std::env::var("FCF_KMS_KEY_ID")
            .or_else(|_| std::env::var("FCF_FORENSICS_KMS_KEY"))
            .map_err(|_| anyhow::anyhow!("FCF_KMS_KEY_ID não definido"))?;
        let access_key = std::env::var("AWS_ACCESS_KEY_ID")
            .map_err(|_| anyhow::anyhow!("AWS_ACCESS_KEY_ID não definido (credenciais só de env, INV-F4)"))?;
        let secret_key = std::env::var("AWS_SECRET_ACCESS_KEY")
            .map_err(|_| anyhow::anyhow!("AWS_SECRET_ACCESS_KEY não definido (credenciais só de env, INV-F4)"))?;
        let session_token = std::env::var("AWS_SESSION_TOKEN").ok().filter(|v| !v.is_empty());
        let endpoint = std::env::var("FCF_KMS_ENDPOINT").ok().filter(|v| !v.is_empty());
        Ok(Self::new(region, key_id, access_key, secret_key, session_token, endpoint))
    }

    fn call_kms(&self, target: &str, body_json: &str) -> anyhow::Result<serde_json::Value> {
        let headers = crate::enterprise::sigv4_headers(
            "POST", &self.endpoint, &self.region, "kms", &self.access_key, &self.secret_key,
            self.session_token.as_deref(), body_json.as_bytes(),
            &[
                ("Content-Type".to_string(), "application/x-amz-json-1.1".into()),
                ("X-Amz-Target".to_string(), format!("TrentService.{target}")),
            ],
        )?;
        let (status, resp) = crate::enterprise::request_json("POST", &self.endpoint, &headers, Some(body_json.as_bytes()))?;
        crate::enterprise::expect_2xx(status, &format!("AWS KMS {target}"), &resp)?;
        serde_json::from_slice(&resp).map_err(|e| anyhow::anyhow!("resposta KMS inválida: {e}"))
    }
}

impl KeyProvider for AwsKmsKeyProvider {
    fn wrap_dek(&self, client_id: &str, dek: &[u8]) -> anyhow::Result<(String, String)> {
        // KMS `Encrypt` da DEK gerada pela app (envelope, como os outros
        // provedores): o CiphertextBlob é o embrulho persistido (sem KEK
        // local) e o `Decrypt` posterior devolve exatamente esta DEK.
        // `GenerateDataKey` geraria uma DEK nova no KMS e descartaria o
        // plaintext — a app cifraria com uma DEK e o KMS embrulharia outra,
        // quebrando o round-trip. O EncryptionContext amarra o embrulho ao
        // tenant (KMS exige-o de volta no Decrypt).
        let body = serde_json::json!({
            "KeyId": self.key_id,
            "Plaintext": B64.encode(dek),
            "EncryptionContext": { "fcf-client": client_id },
        }).to_string();
        let v = self.call_kms("Encrypt", &body)?;
        let blob = v["CiphertextBlob"].as_str()
            .ok_or_else(|| anyhow::anyhow!("KMS Encrypt: CiphertextBlob ausente"))?;
        Ok((blob.to_string(), format!("kms:{}", self.key_id)))
    }

    fn unwrap_dek(&self, client_id: &str, wrapped: &str) -> anyhow::Result<Vec<u8>> {
        let body = serde_json::json!({
            "CiphertextBlob": wrapped,
            "EncryptionContext": { "fcf-client": client_id },
        }).to_string();
        let v = self.call_kms("Decrypt", &body)?;
        let pt = v["Plaintext"].as_str()
            .ok_or_else(|| anyhow::anyhow!("KMS Decrypt: Plaintext ausente"))?;
        B64.decode(pt).map_err(|e| anyhow::anyhow!("Plaintext KMS não é base64: {e}"))
    }

    fn key_id_for(&self, _client_id: &str) -> Option<String> {
        Some(format!("kms:{}", self.key_id))
    }

    fn provider_name(&self) -> &'static str {
        "aws-kms"
    }
}

/// Seleciona o provedor por `FCF_FORENSICS_KMS_PROVIDER`
/// (`env` defeito dev | `vault-transit` | `aws-kms`). Desconhecido ⇒ fail-closed.
pub fn key_provider_from_env() -> anyhow::Result<Box<dyn KeyProvider>> {
    match std::env::var("FCF_FORENSICS_KMS_PROVIDER").unwrap_or_else(|_| "env".into()).trim().to_lowercase().as_str() {
        "env" | "" => Ok(Box::new(EnvKeyProvider::from_env())),
        "vault" | "vault-transit" | "vault_transit" => Ok(Box::new(VaultTransitKeyProvider::from_env()?)),
        "aws-kms" | "kms" | "aws_kms" => Ok(Box::new(AwsKmsKeyProvider::from_env()?)),
        other => anyhow::bail!("FCF_FORENSICS_KMS_PROVIDER desconhecido: '{other}' (usar env|vault-transit|aws-kms)"),
    }
}

/// Cifra `plaintext` com envelope encryption para o tenant `client_id`.
/// `aad` vincula o ciphertext ao item (evidence_id/decision_id/tenant) —
/// adulterar o AAD ou o ciphertext falha a descifra (AEAD).
pub fn seal_blob(
    provider: &dyn KeyProvider,
    client_id: &str,
    plaintext: &[u8],
    aad: &[u8],
) -> anyhow::Result<SealedBlob> {
    let _ = provider
        .key_id_for(client_id)
        .ok_or_else(|| anyhow::anyhow!("sem chave BYOK para o tenant '{client_id}' (fail-closed)"))?;

    // DEK aleatória por artefacto (envelope). Com Vault/KMS externos a KEK
    // nunca entra na app: só o embrulho opaco volta (INV-F4).
    let dek = random_bytes(32);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&dek));
    let nonce = random_bytes(NONCE_LEN);
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad })
        .map_err(|e| anyhow::anyhow!("cifra do artefacto falhou: {e}"))?;

    let (wrapped_dek_hex, key_id) = provider.wrap_dek(client_id, &dek)?;
    Ok(SealedBlob {
        ciphertext,
        nonce_b64: B64.encode(&nonce),
        wrapped_dek_hex,
        key_id,
    })
}

/// Descifra um blob selado (uso pericial autorizado — regista acesso).
pub fn open_blob(
    provider: &dyn KeyProvider,
    client_id: &str,
    nonce_b64: &str,
    wrapped_dek_hex: &str,
    ciphertext: &[u8],
    aad: &[u8],
) -> anyhow::Result<Vec<u8>> {
    if provider.key_id_for(client_id).is_none() {
        anyhow::bail!("sem chave BYOK para o tenant '{client_id}'");
    }
    let dek = provider.unwrap_dek(client_id, wrapped_dek_hex)?;
    let nonce = B64.decode(nonce_b64)?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&dek));
    cipher
        .decrypt(Nonce::from_slice(&nonce), Payload { msg: ciphertext, aad })
        .map_err(|e| anyhow::anyhow!("descifra do artefacto falhou: {e}"))
}

/// Chave de assinatura do ledger (Ed25519).
/// Seed via `FCF_FORENSICS_ED25519_SEED` (hex 32 bytes). Sem seed ⇒ dev-warning
/// e chave efémera (assinaturas não verificáveis após restart — apenas dev).
pub struct ChainSigner {
    signing: SigningKey,
    pub configured: bool,
}

impl ChainSigner {
    pub fn from_env() -> Self {
        match std::env::var("FCF_FORENSICS_ED25519_SEED") {
            Ok(v) if !v.trim().is_empty() => match hex::decode(v.trim()) {
                Ok(bytes) if bytes.len() == 32 => {
                    let mut seed = [0u8; 32];
                    seed.copy_from_slice(&bytes);
                    Self { signing: SigningKey::from_bytes(&seed), configured: true }
                }
                _ => {
                    eprintln!("fcf-forensics: FCF_FORENSICS_ED25519_SEED inválida (esperado hex 32 bytes); a usar chave efémera de dev");
                    Self::ephemeral()
                }
            },
            _ => {
                eprintln!("fcf-forensics: FCF_FORENSICS_ED25519_SEED não definida; chave efémera (apenas dev)");
                Self::ephemeral()
            }
        }
    }

    pub fn ephemeral() -> Self {
        let seed = random_bytes(32);
        let mut s = [0u8; 32];
        s.copy_from_slice(&seed);
        Self { signing: SigningKey::from_bytes(&s), configured: false }
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self { signing: SigningKey::from_bytes(&seed), configured: true }
    }

    /// Assina `msg` ⇒ hex (128 chars).
    pub fn sign(&self, msg: &[u8]) -> String {
        use ed25519_dalek::Signer;
        hex::encode(self.signing.sign(msg).to_bytes())
    }

    /// Chave pública (hex) — para verificação independente (`verify` CLI / peritos).
    pub fn verifying_key_hex(&self) -> String {
        hex::encode(self.signing.verifying_key().to_bytes())
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing.verifying_key()
    }
}

/// Verifica assinatura Ed25519 (hex) sobre `msg`. Tolera assinatura vazia em dev.
pub fn verify_signature(public_key_hex: &str, msg: &[u8], signature_hex: &str) -> bool {
    use ed25519_dalek::Verifier;
    let Ok(pk_bytes) = hex::decode(public_key_hex) else { return false };
    let Ok(pk) = VerifyingKey::from_bytes(
        pk_bytes.as_slice().try_into().unwrap_or(&[0u8; 32]),
    ) else {
        return false;
    };
    let Ok(sig_bytes) = hex::decode(signature_hex) else { return false };
    let sig_arr: [u8; 64] = match sig_bytes.as_slice().try_into() {
        Ok(a) => a,
        Err(_) => return false,
    };
    let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
    pk.verify(msg, &sig).is_ok()
}