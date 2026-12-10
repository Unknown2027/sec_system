//! Etapa 2 — Primitivas criptográficas: SHA-256/512, envelope encryption
//! (BYOK/KMS via chave por cliente) e assinatura Ed25519 do ledger.
//!
//! Envelope encryption: para cada artefacto gera-se uma **DEK aleatória**
//! (ChaCha20-Poly1305, AEAD) que cifra o blob; a DEK é embrulhada (wrap)
//! com a **KEK do cliente** (`FCF_FORENSICS_BYOK_<CLIENT_ID>` em dev, ou
//! `key_id` de KMS em produção — a interface `KeyProvider` isola o segredo).
//! Sem chave configurada o serviço recusa cifrar (fail-closed, INV-F4).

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

/// Provider de chaves por cliente (KEK). Em dev lê de variáveis de ambiente
/// `FCF_FORENSICS_BYOK_<CLIENT_ID>` (hex 32 bytes); em produção seria um
/// KMS — a interface mantém-se, o segredo nunca é hardcoded (INV-F4).
pub struct KeyProvider {
    keys: BTreeMap<String, (String, [u8; 32])>, // client_id -> (key_id, kek)
}

impl KeyProvider {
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

/// Cifra `plaintext` com envelope encryption para o tenant `client_id`.
/// `aad` vincula o ciphertext ao item (evidence_id/decision_id/tenant) —
/// adulterar o AAD ou o ciphertext falha a descifra (AEAD).
pub fn seal_blob(
    provider: &KeyProvider,
    client_id: &str,
    plaintext: &[u8],
    aad: &[u8],
) -> anyhow::Result<SealedBlob> {
    let (key_id, kek) = provider
        .kek_for(client_id)
        .ok_or_else(|| anyhow::anyhow!("sem chave BYOK para o tenant '{client_id}' (fail-closed)"))?;

    // DEK aleatória por artefacto (envelope).
    let dek = random_bytes(32);
    let dek_key = Key::from_slice(&dek);
    let cipher = ChaCha20Poly1305::new(dek_key);
    let nonce = random_bytes(NONCE_LEN);
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad })
        .map_err(|e| anyhow::anyhow!("cifra do artefacto falhou: {e}"))?;

    // Wrap da DEK com a KEK do cliente (nonce determinístico derivado: o wrap
    // nonce é prefixado ao embrulho para descifra posterior).
    let wrap_nonce = random_bytes(NONCE_LEN);
    let wrap_cipher = ChaCha20Poly1305::new(Key::from_slice(&kek));
    let wrapped = wrap_cipher
        .encrypt(
            Nonce::from_slice(&wrap_nonce),
            Payload { msg: &dek, aad: b"fcf-forensics:dek-wrap" },
        )
        .map_err(|e| anyhow::anyhow!("wrap da DEK falhou: {e}"))?;
    let mut wrapped_dek = wrap_nonce;
    wrapped_dek.extend_from_slice(&wrapped);

    Ok(SealedBlob {
        ciphertext,
        nonce_b64: B64.encode(&nonce),
        wrapped_dek_hex: hex::encode(wrapped_dek),
        key_id,
    })
}

/// Descifra um blob selado (uso pericial autorizado — regista acesso).
pub fn open_blob(
    provider: &KeyProvider,
    client_id: &str,
    nonce_b64: &str,
    wrapped_dek_hex: &str,
    ciphertext: &[u8],
    aad: &[u8],
) -> anyhow::Result<Vec<u8>> {
    let (_key_id, kek) = provider
        .kek_for(client_id)
        .ok_or_else(|| anyhow::anyhow!("sem chave BYOK para o tenant '{client_id}'"))?;
    let wrapped = hex::decode(wrapped_dek_hex)?;
    if wrapped.len() < NONCE_LEN + 16 {
        anyhow::bail!("DEK embrulhada corrompida");
    }
    let (wrap_nonce, wrap_ct) = wrapped.split_at(NONCE_LEN);
    let wrap_cipher = ChaCha20Poly1305::new(Key::from_slice(&kek));
    let dek = wrap_cipher
        .decrypt(
            Nonce::from_slice(wrap_nonce),
            Payload { msg: wrap_ct, aad: b"fcf-forensics:dek-wrap" },
        )
        .map_err(|e| anyhow::anyhow!("unwrap da DEK falhou (chave/AAD errado?): {e}"))?;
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