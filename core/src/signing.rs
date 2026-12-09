//! Assinatura criptográfica de decisões e tokens legais (Passo 2, Req. 3/4c).
//!
//! Algoritmo: HMAC-SHA256 com chave configurável via env
//! (`FCF_DECISION_HMAC_KEY`); formato `hmac256:<hex>`. Sem chave ⇒ `None`
//! (assinatura vazia — apenas dev; nunca usar em produção sem chave).
//! A interface é um trait para permitir Ed25519 no futuro sem mudar callers.

use hmac::{Hmac, Mac};
use sha2::Sha256;

pub type HmacSha256 = Hmac<Sha256>;

const ENV_KEY: &str = "FCF_DECISION_HMAC_KEY";

/// Assinador de decisões/tokens (HMAC-SHA256).
#[derive(Clone)]
pub struct DecisionSigner {
    key: Option<Vec<u8>>,
}

impl std::fmt::Debug for DecisionSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecisionSigner")
            .field("configured", &self.key.is_some())
            .finish_non_exhaustive()
    }
}

impl Default for DecisionSigner {
    fn default() -> Self {
        Self::from_env()
    }
}

impl DecisionSigner {
    /// Lê `FCF_DECISION_HMAC_KEY` (trim; vazio ⇒ sem chave).
    pub fn from_env() -> Self {
        match std::env::var(ENV_KEY) {
            Ok(v) if !v.trim().is_empty() => Self::from_key(v.trim().as_bytes()),
            _ => Self { key: None },
        }
    }

    /// Constrói com chave explícita (testes / injeção).
    pub fn from_key(key: &[u8]) -> Self {
        Self { key: Some(key.to_vec()) }
    }

    /// Sem chave (dev). Assinaturas passam na mesma (fail-open só em dev).
    pub fn disabled() -> Self {
        Self { key: None }
    }

    pub fn is_configured(&self) -> bool {
        self.key.is_some()
    }

    /// Assina `msg` ⇒ `hmac256:<hex>`; sem chave ⇒ `None`.
    pub fn sign(&self, msg: &[u8]) -> Option<String> {
        let key = self.key.as_ref()?;
        let mut mac = HmacSha256::new_from_slice(key).expect("HMAC aceita qualquer chave");
        mac.update(msg);
        Some(format!("hmac256:{}", hex(&mac.finalize().into_bytes())))
    }

    /// Assinatura de uma decisão: vincula id + tenant + evento (anti-replay/tamper).
    pub fn sign_decision(&self, decision_id: &str, client_id: &str, event_id: &str) -> Option<String> {
        self.sign(format!("decision|{decision_id}|{client_id}|{event_id}").as_bytes())
    }

    /// Verifica assinatura (tempo ~constante). Sem chave configurada ⇒ aceita
    /// apenas assinatura vazia (dev); com chave ⇒ exige correspondência exata.
    pub fn verify(&self, msg: &[u8], signature: &str) -> bool {
        match &self.key {
            None => signature.is_empty(),
            Some(_) => match self.sign(msg) {
                Some(expected) => const_eq(expected.as_bytes(), signature.as_bytes()),
                None => false,
            },
        }
    }

    pub fn verify_decision(&self, decision_id: &str, client_id: &str, event_id: &str, signature: &str) -> bool {
        self.verify(format!("decision|{decision_id}|{client_id}|{event_id}").as_bytes(), signature)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn const_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = (a.len() ^ b.len()) as u8;
    for i in 0..a.len().max(b.len()) {
        let x = if i < a.len() { a[i] } else { 0 };
        let y = if i < b.len() { b[i] } else { 0 };
        diff |= x ^ y;
    }
    diff == 0
}
