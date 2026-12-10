//! Etapa 3 — Extrator Seguro de OPSEC (análise estática, **sem execução**).
//!
//! Analisa passivamente binários/documentos em quarentena para extrair:
//! caminhos PDB, idioma/fuso de compilação inferido de strings de locale,
//! strings de configuração C2 (domínios/URLs/IPs), chaves SSH/certificados
//! TLS reutilizados e endereços de carteiras crypto. Nada é executado,
//! carregado ou interpretado como código — apenas varredura de bytes.

use serde::{Deserialize, Serialize};

/// Achados OPSEC extraídos estaticamente de um artefacto.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct OpsecFindings {
    /// Caminhos PDB (`*.pdb`) encontrados nas strings.
    pub pdb_paths: Vec<String>,
    /// Strings de locale/fuso prováveis (`en-US`, `pt-PT`, `UTC+3`…).
    pub locale_hints: Vec<String>,
    /// Referências C2 prováveis (domínios, URLs, IPs públicos).
    pub c2_indicators: Vec<String>,
    /// Fingerprints de chaves SSH / certificados (SHA256 base64 `ssh-…`).
    pub ssh_fingerprints: Vec<String>,
    /// Endereços de carteiras crypto (BTC/ETH/Monero-like, formato).
    pub crypto_wallets: Vec<String>,
    /// URLs completas encontradas.
    pub urls: Vec<String>,
}

fn printable_strings(data: &[u8], min_len: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    for &b in data {
        if (0x20..=0x7e).contains(&b) {
            cur.push(b);
        } else {
            if cur.len() >= min_len {
                out.push(String::from_utf8_lossy(&cur).into_owned());
            }
            cur.clear();
        }
    }
    if cur.len() >= min_len {
        out.push(String::from_utf8_lossy(&cur).into_owned());
    }
    // UTF-16LE (comum em PDBs/Windows): pares ASCII com 0x00 intercalado.
    let mut u = Vec::new();
    let mut i = 0;
    while i + 1 < data.len() {
        if (0x20..=0x7e).contains(&data[i]) && data[i + 1] == 0 {
            u.push(data[i]);
            i += 2;
        } else {
            if u.len() >= min_len {
                out.push(String::from_utf8_lossy(&u).into_owned());
            }
            u.clear();
            i += 1;
        }
    }
    if u.len() >= min_len {
        out.push(String::from_utf8_lossy(&u).into_owned());
    }
    out
}

fn contains_ci(haystack: &str, needle: &str) -> bool {
    haystack.to_lowercase().contains(&needle.to_lowercase())
}

fn dedup_sorted(v: &mut Vec<String>) {
    v.sort();
    v.dedup();
}

/// Extrai os achados OPSEC de um artefacto (binário/documento/log em texto).
pub fn extract_opsec(data: &[u8]) -> OpsecFindings {
    let strings = printable_strings(data, 6);
    let mut f = OpsecFindings::default();
    for s in &strings {
        // PDB paths: qualquer string terminada em .pdb ou contendo \*.pdb.
        if contains_ci(s, ".pdb") {
            f.pdb_paths.push(s.clone());
        }
        // Locale hints típicos.
        for hint in ["en-us", "en-gb", "pt-pt", "pt-br", "es-es", "ru-ru", "zh-cn", "de-de"] {
            if contains_ci(s, hint) {
                f.locale_hints.push(hint.to_string());
            }
        }
        if s.contains("UTC+") || s.contains("UTC-") || s.contains("GMT+") || s.contains("GMT-") {
            f.locale_hints.push(s.clone());
        }
        // URLs.
        for pat in ["http://", "https://"] {
            if let Some(pos) = s.find(pat) {
                let rest = &s[pos..];
                let url: String = rest.chars().take_while(|c| !c.is_whitespace() && *c != '"' && *c != '\'').collect();
                f.urls.push(url);
            }
        }
        // Indicadores C2: strings de config/beacon (evitar keywords genéricos
        // como "rat" isolado para não gerar falsos positivos em massa).
        for kw in ["c2", "beacon", "command-and-control", "botnet", "payload_url", "gate.php", "/gate", "implant"] {
            if contains_ci(s, kw) && s.len() <= 300 {
                f.c2_indicators.push(s.clone());
                break;
            }
        }
        // SSH fingerprints: "SHA256:<base64>" ou linhas ssh-rsa/ed25519.
        if s.starts_with("SHA256:") || contains_ci(s, "ssh-rsa") || contains_ci(s, "ssh-ed25519") || contains_ci(s, "ecdsa-sha2") {
            f.ssh_fingerprints.push(s.clone());
        }
        // Carteiras: BTC (1…/3…/bc1…), ETH (0x + 40 hex).
        let trimmed = s.trim();
        if (trimmed.starts_with("bc1") && trimmed.len() >= 26 && trimmed.len() <= 90)
            || ((trimmed.starts_with('1') || trimmed.starts_with('3')) && trimmed.len() >= 26 && trimmed.len() <= 62 && trimmed.chars().all(|c| c.is_ascii_alphanumeric()))
        {
            f.crypto_wallets.push(trimmed.to_string());
        }
        if trimmed.starts_with("0x") && trimmed.len() == 42 && trimmed[2..].chars().all(|c| c.is_ascii_hexdigit()) {
            f.crypto_wallets.push(trimmed.to_string());
        }
    }
    dedup_sorted(&mut f.pdb_paths);
    dedup_sorted(&mut f.locale_hints);
    dedup_sorted(&mut f.c2_indicators);
    dedup_sorted(&mut f.ssh_fingerprints);
    dedup_sorted(&mut f.crypto_wallets);
    dedup_sorted(&mut f.urls);
    f
}

/// Verdadeiro se algum achado OPSEC foi encontrado.
impl OpsecFindings {
    pub fn is_empty(&self) -> bool {
        self.pdb_paths.is_empty()
            && self.locale_hints.is_empty()
            && self.c2_indicators.is_empty()
            && self.ssh_fingerprints.is_empty()
            && self.crypto_wallets.is_empty()
            && self.urls.is_empty()
    }
}