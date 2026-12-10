//! Etapa 3 — Motor de Atribuição Técnica (interna vs. externa).
//!
//! **Interna (LAN/Wi-Fi/VPN corporativa):** cruza o evento com dados locais
//! autorizados (MAC, ARP, leases DHCP, switch/AP, logs IAM/AD) para mapear
//! `IP interno → MAC → Host físico → Conta de utilizador`.
//!
//! **Externa (Internet/WAN):** extrai o Trio de Ouro anti-CGNAT
//! `(src_ip, src_port, timestamp_utc_ms)` + `dst_ip/dst_port` + protocolo e
//! enriquece com ASN, prefixo BGP, geolocalização aproximada e contacto
//! oficial `abuse@`/CERT. O enriquecimento usa tabelas **locais fornecidas
//! pelo operador** (zero chamadas externas não autorizadas — proibição de
//! invasão ilícita); quando o histórico `fingerprint_attacker_infra` /
//! `trace_c2_origin` existe (decisões autorizadas), é cruzado e referenciado.

use crate::model::GoldenTrio;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;

/// Registo ARP/DHCP local autorizado (fonte: inventário do cliente).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ArpEntry {
    pub ip: String,
    pub mac: String,
    pub hostname: String,
    pub switch_port: String,
    /// Janela de validade do lease (epoch-ms).
    pub lease_start_ms: i64,
    pub lease_end_ms: i64,
}

/// Registo IAM/AD local autorizado (conta associada ao host/MAC).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct IamEntry {
    pub mac: String,
    pub hostname: String,
    pub user_account: String,
    pub session_start_ms: i64,
    pub session_end_ms: i64,
}

/// Resultado da correlação interna (cadeia IP→MAC→Host→Conta).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct InternalAttribution {
    pub ip: String,
    pub mac: String,
    pub hostname: String,
    pub switch_port: String,
    pub user_account: String,
    /// Fontes que contribuíram (`arp`, `dhcp`, `iam`) — transparência.
    pub sources: Vec<String>,
    pub detail: String,
}

/// Prefixo de rede externo conhecido (tabela do operador: ASN/BGP/geo/abuse).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PrefixInfo {
    pub prefix: String,
    pub asn: String,
    pub bgp_prefix: String,
    pub geo_approx: String,
    pub abuse_contact: String,
}

/// Resultado da correlação externa (Trio anti-CGNAT + enriquecimento).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExternalAttribution {
    pub golden_trio: GoldenTrio,
    pub dst_ip: String,
    pub dst_port: String,
    pub protocol: String,
    pub is_cgnat_range: bool,
    pub asn: String,
    pub bgp_prefix: String,
    pub geo_approx: String,
    pub abuse_contact: String,
    /// Referências ao histórico autorizado (`fingerprint_attacker_infra` /
    /// `trace_c2_origin`) quando presentes nas decisões do caso.
    pub history_refs: Vec<String>,
    pub detail: String,
}

fn parse_ip(s: &str) -> Option<IpAddr> {
    s.trim().parse::<IpAddr>().ok()
}

/// É endereço privado/RFC1918 (contexto interno) ou CGNAT 100.64.0.0/10?
pub fn classify_ip(ip: &str) -> IpContext {
    match parse_ip(ip) {
        Some(IpAddr::V4(v4)) => {
            let o = v4.octets();
            if o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168) {
                IpContext::PrivateLan
            } else if o[0] == 100 && (64..=127).contains(&o[1]) {
                IpContext::CgnatShared
            } else if o[0] == 127 {
                IpContext::Loopback
            } else {
                IpContext::PublicWan
            }
        }
        Some(IpAddr::V6(_)) => IpContext::PublicWan,
        None => IpContext::Unknown,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpContext {
    PrivateLan,
    CgnatShared,
    Loopback,
    PublicWan,
    Unknown,
}

/// Tabelas locais autorizadas (fornecidas pelo operador/cliente).
#[derive(Clone, Debug, Default)]
pub struct AttributionTables {
    pub arp: Vec<ArpEntry>,
    pub iam: Vec<IamEntry>,
    pub prefixes: Vec<PrefixInfo>,
}

impl AttributionTables {
    /// Carrega tabelas a partir de ficheiros JSONL locais (opcional).
    pub fn load_from_dir(dir: &std::path::Path) -> anyhow::Result<Self> {
        fn load<T: serde::de::DeserializeOwned>(p: &std::path::Path) -> Vec<T> {
            let Ok(text) = std::fs::read_to_string(p) else { return Vec::new() };
            text.lines()
                .filter(|l| !l.trim().is_empty())
                .filter_map(|l| serde_json::from_str::<T>(l).ok())
                .collect()
        }
        Ok(Self {
            arp: load(&dir.join("arp.jsonl")),
            iam: load(&dir.join("iam.jsonl")),
            prefixes: load(&dir.join("prefixes.jsonl")),
        })
    }
}

/// Normaliza um MAC para comparação (`AA:BB:...` ⇔ `aa-bb-...` ⇔ sem separador).
pub fn normalize_mac(mac: &str) -> String {
    mac.trim()
        .to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect()
}

/// Correlação **interna**: IP → MAC (ARP/DHCP no lease) → Host → Conta (IAM).
pub fn attribute_internal(
    ip: &str,
    at_ms: i64,
    tables: &AttributionTables,
) -> InternalAttribution {
    let mut out = InternalAttribution {
        ip: ip.to_string(),
        ..Default::default()
    };
    // 1) ARP/DHCP: entrada com IP igual e lease cobrindo `at_ms`.
    let arp_hit = tables.arp.iter().find(|e| {
        e.ip.trim() == ip.trim()
            && (e.lease_start_ms == 0 || at_ms >= e.lease_start_ms)
            && (e.lease_end_ms == 0 || at_ms <= e.lease_end_ms)
    });
    if let Some(e) = arp_hit {
        out.mac = e.mac.clone();
        out.hostname = e.hostname.clone();
        out.switch_port = e.switch_port.clone();
        out.sources.push("arp/dhcp".into());
    }
    // 2) IAM/AD: por MAC (ou hostname) com sessão cobrindo `at_ms`.
    let mac_norm = normalize_mac(&out.mac);
    let iam_hit = tables.iam.iter().find(|e| {
        (e.mac.trim().is_empty() && e.hostname.trim() == out.hostname && !out.hostname.is_empty())
            || (!mac_norm.is_empty() && normalize_mac(&e.mac) == mac_norm)
    }).filter(|e| {
        (e.session_start_ms == 0 || at_ms >= e.session_start_ms)
            && (e.session_end_ms == 0 || at_ms <= e.session_end_ms)
    });
    if let Some(e) = iam_hit {
        out.user_account = e.user_account.clone();
        if out.hostname.is_empty() {
            out.hostname = e.hostname.clone();
        }
        out.sources.push("iam/ad".into());
    }
    out.detail = if out.mac.is_empty() {
        format!("sem registo ARP/DHCP autorizado para {ip}")
    } else if out.user_account.is_empty() {
        format!("{} → {} → {} (conta IAM não resolvida)", out.ip, out.mac, out.hostname)
    } else {
        format!("{} → {} → {} → {}", out.ip, out.mac, out.hostname, out.user_account)
    };
    out
}

/// Prefixo mais específico que contém `ip` (longest-prefix entre os conhecidos).
fn longest_prefix<'a>(ip: &str, prefixes: &'a [PrefixInfo]) -> Option<&'a PrefixInfo> {
    let target = parse_ip(ip)?;
    let mut best: Option<(u32, &PrefixInfo)> = None;
    for p in prefixes {
        let (net, len) = match p.prefix.split_once('/') {
            Some((n, l)) => (n, l.trim().parse::<u32>().unwrap_or(0)),
            None => (p.prefix.as_str(), 32),
        };
        let Some(net_ip) = parse_ip(net) else { continue };
        let mask = if len == 0 { 0 } else { u32::MAX << (32 - len.min(32)) };
        let (a, b) = match (target, net_ip) {
            (IpAddr::V4(x), IpAddr::V4(y)) => (u32::from(x), u32::from(y)),
            _ => continue,
        };
        if a & mask == b & mask && best.map(|(bl, _)| len > bl).unwrap_or(true) {
            best = Some((len, p));
        }
    }
    best.map(|(_, p)| p)
}

/// Correlação **externa**: Trio anti-CGNAT + dst/protocolo + enriquecimento.
/// `history_refs` vem das decisões autorizadas do caso (fingerprint/trace).
pub fn attribute_external(
    trio: &GoldenTrio,
    dst_ip: &str,
    dst_port: &str,
    protocol: &str,
    history_refs: Vec<String>,
    tables: &AttributionTables,
) -> ExternalAttribution {
    let ctx = classify_ip(&trio.src_ip);
    let prefix = longest_prefix(&trio.src_ip, &tables.prefixes);
    let is_cgnat = matches!(ctx, IpContext::CgnatShared);
    let n_hist = history_refs.len();
    ExternalAttribution {
        golden_trio: trio.clone(),
        dst_ip: dst_ip.to_string(),
        dst_port: dst_port.to_string(),
        protocol: protocol.to_string(),
        is_cgnat_range: is_cgnat,
        asn: prefix.map(|p| p.asn.clone()).unwrap_or_default(),
        bgp_prefix: prefix.map(|p| p.bgp_prefix.clone()).unwrap_or_default(),
        geo_approx: prefix.map(|p| p.geo_approx.clone()).unwrap_or_default(),
        abuse_contact: prefix.map(|p| p.abuse_contact.clone()).unwrap_or_default(),
        history_refs,
        detail: format!(
            "trio anti-CGNAT {} ({}→{}:{}) histórico autorizado: {} referência(s)",
            trio.as_canonical(),
            trio.src_ip,
            dst_ip,
            dst_port,
            n_hist
        ),
    }
}

/// Atributos de rede extraídos de um mapa (evento/decisão) para o trio.
pub fn attrs_to_trio(attrs: &BTreeMap<String, String>) -> GoldenTrio {
    let get = |k: &str| attrs.get(k).cloned().unwrap_or_default();
    GoldenTrio {
        src_ip: get("src_ip"),
        src_port: get("src_port"),
        timestamp_utc_ms: get("timestamp_utc_ms"),
    }
}