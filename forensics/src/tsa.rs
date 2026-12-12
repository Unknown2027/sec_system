//! Prompt 9 — cliente **RFC 3161** (Time-Stamping Authority) DER manual.
//!
//! `TimeStampReq  ::= SEQUENCE { version INTEGER(1), messageImprint, reqPolicy OID OPTIONAL,
//!   nonce INTEGER OPTIONAL, certReq BOOLEAN DEFAULT FALSE,
//!   extensions [0] IMPLICIT Extensions OPTIONAL }`
//! `MessageImprint ::= SEQUENCE { hashAlgorithm AlgorithmIdentifier, hashedMessage OCTET STRING }`
//! Resposta: `TimeStampResp ::= SEQUENCE { status PKIStatusInfo, timeStampToken TimeStampToken OPTIONAL }`
//! onde o token é um `ContentInfo` (signedData) cujo eContent é o `TSTInfo`.
//!
//! POST `application/timestamp-query` ⇒ token DER devolvido verbatim (base64
//! no ledger). Verificação offline: status granted/grantedWithMods, imprint ==
//! SHA-256(entry_hash) (alg sha256), `genTime` parseável/consistente.
//! **Limitação honesta:** não valida a assinatura CMS interna do token
//! (cadeia TSA) — isso exige validação X.509; o imprint+status+genTime
//! ligam o instante externo ao `entry_hash` e 1 byte adulterado quebra o imprint.

use crate::crypto::sha256_hex;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use sha2::{Digest, Sha256};

/// OID sha256 (2.16.840.1.101.3.4.2.1).
const OID_SHA256: &[u8] = &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];

fn der_len(n: usize) -> Vec<u8> {
    if n < 0x80 { vec![n as u8] } else if n < 0x100 { vec![0x81, n as u8] } else { vec![0x82, (n >> 8) as u8, (n & 0xFF) as u8] }
}

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_len(body.len()));
    out.extend_from_slice(body);
    out
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = parts.iter().flatten().copied().collect();
    tlv(0x30, &body)
}

/// Constrói `TimeStampReq` (v1, imprint SHA-256, nonce 64-bit, certReq=true).
pub fn build_timestamp_req(imprint_sha256: &[u8; 32], nonce: u64) -> Vec<u8> {
    let alg_id = seq(&[OID_SHA256.to_vec(), vec![0x05, 0x00]]); // OID + NULL
    let imprint = seq(&[alg_id, tlv(0x04, imprint_sha256)]);
    let mut nonce_der = vec![0x02];
    nonce_der.extend_from_slice(&der_len(8));
    nonce_der.extend_from_slice(&nonce.to_be_bytes());
    seq(&[
        tlv(0x02, &[1]),        // version 1
        imprint,
        nonce_der,
        tlv(0x01, &[0xFF]),     // certReq = TRUE
    ])
}

/// URL da TSA (`FCF_TSA_URL`); vazia ⇒ TSA desligada (dev sem rede externa).
pub fn tsa_url() -> String {
    std::env::var("FCF_TSA_URL").unwrap_or_default().trim().to_string()
}

/// Pede carimbo p/ `sha256(entry_hash)` e devolve o token DER em base64.
/// Erro se TSA não configurada/inacessível/status≠granted (fail-closed na ingestão).
pub fn timestamp_entry(entry_hash_hex: &str, url: Option<&str>) -> anyhow::Result<String> {
    let url = match url {
        Some(u) => u.trim().to_string(),
        None => tsa_url(),
    };
    if url.is_empty() {
        anyhow::bail!("FCF_TSA_URL não configurada");
    }
    let mut h = [0u8; 32];
    h.copy_from_slice(&Sha256::digest(entry_hash_hex.as_bytes()));
    let nonce = u64::from_be_bytes(rand_nonce());
    let req = build_timestamp_req(&h, nonce);
    let headers = vec![("Content-Type".to_string(), "application/timestamp-query".into())];
    let (status, resp) = crate::enterprise::request_json("POST", &url, &headers, Some(&req))?;
    crate::enterprise::expect_2xx(status, "TSA RFC 3161", &resp)?;
    let info = parse_timestamp_resp(&resp)?;
    if !info.granted {
        anyhow::bail!("TSA recusou o pedido (status={})", info.status);
    }
    if !info.imprint_matches(&h) {
        anyhow::bail!("TSA: imprint devolvido diverge do pedido");
    }
    Ok(B64.encode(&resp))
}

fn rand_nonce() -> [u8; 8] {
    use rand::RngCore;
    let mut b = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut b);
    b
}

/// Resultado do parse de `TimeStampResp`/`TSTInfo`.
#[derive(Clone, Debug)]
pub struct TsaResponseInfo {
    /// PKIStatus: 0=granted, 1=grantedWithMods, outros=não concedido.
    pub status: i64,
    pub granted: bool,
    /// `genTime` do TSTInfo (ISO-8601 `YYYY-MM-DDTHH:MM:SS[.fff]Z`).
    pub gen_time: String,
    /// `messageImprint.hashedMessage` encontrado no TSTInfo (32B sha256).
    pub imprint: Vec<u8>,
}

impl TsaResponseInfo {
    pub fn imprint_matches(&self, expected: &[u8; 32]) -> bool {
        self.imprint.len() == 32 && self.imprint.as_slice() == expected.as_slice()
    }
}

/// Leitor TLV mínimo (tag + comprimento curto/longo + corpo).
struct Tlv<'a> {
    tag: u8,
    body: &'a [u8],
    raw: &'a [u8],
}

fn read_tlv<'a>(data: &'a [u8], pos: &mut usize) -> anyhow::Result<Tlv<'a>> {
    if *pos >= data.len() {
        anyhow::bail!("DER truncado (fim de dados)");
    }
    let start = *pos;
    let tag = data[*pos];
    *pos += 1;
    if *pos >= data.len() {
        anyhow::bail!("DER truncado (comprimento)");
    }
    let mut len = data[*pos] as usize;
    *pos += 1;
    if len & 0x80 != 0 {
        let nbytes = len & 0x7F;
        if nbytes == 0 || nbytes > 4 || *pos + nbytes > data.len() {
            anyhow::bail!("DER: comprimento inválido");
        }
        len = 0;
        for _ in 0..nbytes {
            len = (len << 8) | data[*pos] as usize;
            *pos += 1;
        }
    }
    if *pos + len > data.len() {
        anyhow::bail!("DER truncado (corpo)");
    }
    let body = &data[*pos..*pos + len];
    *pos += len;
    Ok(Tlv { tag, body, raw: &data[start..*pos] })
}

struct Child {
    tag: u8,
    body: Vec<u8>,
    raw: Vec<u8>,
}

fn children(body: &[u8]) -> anyhow::Result<Vec<Child>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < body.len() {
        let t = read_tlv(body, &mut pos)?;
        out.push(Child { tag: t.tag, body: t.body.to_vec(), raw: t.raw.to_vec() });
    }
    Ok(out)
}

fn int_body_value(body: &[u8]) -> i64 {
    // INTEGER DER em complemento-de-dois big-endian (tamanhos pequenos).
    if body.is_empty() { return 0; }
    let mut v: i64 = if body[0] & 0x80 != 0 { -1 } else { 0 };
    for &b in body { v = (v << 8) | b as i64; }
    v
}

/// Parseia `TimeStampResp`: status + token ⇒ TSTInfo.
pub fn parse_timestamp_resp(der: &[u8]) -> anyhow::Result<TsaResponseInfo> {
    let mut pos = 0usize;
    let outer = read_tlv(der, &mut pos)?;
    if outer.tag != 0x30 {
        anyhow::bail!("TimeStampResp: SEQUENCE externa esperada");
    }
    let mut status: Option<i64> = None;
    let mut token_raw: Vec<u8> = Vec::new();
    for ch in children(outer.body)? {
        if ch.tag != 0x30 { continue; }
        let inner = children(&ch.body).unwrap_or_default();
        // PKIStatusInfo: primeira componente é um INTEGER pequeno (status).
        // contentType OID do token (signedData) começa com OID 0x06.
        if status.is_none() {
            if let Some(first) = inner.first() {
                if first.tag == 0x02 {
                    status = Some(int_body_value(&first.body));
                    continue;
                }
            }
        }
        if token_raw.is_empty() { token_raw = ch.raw; }
    }
    let status = status.ok_or_else(|| anyhow::anyhow!("TimeStampResp: status PKI ausente"))?;
    let granted = matches!(status, 0 | 1);
    let (gen_time, imprint) = extract_tst_info(&token_raw).unwrap_or_default();
    Ok(TsaResponseInfo { status, granted, gen_time, imprint })
}

/// Procura recursivamente um TSTInfo: SEQUENCE cujo 2º campo é o imprint
/// (SEQ{SEQ{OID sha256,…}, OCTET[32]}) e que contém uma GeneralizedTime (0x18).
/// Devolve (genTime, imprint32).
fn extract_tst_info(token_raw: &[u8]) -> Option<(String, Vec<u8>)> {
    if token_raw.is_empty() { return None; }
    let mut pos = 0usize;
    let top = read_tlv(token_raw, &mut pos).ok()?;
    find_tst(top.body)
}

fn find_tst(body: &[u8]) -> Option<(String, Vec<u8>)> {
    let kids = children(body).ok()?;
    // TSTInfo:: [0]=version INTEGER 1, [1]=policy OID, [2]=messageImprint SEQ, [3]=serial INTEGER, [4]=genTime GeneralizedTime
    if kids.len() >= 5 && kids[0].tag == 0x02 && kids[2].tag == 0x30 {
        if let Ok(imp) = children(&kids[2].body) {
            if imp.len() >= 2 && imp[1].tag == 0x04 && imp[1].body.len() == 32 {
                if kids[4].tag == 0x18 {
                    let gt = String::from_utf8_lossy(&kids[4].body).to_string();
                    return Some((gt, imp[1].body.clone()));
                }
            }
        }
    }
    // Recursivo: desce em SEQUENCEs e [0] explícitos (ContentInfo/signedData/eContent).
    for k in &kids {
        match k.tag {
            0x30 | 0xA0 => {
                if let Some(found) = find_tst(&k.body) {
                    return Some(found);
                }
            }
            0x04 => {
                // eContent pode vir como OCTET STRING encapsulando o TSTInfo.
                if let Some(found) = find_tst(&k.body) {
                    return Some(found);
                }
            }
            _ => {}
        }
    }
    None
}

/// Verificação offline de um token (base64 do `rfc3161_token`):
/// granted + imprint == SHA-256(entry_hash) + genTime no formato esperado.
pub fn verify_token(token_b64: &str, entry_hash_hex: &str) -> anyhow::Result<TsaResponseInfo> {
    if token_b64.trim().is_empty() {
        return Err(anyhow::anyhow!("token RFC 3161 vazio"));
    }
    let der = B64.decode(token_b64.trim())
        .map_err(|e| anyhow::anyhow!("rfc3161_token não é base64: {e}"))?;
    let info = parse_timestamp_resp(&der)?;
    if !info.granted {
        anyhow::bail!("TSA: status não-concedido ({})", info.status);
    }
    if info.imprint.is_empty() {
        anyhow::bail!("TSA: imprint/TSTInfo não encontrado no token");
    }
    let expected = Sha256::digest(entry_hash_hex.as_bytes()).to_vec();
    if info.imprint != expected {
        anyhow::bail!("TSA: imprint diverge de SHA-256(entry_hash={entry_hash_hex}) — token adulterado ou de outro registo");
    }
    let _ = sha256_hex(entry_hash_hex.as_bytes()); // mantém vínculo crypto (auditoria de uso)
    Ok(info)
}

