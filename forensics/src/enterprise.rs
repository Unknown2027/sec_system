//! Prompt 9 — clientes HTTP partilhados (Vault Transit / AWS KMS / TSA / S3).
//!
//! Um único `ureq::Agent` (rustls) com timeouts curtos. Erros de transporte
//! nunca incluem segredos (tokens/assinaturas) — só status/URL sem credenciais.

use std::time::Duration;

/// Agente HTTP reutilizável (timeout global 15s; KMS/Vault/TSA são chamadas únicas).
pub fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(15)))
        .user_agent("fcf-forensics/0.1")
        .build()
        .new_agent()
}

/// Executa um pedido e devolve (status, corpo). `4xx/5xx` com corpo preservado
/// (a assinatura SigV4/erro do provedor é diagnóstica sem segredo).
pub fn request_json(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> anyhow::Result<(u16, Vec<u8>)> {
    let http = agent();
    let mut req = match method {
        "GET" => http.get(url).force_send_body(),
        "POST" => http.post(url),
        "PUT" => http.put(url),
        "HEAD" => http.head(url).force_send_body(),
        other => anyhow::bail!("método HTTP não suportado: {other}"),
    };
    for (k, v) in headers {
        req = req.header(k.as_str(), v.as_str());
    }
    let resp = req.send(body.unwrap_or(&[]));
    match resp {
        Ok(mut r) => {
            let status = r.status().as_u16();
            let mut buf = Vec::new();
            use std::io::Read as _;
            let _ = r.body_mut().as_reader().read_to_end(&mut buf);
            Ok((status, buf))
        }
        Err(ureq::Error::StatusCode(code)) => Ok((code, Vec::new())),
        Err(e) => anyhow::bail!("erro de transporte HTTP para {url}: {e}"),
    }
}

/// Garante 2xx; mensagem sem corpo sensível (provedores não devolvem segredo em erro).
pub fn expect_2xx(status: u16, what: &str, body: &[u8]) -> anyhow::Result<()> {
    if (200..300).contains(&status) {
        return Ok(());
    }
    let snippet = String::from_utf8_lossy(&body[..body.len().min(300)]);
    anyhow::bail!("{what} falhou: HTTP {status}: {snippet}")
}

/// Assinatura AWS SigV4 (SHA256/HMAC existentes no crate) — devolve headers
/// `Authorization`, `X-Amz-Date`, `X-Amz-Content-Sha256` e `X-Amz-Security-Token`.
pub fn sigv4_headers(
    method: &str,
    url: &str,
    region: &str,
    service: &str,
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
    payload: &[u8],
    extra_headers: &[(String, String)],
) -> anyhow::Result<Vec<(String, String)>> {
    use crate::crypto::hmac256_hex;
    use sha2::{Digest, Sha256};
    // Endpoint: scheme://host[:port]/path — host com porta preservada.
    let (path_q, host) = parse_url_host_path(url)?;
    let (path, query) = match path_q.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (path_q, String::new()),
    };
    let now = chrono::Utc::now();
    let amzdate = now.format("%Y%m%dT%H%M%SZ").to_string();
    let datestamp = now.format("%Y%m%d").to_string();
    let payload_hash = hex::encode(Sha256::digest(payload));
    let mut signed: Vec<(String, String)> = vec![
        ("host".into(), host.clone()),
        ("x-amz-content-sha256".into(), payload_hash.clone()),
        ("x-amz-date".into(), amzdate.clone()),
    ];
    if let Some(tok) = session_token {
        if !tok.is_empty() {
            signed.push(("x-amz-security-token".into(), tok.to_string()));
        }
    }
    for (k, v) in extra_headers {
        signed.push((k.to_lowercase(), v.clone()));
    }
    signed.sort_by(|a, b| a.0.cmp(&b.0));
    let canonical_headers: String = signed.iter().map(|(k, v)| format!("{k}:{}\n", v.trim())).collect();
    let signed_headers: Vec<String> = signed.iter().map(|(k, _)| k.clone()).collect();
    let canonical_req = format!(
        "{method}\n{path}\n{query}\n{canonical_headers}\n{}\n{payload_hash}",
        signed_headers.join(";")
    );
    let scope = format!("{datestamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amzdate}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical_req.as_bytes()))
    );
    let hmac_bytes = |key: &[u8], msg: &str| -> Vec<u8> {
        hex::decode(hmac256_hex(key, msg.as_bytes())).unwrap_or_default()
    };
    let k_date = hmac_bytes(format!("AWS4{secret_key}").as_bytes(), &datestamp);
    let k_region = hmac_bytes(&k_date, region);
    let k_service = hmac_bytes(&k_region, service);
    let k_signing = hmac_bytes(&k_service, "aws4_request");
    let signature = hmac256_hex(&k_signing, string_to_sign.as_bytes());
    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={}, Signature={signature}",
        signed_headers.join(";")
    );
    let mut out = vec![
        ("Authorization".to_string(), auth),
        ("X-Amz-Date".to_string(), amzdate),
        ("X-Amz-Content-Sha256".to_string(), payload_hash),
    ];
    if let Some(tok) = session_token {
        if !tok.is_empty() {
            out.push(("X-Amz-Security-Token".to_string(), tok.to_string()));
        }
    }
    for (k, v) in extra_headers {
        out.push((k.clone(), v.clone()));
    }
    Ok(out)
}

/// Quebra `scheme://host[:port]/path?query` — suficiente p/ endpoints AWS/MinIO.
pub fn parse_url_host_path(url: &str) -> anyhow::Result<(String, String)> {
    let rest = url
        .split_once("://")
        .map(|(_, r)| r)
        .ok_or_else(|| anyhow::anyhow!("URL sem scheme: {url}"))?;
    match rest.split_once('/') {
        Some((host, path)) => Ok((format!("/{path}"), host.to_string())),
        None => Ok(("/".to_string(), rest.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expect_2xx_accepts_and_rejects() {
        assert!(expect_2xx(200, "x", b"").is_ok());
        assert!(expect_2xx(403, "x", b"denied").is_err());
        let e = expect_2xx(500, "provedor", b"erro interno").unwrap_err();
        assert!(e.to_string().contains("500"));
    }
}
