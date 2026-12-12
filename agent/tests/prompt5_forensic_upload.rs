//! Prompt 5 closeout — upload forense do agente (HTTP + HTTPS).
//!
//! Exercita `upload_forensic_artifact` contra um servidor Python efemero em
//! loopback (porta 0):
//!  - HTTP: envelope JSON + headers X-FCF-* + Bearer chegam bem formados;
//!  - HTTPS: handshake via `native-tls` (feature `tls`) contra certificado
//!    autoassinado de teste (`SSL_CERT_FILE`), com SAN `DNS:localhost`.
//! Sem `python3`/`openssl` no PATH, os testes sao ignorados (skip gracioso,
//! como os gated de `prompt5_linux_integration`).

use fcf_agent::sync::{upload_forensic_artifact, ForensicUploadMeta};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const SERVER_PY: &str = r#"
import http.server, ssl, threading, json, sys
outpath = sys.argv[1]
cert = sys.argv[2] if len(sys.argv) > 2 else ''
key = sys.argv[3] if len(sys.argv) > 3 else ''
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get('Content-Length', '0'))
        body = self.rfile.read(n)
        try: env = json.loads(body)
        except Exception as e: env = {'_parse_err': str(e)}
        rec = {'path': self.path, 'authorization': self.headers.get('Authorization'),
               'x_agent': self.headers.get('X-Fcf-Agent-Id'), 'envelope': env}
        open(outpath, 'w').write(json.dumps(rec))
        resp = b'{\"evidence_id\":\"evidence:test\"}'
        self.send_response(201); self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(resp))); self.end_headers(); self.wfile.write(resp)
    def log_message(self, *a): pass
srv = http.server.HTTPServer(('127.0.0.1', 0), H)
if cert:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(cert, key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
print('READY %d' % srv.server_address[1], flush=True)
threading.Thread(target=srv.serve_forever, daemon=True).start()
import time
while True: time.sleep(3600)
"#;

fn tools_ok() -> bool {
    for t in ["python3", "openssl"] {
        if Command::new(t).arg("--version").stdout(Stdio::null()).stderr(Stdio::null())
            .status().map(|s| s.success()).unwrap_or(false) {
            continue;
        }
        // openssl --version sai 0; python3 --version sai 0. Falha = ausente.
        if t == "openssl" && Command::new(t).arg("version").stdout(Stdio::null()).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false) {
            continue;
        }
        return false;
    }
    true
}

struct TestServer { child: Child, port: u16, received: PathBuf }

fn start_server(dir: &Path, cert: Option<(&Path, &Path)>) -> Option<TestServer> {
    let script = dir.join("srv.py");
    std::fs::write(&script, SERVER_PY).ok()?;
    let received = dir.join("received.json");
    let mut cmd = Command::new("python3");
    cmd.arg(&script).arg(&received);
    if let Some((c, k)) = cert {
        cmd.arg(c).arg(k);
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::null());
    let mut child = cmd.spawn().ok()?;
    let stdout = child.stdout.take()?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut r = BufReader::new(stdout);
        let mut line = String::new();
        if r.read_line(&mut line).is_ok() { let _ = tx.send(line); }
    });
    let line = rx.recv_timeout(Duration::from_secs(15)).ok()?;
    let port: u16 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(TestServer { child, port, received })
}

impl Drop for TestServer {
    fn drop(&mut self) { let _ = self.child.kill(); let _ = self.child.wait(); }
}

fn wait_received(p: &Path) -> Option<serde_json::Value> {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Ok(txt) = std::fs::read_to_string(p) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&txt) { return Some(v); }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    None
}

fn meta() -> ForensicUploadMeta {
    ForensicUploadMeta {
        client_id: "tenant-upload-it".into(),
        decision_id: "dec-up-1".into(),
        incident_id: "inc-up-1".into(),
        forensic_ref: "forensic:up-1".into(),
        target: "WS-UP-1".into(),
        decision_signature: "hmac256:xyz".into(),
        agent_id: "agent-up-1".into(),
        src_ip: "198.51.100.23".into(),
        src_port: "51234".into(),
        timestamp_utc_ms: "1789545600000".into(),
        evidence_hash_sha256: "abc123".into(),
        provenance: "perimeter".into(),
        simulation: false,
    }
}

fn assert_envelope(rec: &serde_json::Value, artifact: &[u8]) {
    assert_eq!(rec["authorization"], "Bearer tok-upload-it");
    assert_eq!(rec["x_agent"], "agent-up-1");
    let env = &rec["envelope"];
    assert_eq!(env["client_id"], "tenant-upload-it");
    assert_eq!(env["decision_id"], "dec-up-1");
    assert_eq!(env["incident_id"], "inc-up-1");
    assert_eq!(env["forensic_ref"], "forensic:up-1");
    assert_eq!(env["target"], "WS-UP-1");
    assert_eq!(env["kind"], "memory_snapshot");
    assert_eq!(env["provenance"], "perimeter");
    assert_eq!(env["golden_trio"]["src_ip"], "198.51.100.23");
    assert_eq!(env["golden_trio"]["src_port"], "51234");
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    let decoded = B64.decode(env["artifact_b64"].as_str().expect("b64")).expect("decode");
    assert_eq!(decoded, artifact);
}

#[test]
fn upload_http_envelope_and_headers() {
    if !tools_ok() { eprintln!("skip: python3/openssl ausentes"); return; }
    let dir = std::env::temp_dir().join(format!("fcf-up-http-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("tmp");
    let Some(server) = start_server(&dir, None) else { eprintln!("skip: servidor de teste nao arrancou"); return };
    let artifact = br#"{"processes":[{"pid":4242}]}"#;
    let art = dir.join("snapshot.json");
    std::fs::write(&art, artifact).expect("artifact");
    let endpoint = format!("http://127.0.0.1:{}/ingest", server.port);
    upload_forensic_artifact(&art, &endpoint, Some("tok-upload-it"), &meta()).expect("upload http");
    let rec = wait_received(&server.received).expect("servidor recebeu");
    assert_envelope(&rec, artifact);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn upload_https_envelope_and_headers() {
    if !tools_ok() { eprintln!("skip: python3/openssl ausentes"); return; }
    let dir = std::env::temp_dir().join(format!("fcf-up-https-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("tmp");
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    let st = Command::new("openssl").args([
        "req", "-x509", "-newkey", "rsa:2048",
        "-keyout", key.to_str().unwrap(), "-out", cert.to_str().unwrap(),
        "-days", "2", "-nodes", "-subj", "/CN=localhost",
        "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
    ]).stdout(Stdio::null()).stderr(Stdio::null()).status();
    if !matches!(st, Ok(s) if s.success()) { eprintln!("skip: openssl req falhou"); return; }
    let Some(server) = start_server(&dir, Some((&cert, &key))) else { eprintln!("skip: servidor TLS nao arrancou"); return };
    // native-tls/OpenSSL le o trust store por omissao das paths do sistema;
    // SSL_CERT_FILE aponta para o nosso certificado de teste.
    std::env::set_var("SSL_CERT_FILE", &cert);
    let artifact = br#"{"processes":[{"pid":777}]}"#;
    let art = dir.join("snapshot.json");
    std::fs::write(&art, artifact).expect("artifact");
    let endpoint = format!("https://localhost:{}/ingest", server.port);
    upload_forensic_artifact(&art, &endpoint, Some("tok-upload-it"), &meta())
        .expect("upload https (handshake native-tls)");
    let rec = wait_received(&server.received).expect("servidor TLS recebeu");
    assert_envelope(&rec, artifact);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn upload_rejects_bad_endpoint_and_scheme() {
    let dir = std::env::temp_dir();
    let art = dir.join("fcf-up-artifact.json");
    std::fs::write(&art, b"{}").expect("artifact");
    assert!(upload_forensic_artifact(&art, "", None, &meta()).is_err(), "vazio recusado");
    assert!(upload_forensic_artifact(&art, "ftp://x/ingest", None, &meta()).is_err(), "esquema recusado");
}
