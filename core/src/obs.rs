//! Prompt 11 — Observabilidade do Core (std-lib apenas):
//! métricas Prometheus (`/metrics` via thread HTTP std, :9090),
//! contadores (eventos, ações executadas/revertidas, erros de assinatura),
//! histogramas de latência gRPC e spans OTLP/HTTP best-effort.
//! Env: `FCF_METRICS_ADDR` (default `:9090`; `off` desliga),
//! `FCF_OTEL_ENABLED`, `FCF_OTEL_ENDPOINT` (default otel-collector:4318).

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub static EVENTS_TOTAL: AtomicI64 = AtomicI64::new(0);
pub static EVENTS_REJECTED: AtomicI64 = AtomicI64::new(0);
pub static ACTIONS_EXECUTED: AtomicI64 = AtomicI64::new(0);
pub static ACTIONS_REVERTED: AtomicI64 = AtomicI64::new(0);
pub static GRPC_REQUESTS: AtomicI64 = AtomicI64::new(0);
pub static GRPC_ERRORS: AtomicI64 = AtomicI64::new(0);
pub static SIGNATURE_ERRORS: AtomicI64 = AtomicI64::new(0);
pub static START_TIME_MS: AtomicI64 = AtomicI64::new(0);

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Marca o instante de arranque do processo (chamar uma vez no main).
pub fn init_start_time() {
    START_TIME_MS.store(now_ms(), Ordering::Relaxed);
}

/// Histograma simples de latências (buckets Prometheus clássicos, segundos).
pub struct Histogram {
    buckets: Vec<f64>,
    counts: Vec<i64>,
    sum: f64,
    count: i64,
}

impl Histogram {
    pub fn new() -> Self {
        let buckets = vec![0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0];
        let n = buckets.len();
        Self { buckets, counts: vec![0; n], sum: 0.0, count: 0 }
    }
    pub fn observe(&mut self, sec: f64) {
        self.count += 1;
        self.sum += sec;
        for (i, b) in self.buckets.iter().enumerate() {
            if sec <= *b {
                self.counts[i] += 1;
            }
        }
    }
    pub fn render(&self, name: &str, help: &str, out: &mut String) {
        out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} histogram\n"));
        let mut cum: i64 = 0;
        for (i, b) in self.buckets.iter().enumerate() {
            cum += self.counts[i];
            out.push_str(&format!("{name}_bucket{{le=\"{b}\"}} {cum}\n"));
        }
        out.push_str(&format!(
            "{name}_bucket{{le=\"+Inf\"}} {}\n{name}_sum {}\n{name}_count {}\n",
            self.count, self.sum, self.count
        ));
    }
}

static GRPC_HIST: Mutex<Option<Histogram>> = Mutex::new(None);

/// Regista uma chamada gRPC tratada (latência + erro opcional).
pub fn observe_grpc(start: Instant, err: bool) {
    GRPC_REQUESTS.fetch_add(1, Ordering::Relaxed);
    if err {
        GRPC_ERRORS.fetch_add(1, Ordering::Relaxed);
    }
    let mut guard = GRPC_HIST.lock().unwrap_or_else(|p| p.into_inner());
    if guard.is_none() {
        *guard = Some(Histogram::new());
    }
    if let Some(h) = guard.as_mut() {
        h.observe(start.elapsed().as_secs_f64());
    }
}

/// Renderiza o corpo /metrics completo.
pub fn render_metrics(service: &str) -> String {
    let mut out = String::new();
    let counters: [(&str, i64); 7] = [
        ("fcf_events_total", EVENTS_TOTAL.load(Ordering::Relaxed)),
        ("fcf_events_rejected_total", EVENTS_REJECTED.load(Ordering::Relaxed)),
        ("fcf_actions_executed_total", ACTIONS_EXECUTED.load(Ordering::Relaxed)),
        ("fcf_actions_reverted_total", ACTIONS_REVERTED.load(Ordering::Relaxed)),
        ("fcf_grpc_requests_total", GRPC_REQUESTS.load(Ordering::Relaxed)),
        ("fcf_grpc_errors_total", GRPC_ERRORS.load(Ordering::Relaxed)),
        ("fcf_signature_errors_total", SIGNATURE_ERRORS.load(Ordering::Relaxed)),
    ];
    for (name, v) in counters {
        out.push_str(&format!("# TYPE {name} counter\n{name} {v}\n"));
    }
    {
        let guard = GRPC_HIST.lock().unwrap_or_else(|p| p.into_inner());
        match guard.as_ref() {
            Some(hist) => hist.render("fcf_grpc_latency_seconds", "Latência gRPC tratada (s).", &mut out),
            None => out.push_str("# HELP fcf_grpc_latency_seconds Latência gRPC tratada (s).\n# TYPE fcf_grpc_latency_seconds histogram\nfcf_grpc_latency_seconds_bucket{le=\"+Inf\"} 0\nfcf_grpc_latency_seconds_sum 0\nfcf_grpc_latency_seconds_count 0\n"),
        }
    }
    let start_s = START_TIME_MS.load(Ordering::Relaxed) / 1000;
    out.push_str(&format!(
        "# TYPE fcf_process_start_time_seconds gauge\nfcf_process_start_time_seconds {start_s}\n# HELP fcf_service_info Informação do serviço\n# TYPE fcf_service_info gauge\nfcf_service_info{{service=\"{service}\"}} 1\n"
    ));
    out
}
/// Arranca o servidor HTTP de métricas em thread dedicada (std apenas).
/// `FCF_METRICS_ADDR` = `:9090` por defeito; `off`/`0` desliga.
pub fn start_metrics_server(service: &'static str) {
    let addr = std::env::var("FCF_METRICS_ADDR")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| ":9090".to_string());
    if addr.eq_ignore_ascii_case("off") || addr == "0" {
        return;
    }
    std::thread::spawn(move || {
        let listener = match TcpListener::bind(&addr) {
            Ok(l) => l,
            Err(e) => {
                log::error!("obs: bind /metrics {addr} falhou: {e}");
                return;
            }
        };
        log::info!("obs: /metrics em {addr} (service={service})");
        for stream in listener.incoming() {
            match stream {
                Ok(mut s) => {
                    std::thread::spawn(move || {
                        let mut buf = [0u8; 4096];
                        let _ = s.read(&mut buf);
                        let req = String::from_utf8_lossy(&buf);
                        let first = req.lines().next().unwrap_or("");
                        let parts: Vec<&str> = first.split_whitespace().collect();
                        let path = parts.get(1).copied().unwrap_or("/");
                        if path == "/metrics" {
                            let body = render_metrics(service);
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = s.write_all(resp.as_bytes());
                        } else if path == "/healthz" {
                            let _ = s.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        } else {
                            let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        }
                        let _ = s.flush();
                    });
                }
                Err(_) => continue,
            }
        }
    });
}

fn otel_enabled() -> bool {
    matches!(
        std::env::var("FCF_OTEL_ENABLED").ok().as_deref(),
        Some("1") | Some("true") | Some("yes")
    )
}

fn otel_endpoint() -> String {
    let v = std::env::var("FCF_OTEL_ENDPOINT")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "otel-collector:4318".to_string());
    match v.strip_suffix(":4317") {
        Some(base) => format!("{base}:4318"),
        None => v,
    }
}

fn rand_hex(bytes: usize) -> String {
    static CTR: AtomicI64 = AtomicI64::new(0);
    let c = CTR.fetch_add(1, Ordering::Relaxed) as u64;
    let t = now_ms() as u64;
    let mut x = t ^ c.wrapping_mul(0x9E37_79B9_7F4A_7C55);
    let mut s = String::with_capacity(bytes * 2);
    for _ in 0..bytes {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        s.push_str(&format!("{:02x}", (x & 0xff) as u8));
    }
    s
}

/// Publica um span OTLP/JSON (thread dedicada; nunca bloqueia o caminho crítico).
pub fn emit_span(name: &str, start: Instant, service: &str) {
    if !otel_enabled() {
        return;
    }
    let elapsed_ns = start.elapsed().as_nanos();
    let end_ns = now_ms() as u128 * 1_000_000;
    let start_ns = end_ns.saturating_sub(elapsed_ns);
    let body = format!(
        "{{\"resourceSpans\":[{{\"resource\":{{\"attributes\":[{{\"key\":\"service.name\",\"value\":{{\"stringValue\":\"{service}\"}}}}]}},\"scopeSpans\":[{{\"scope\":{{\"name\":\"{service}\"}},\"spans\":[{{\"traceId\":\"{}\",\"spanId\":\"{}\",\"name\":\"{}\",\"kind\":3,\"startTimeUnixNano\":\"{}\",\"endTimeUnixNano\":\"{}\",\"status\":{{\"code\":1}}}}]}}]}}]}}",
        rand_hex(16),
        rand_hex(8),
        name,
        start_ns,
        end_ns
    );
    let endpoint = otel_endpoint();
    std::thread::spawn(move || {
        if let Ok(mut s) = std::net::TcpStream::connect(&endpoint) {
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = s.set_write_timeout(Some(Duration::from_secs(2)));
            let req = format!(
                "POST /v1/traces HTTP/1.1\r\nHost: {endpoint}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(req.as_bytes());
            let _ = s.flush();
        }
    });
}

