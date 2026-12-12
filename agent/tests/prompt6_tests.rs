//! Prompt 6: notify watcher, spool persistente e plataforma.

use std::fs;
use std::time::{Duration, Instant};

use fcf_agent::platform::{current_sensors, platform_info, PlatformSensors};
use fcf_agent::sender::{Backoff, EventSpool};
use fcf_agent::sensors::{EndpointSensorEngine, FileSensor};
use fcf_agent::AgentState;
use fcf_core::NormalizedEvent;
use uuid::Uuid;

fn tmp_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("fcf-p6-{tag}-{}", Uuid::new_v4()));
    fs::create_dir_all(&d).expect("criar tmp");
    d
}

fn ev(kind: &str) -> NormalizedEvent {
    NormalizedEvent {
        event_id: Uuid::new_v4().to_string(),
        client_id: "client-p6".into(),
        kind: kind.into(),
        payload: "p6-test".into(),
        ..Default::default()
    }
}

#[test]
fn spool_persiste_e_replay_ordenado() {
    let dir = tmp_dir("spool");
    let mut spool = EventSpool::new(dir.clone(), 0).expect("spool");
    spool.append(&ev("a")).unwrap();
    spool.append(&ev("b")).unwrap();
    spool.append(&ev("c")).unwrap();
    assert_eq!(spool.pending_count(), 3);
    let spool2 = EventSpool::new(dir.clone(), 0).expect("reabrir");
    let all = spool2.read_all();
    let kinds: Vec<&str> = all.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(kinds, vec!["a", "b", "c"]);
    let mut spool3 = EventSpool::new(dir.clone(), 0).expect("reabrir3");
    spool3.drain_front(2).unwrap();
    assert_eq!(spool3.pending_count(), 1);
    assert_eq!(spool3.read_all()[0].kind, "c");
}

#[test]
fn spool_respeita_limite_bytes_rotacionando() {
    let dir = tmp_dir("rotate");
    let mut spool = EventSpool::new(dir.clone(), 600).expect("spool");
    for _ in 0..5 { spool.append(&ev("x")).unwrap(); }
    let size = fs::metadata(dir.join("spool.jsonl")).unwrap().len();
    assert!(size <= 900, "rotacionou: size={size}");
    assert!(!spool.read_all().is_empty());
}

#[test]
fn backoff_exponencial_com_jitter_limits() {
    let mut b = Backoff::new();
    let d1 = b.next_delay();
    let d2 = b.next_delay();
    let d3 = b.next_delay();
    assert!(d1 >= Duration::from_millis(100), "d1={d1:?}");
    assert!(d2 >= Duration::from_millis(200), "d2={d2:?}");
    assert!(d3 >= Duration::from_millis(400), "d3={d3:?}");
    for _ in 0..20 { b.next_delay(); }
    assert!(b.next_delay() <= Duration::from_secs(45));
    b.reset();
    assert_eq!(b.attempt, 0);
}

#[test]
fn platform_info_e_sensores_funcionam() {
    let info = platform_info();
    assert!(!info.os.is_empty());
    assert!(!info.fs_backend.is_empty());
    let sensors = current_sensors();
    assert!(!sensors.processes().is_empty(), "processos detetados");
    let _ = sensors.ephemeral_execs();
    let _ = sensors.connections();
}

#[test]
fn file_sensor_detecta_em_tempo_real_via_notify() {
    let dir = tmp_dir("watch");
    let mut sensor = FileSensor::new(vec![dir.clone()]).expect("sensor");
    let _ = sensor.scan();
    fs::write(dir.join("novo.txt"), b"hello").unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut found = false;
    while Instant::now() < deadline {
        if sensor.drain_events().iter().any(|c| c.path.ends_with("novo.txt")) { found = true; break; }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(found, "notify detetou criação em tempo real");
}

#[test]
fn engine_file_telemetry_prime_limpo_e_detecta() {
    let dir = tmp_dir("engine");
    let mut cfg = fcf_agent::config::AgentConfig::default();
    cfg.watch_paths = vec![dir.to_string_lossy().into_owned()];
    let state = AgentState::new(cfg, "client-p6".into(), false);
    let mut engine = EndpointSensorEngine::new(state);
    assert!(engine.collect_file_telemetry().is_empty(), "prime limpo");
    fs::write(dir.join("x.txt"), b"abc").unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut got = false;
    while Instant::now() < deadline {
        if engine.collect_file_telemetry().iter().any(|e| e.kind == "file_change") { got = true; break; }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(got, "engine emitiu file_change");
}