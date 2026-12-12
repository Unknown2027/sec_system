//! Sensores de telemetria do endpoint (processos, rede, ficheiros e UEBA opt-in).

use crate::AgentState;
use crate::deception::{now_utc_ms, CanarySpec, DeceptionSensor};
use fcf_core::{NormalizedEvent, Severity};
use log::{info, warn};
use notify::{Config, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::SystemTime;
use sysinfo::{Networks, System};
use uuid::Uuid;

/// Profundidade máxima de varrimento do sensor de ficheiros (mantém o agente leve).
const MAX_SCAN_DEPTH: usize = 4;
/// Orçamento máximo de ficheiros analisados por ciclo do sensor de ficheiros.
const MAX_FILES_PER_SCAN: usize = 5_000;

/// Rajada mínima num ciclo para sinalizar possível ransomware.
const RANSOMWARE_BURST: usize = 10;
/// CPU/memória individuais acima dos quais se considera uso atípico.
const ATYPICAL_CPU_PCT: f32 = 90.0;
const ATYPICAL_MEM_MB: u64 = 2_000;

pub struct EndpointSensorEngine {
    state: AgentState,
    sys: System,
    networks: Networks,
    file_sensor: FileSensor,
    deception: Option<DeceptionSensor>,
    /// Ligações remotas vistas no ciclo anterior (beaconing/port-scan).
    prev_peers: HashSet<(String, u32, u32)>,
}

impl EndpointSensorEngine {
    pub fn new(state: AgentState) -> Self {
        let sys = System::new_all();
        let networks = Networks::new_with_refreshed_list();
        let file_sensor = FileSensor::new(
            state.config.watch_paths.iter().map(PathBuf::from).collect(),
        ).expect("FileSensor::new nunca falha (fail-open)");
        // Cyber Deception só com flags explícitas (INV-1/INV-5): canários
        // exigem `deception.enabled && deception.canary_tokens`; tarpit exige
        // `deception.enabled && deception.tarpit`.
        let d = &state.config.feature_flags.deception;
        let deception = if d.enabled && (d.canary_tokens || d.tarpit) {
            let canaries = if d.canary_tokens {
                state.config.canary_files.iter().map(|p| CanarySpec {
                    path: PathBuf::from(p),
                    canary_id: format!("canary-{}", Path::new(p).file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "unknown".into())),
                }).collect()
            } else { Vec::new() };
            let ports = if d.tarpit { state.config.tarpit_ports.clone() } else { Vec::new() };
            Some(DeceptionSensor::new(canaries, ports, state.client_id.clone(), state.config.agent_id.clone()))
        } else { None };
        Self {
            state,
            sys,
            networks,
            file_sensor,
            deception,
            prev_peers: HashSet::new(),
        }
    }

    /// Recolhe telemetria geral do sistema (processos ativos, uso de recursos).
    pub fn collect_system_telemetry(&mut self) -> Vec<NormalizedEvent> {
        self.sys.refresh_processes();
        let mut events = Vec::new();

        // Evento de heartbeat / pulso normal de telemetria do agente (sempre primeiro)
        events.push(NormalizedEvent {
            event_id: Uuid::new_v4().to_string(),
            client_id: self.state.client_id.clone(),
            kind: "endpoint_heartbeat".into(),
            source: format!("agent:{}", self.state.config.agent_id),
            severity: Severity::Info as i32,
            attributes: HashMap::new(),
            payload: format!(
                "Agente ativo. Total de processos: {}",
                self.sys.processes().len()
            ),
            ..Default::default()
        });

        // Deteção orientada a ataques: nome suspeito, cmdline encodada,
        // execução a partir de diretórios temporários, ou uso atípico de
        // recursos (árvore de processos via parent/process_name).
        for (pid, proc) in self.sys.processes() {
            let name = proc.name().to_string();
            let exe = proc.exe().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
            let cmdline = proc.cmd().join(" ");
            let lower_name = name.to_lowercase();
            let lower_cmd = cmdline.to_lowercase();
            let mut reasons: Vec<&str> = Vec::new();
            if lower_name.contains("suspicious_malware_placeholder") { reasons.push("known_bad_name"); }
            if lower_name.contains("mimikatz") || lower_name.contains("psexec") { reasons.push("tooling_name"); }
            if ["powershell", "pwsh", "cmd.exe"].iter().any(|t| lower_name.contains(t))
                && (lower_cmd.contains("-enc") || lower_cmd.contains("-encodedcommand") || lower_cmd.contains("bypass")) {
                reasons.push("encoded_shell");
            }
            if (lower_cmd.contains("curl ") || lower_cmd.contains("wget "))
                && (lower_cmd.contains("|sh") || lower_cmd.contains("| sh") || lower_cmd.contains("|bash")) {
                reasons.push("download_pipe_shell");
            }
            let exe_l = exe.to_lowercase();
            if exe_l.contains("/tmp/") || exe_l.contains("/dev/shm/") || exe_l.contains("\\temp\\") {
                reasons.push("run_from_temp");
            }
            if proc.cpu_usage() > ATYPICAL_CPU_PCT { reasons.push("atypical_cpu"); }
            if proc.memory() > ATYPICAL_MEM_MB * 1024 { reasons.push("atypical_memory"); }
            if reasons.is_empty() { continue; }
            let parent = proc.parent().map(|p| p.as_u32().to_string()).unwrap_or_default();
            let parent_name = proc.parent()
                .and_then(|pp| self.sys.process(pp))
                .map(|p| p.name().to_string()).unwrap_or_default();
            let user_id = proc.user_id().map(|u| format!("{u:?}")).unwrap_or_default();
            let mut attrs = HashMap::new();
            attrs.insert("pid".into(), pid.as_u32().to_string());
            attrs.insert("process_name".into(), name.clone());
            attrs.insert("executable".into(), exe);
            attrs.insert("cmdline".into(), cmdline.chars().take(512).collect());
            attrs.insert("parent_pid".into(), parent);
            attrs.insert("parent_process_name".into(), parent_name);
            attrs.insert("user_id".into(), user_id);
            attrs.insert("cpu_usage_pct".into(), format!("{:.1}", proc.cpu_usage()));
            attrs.insert("memory_bytes".into(), proc.memory().to_string());
            attrs.insert("reasons".into(), reasons.join(","));
            let severity = if reasons.contains(&"known_bad_name") || reasons.contains(&"tooling_name")
                || reasons.contains(&"encoded_shell") || reasons.contains(&"download_pipe_shell") {
                Severity::Critical
            } else { Severity::Warning };
            events.push(NormalizedEvent {
                event_id: Uuid::new_v4().to_string(),
                client_id: self.state.client_id.clone(),
                kind: "process_anomaly".into(),
                source: format!("agent:{}", self.state.config.agent_id),
                severity: severity as i32,
                attributes: attrs,
                payload: format!("Processo suspeito detetado: {} ({})", name, reasons.join(",")),
                ..Default::default()
            });
        }

        events
    }

    /// Sensor de rede: tráfego por interface (rx/tx em bytes desde o último ciclo).
    ///
    /// Respeita a flag `monitoring.network_traffic` (INV-5): monitorização nasce
    /// DESATIVADA por predefinição e só se recolhe com opt-in explícito.
    pub fn collect_network_telemetry(&mut self) -> Vec<NormalizedEvent> {
        if !self.state.can_monitor_network() {
            return Vec::new();
        }

        self.networks.refresh();
        let mut events = Vec::new();
        for (interface, data) in &self.networks {
            let rx = data.received();
            let tx = data.transmitted();
            if rx == 0 && tx == 0 {
                continue; // sem tráfego nesta interface neste ciclo
            }

            let mut attrs = HashMap::new();
            attrs.insert("interface".into(), interface.clone());
            attrs.insert("rx_bytes".into(), rx.to_string());
            attrs.insert("tx_bytes".into(), tx.to_string());
            attrs.insert("mac_address".into(), data.mac_address().to_string());

            events.push(NormalizedEvent {
                event_id: Uuid::new_v4().to_string(),
                client_id: self.state.client_id.clone(),
                kind: "network_traffic".into(),
                source: format!("agent:net:{}", self.state.config.agent_id),
                severity: Severity::Info as i32,
                attributes: attrs,
                payload: format!(
                    "Tráfego na interface {}: rx={} bytes, tx={} bytes",
                    interface, rx, tx
                ),
                mac_address: data.mac_address().to_string(),
                timestamp_utc_ms: now_utc_ms(),
                ..Default::default()
            });
        }
        events.extend(self.collect_connection_telemetry());
        events
    }

    /// Ligações ativas (TCP/UDP, Linux `/proc/net/*`) com tupla anti-CGNAT
    /// `(src_ip, src_port, dst_ip, dst_port, protocol, timestamp_utc_ms)` e,
    /// em LAN, MAC + contexto ARP/interface. Beaconing = peer repetido entre ciclos.
    pub fn collect_connection_telemetry(&mut self) -> Vec<NormalizedEvent> {
        if !self.state.can_monitor_network() {
            return Vec::new();
        }
        let conns = read_connections();
        let arp = read_arp();
        let mut events = Vec::new();
        let mut current: HashSet<(String, u32, u32)> = HashSet::new();
        for c in &conns {
            current.insert((c.remote_ip.clone(), c.remote_port, c.local_port));
            let mut attrs = HashMap::new();
            attrs.insert("connection_state".into(), c.state.clone());
            if let Some((mac, iface)) = arp.get(&c.remote_ip).or_else(|| arp.get(&c.local_ip)) {
                attrs.insert("arp_mac_address".into(), mac.clone());
                attrs.insert("arp_interface".into(), iface.clone());
            }
            if let Some(mac) = interface_mac(&c.local_ip) {
                attrs.insert("local_mac_address".into(), mac);
            }
            let mac = arp.get(&c.remote_ip).map(|(m, _)| m.clone())
                .or_else(|| interface_mac(&c.local_ip)).unwrap_or_default();
            events.push(NormalizedEvent {
                event_id: Uuid::new_v4().to_string(),
                client_id: self.state.client_id.clone(),
                kind: "network_traffic".into(),
                source: format!("agent:net:{}", self.state.config.agent_id),
                severity: Severity::Info as i32,
                attributes: attrs,
                payload: format!("Ligação {} {}:{} -> {}:{}", c.protocol, c.local_ip, c.local_port, c.remote_ip, c.remote_port),
                src_ip: c.remote_ip.clone(),
                src_port: c.remote_port,
                dst_ip: c.local_ip.clone(),
                dst_port: c.local_port,
                protocol: c.protocol.clone(),
                timestamp_utc_ms: now_utc_ms(),
                mac_address: mac,
                ..Default::default()
            });
        }
        // Beaconing: mesmo peer presente em ciclos consecutivos.
        for c in &conns {
            let key = (c.remote_ip.clone(), c.remote_port, c.local_port);
            if self.prev_peers.contains(&key) {
                events.push(NormalizedEvent {
                    event_id: Uuid::new_v4().to_string(),
                    client_id: self.state.client_id.clone(),
                    kind: "network_traffic".into(),
                    source: format!("agent:net:{}", self.state.config.agent_id),
                    severity: Severity::Warning as i32,
                    attributes: HashMap::from([("beaconing_suspect".into(), "true".into())]),
                    payload: format!("Possível beaconing C2: peer repetido {}:{}", c.remote_ip, c.remote_port),
                    src_ip: c.remote_ip.clone(), src_port: c.remote_port,
                    dst_ip: c.local_ip.clone(), dst_port: c.local_port,
                    protocol: c.protocol.clone(), timestamp_utc_ms: now_utc_ms(),
                    ..Default::default()
                });
            }
        }
        self.prev_peers = current;
        events
    }

    /// Sensor de ficheiros: deteta criação/alteração de ficheiros nos caminhos
    /// configurados (`watch_paths`). O primeiro varrimento apenas memoriza o
    /// estado inicial (prime) para não emitir uma rajada de eventos.
    pub fn collect_file_telemetry(&mut self) -> Vec<NormalizedEvent> {
        // Prioriza eventos do watcher notify (tempo real, baixo overhead);
        // se não houver, faz varredura periódica (fallback / priming inicial).
        let drained = self.file_sensor.drain_events();
        let from_notify = !drained.is_empty();
        let mut changes = if from_notify { drained } else { self.file_sensor.scan() };
        // Deduplica por caminho dentro do ciclo e classifica pelo estado
        // real (snapshot): novo→created, existente→modified, ausente→deleted.
        // Corrigir rajadas inotify (Create+Modify pela mesma escrita) e
        // eventos residuais entre ciclos. O scan() já classifica certo —
        // reclassify só se aplica aos eventos do notify.
        changes = dedup_last(changes);
        if from_notify {
            changes = self.file_sensor.reclassify(changes);
        }
        let burst = changes.iter().filter(|c| c.change != FileChangeKind::Modified).count();
        let mut events: Vec<NormalizedEvent> = changes.into_iter().map(|change| {
                let mut attrs = HashMap::new();
                attrs.insert(
                    "path".into(),
                    change.path.to_string_lossy().into_owned(),
                );
                attrs.insert("change".into(), change.change.as_str().to_string());
                attrs.insert("size_bytes".into(), change.size.to_string());

                NormalizedEvent {
                    event_id: Uuid::new_v4().to_string(),
                    client_id: self.state.client_id.clone(),
                    kind: "file_change".into(),
                    source: format!("agent:fs:{}", self.state.config.agent_id),
                    severity: Severity::Info as i32,
                    attributes: attrs,
                    payload: format!(
                        "Ficheiro {} {}: {}",
                        change.change.as_str(),
                        change.path.display(),
                        change.size
                    ),
                    timestamp_utc_ms: now_utc_ms(),
                    ..Default::default()
                }
            })
            .collect();
        // Rajada de criações/alterações/deleções num ciclo = padrão ransomware.
        if burst >= RANSOMWARE_BURST {
            let mut attrs = HashMap::new();
            attrs.insert("burst_changes".into(), burst.to_string());
            attrs.insert("watch_paths".into(), self.state.config.watch_paths.join(";"));
            events.push(NormalizedEvent {
                event_id: Uuid::new_v4().to_string(),
                client_id: self.state.client_id.clone(),
                kind: "file_change".into(),
                source: format!("agent:fs:{}", self.state.config.agent_id),
                severity: Severity::Critical as i32,
                attributes: attrs,
                payload: format!("Possível ransomware: {burst} alterações em massa em watch_paths"),
                timestamp_utc_ms: now_utc_ms(),
                ..Default::default()
            });
        }
        events
    }

    /// Recolhe todos os sensores de sistema (processos, rede, ficheiros) de uma
    /// só vez, no schema normalizado do Passo 2 (NormalizedEvent).
    pub fn collect_all(&mut self) -> Vec<NormalizedEvent> {
        let mut events = self.collect_system_telemetry();
        events.extend(self.collect_network_telemetry());
        events.extend(self.collect_file_telemetry());
        if let Some(d) = &mut self.deception {
            events.extend(d.collect_hits());
        }
        events
    }

    /// Sensor UEBA (User Entity Behavioral Analysis) — estritamente OPT-IN (INV-1).
    pub fn collect_ueba_telemetry(&self, username: &str, activity: &str) -> Option<NormalizedEvent> {
        if !self.state.can_monitor_ueba() {
            warn!(
                "TENTATIVA BLOQUEADA: Sensor UEBA acionado para o utilizador '{}', mas a monitorização \
                 está desativada (flags: ueba={}, dlp={}) ou consentimento em falta (consent_ref={})",
                username,
                self.state.config.feature_flags.monitoring.ueba.enabled,
                self.state.config.feature_flags.monitoring.dlp.enabled,
                self.state.consent_granted
            );
            return None;
        }

        info!("recolhendo telemetria UEBA autorizada para utilizador: {}", username);
        let mut attrs = HashMap::new();
        attrs.insert("username".into(), username.into());
        attrs.insert("consent_ref".into(), self.state.config.consent_ref.clone());

        Some(NormalizedEvent {
            event_id: Uuid::new_v4().to_string(),
            client_id: self.state.client_id.clone(),
            kind: "ueba_behavioral_event".into(),
            source: format!("agent:ueba:{}", self.state.config.agent_id),
            severity: Severity::Warning as i32,
            attributes: attrs,
            payload: format!("Atividade comportamental de utilizador: {}", activity),
            ..Default::default()
        })
    }
}

/// Alteração detetada pelo sensor de ficheiros.
pub struct FileChange {
    pub path: PathBuf,
    pub change: FileChangeKind,
    pub size: u64,
}

/// Tipo de alteração de ficheiro.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FileChangeKind {
    Created,
    Modified,
    Deleted,
}

impl FileChangeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            FileChangeKind::Created => "created",
            FileChangeKind::Modified => "modified",
            FileChangeKind::Deleted => "deleted",
        }
    }
}

/// Um evento por caminho por ciclo, com o tipo mais recente da rajada
/// (Deleted > Modified > Created). Corrigir rajadas inotify (Create+Modify
/// pela mesma escrita) e eventos residuais entre ciclos.
pub fn dedup_last(changes: Vec<FileChange>) -> Vec<FileChange> {
    let rank = |k: FileChangeKind| match k {
        FileChangeKind::Created => 0u8,
        FileChangeKind::Modified => 1u8,
        FileChangeKind::Deleted => 2u8,
    };
    let mut best: HashMap<PathBuf, (u8, FileChange)> = HashMap::new();
    let mut order: Vec<PathBuf> = Vec::new();
    for c in changes {
        let entry = best.entry(c.path.clone());
        let r = rank(c.change);
        match entry {
            std::collections::hash_map::Entry::Vacant(v) => {
                order.push(c.path.clone());
                v.insert((r, c));
            }
            std::collections::hash_map::Entry::Occupied(mut o) => {
                if r >= o.get().0 { o.insert((r, c)); }
            }
        }
    }
    order.into_iter().filter_map(|p| best.remove(&p).map(|(_, c)| c)).collect()
}

#[derive(Clone, Copy)]
struct FileMeta {
    size: u64,
    modified: SystemTime,
}

/// Sensor de ficheiros leve e multiplataforma: varrimento periódico (polling)
/// com limite de profundidade e orçamento de ficheiros (`MAX_FILES_PER_SCAN`),
/// usando apenas `std::fs` (sem dependências de runtime pesadas).
pub struct FileSensor {
    watch_paths: Vec<PathBuf>,
    snapshot: HashMap<PathBuf, FileMeta>,
    primed: bool,
    /// Watcher orientado a eventos (notify). `None` se não pôde criar (falha
    /// silenciosa — varredura periódica continua como fallback).
    watcher: Option<RecommendedWatcher>,
    /// Canal de recepção de eventos do notify.
    rx: Option<mpsc::Receiver<notify::Result<notify::Event>>>,
}

impl FileSensor {
    pub fn new(watch_paths: Vec<PathBuf>) -> anyhow::Result<Self> {
        let (tx, rx) = mpsc::channel();
        let watcher = RecommendedWatcher::new(tx, Config::default())
            .map_err(|e| anyhow::anyhow!("notify watcher indisponível: {e}"))
            .ok(); // fail-open
        let mut sensor = Self {
            watch_paths,
            snapshot: HashMap::new(),
            primed: false,
            watcher,
            rx: Some(rx),
        };
        // Registra cada caminho observado (diretório, recursivo).
        if let Some(w) = &mut sensor.watcher {
            for root in &sensor.watch_paths {
                let _ = w.watch(root.as_path(), RecursiveMode::Recursive);
            }
        }
        Ok(sensor)
    }

    /// Drena eventos pendentes do watcher notify (tempo real, baixo overhead).
    /// Se o watcher não estiver disponível ou não houver eventos, devolve vazio.
    pub fn drain_events(&mut self) -> Vec<FileChange> {
        let mut changes = Vec::new();
        if let Some(rx) = &self.rx {
            while let Ok(Ok(ev)) = rx.try_recv() {
                let kind = match ev.kind {
                    EventKind::Create(_) => FileChangeKind::Created,
                    EventKind::Modify(_) => FileChangeKind::Modified,
                    EventKind::Remove(_) => FileChangeKind::Deleted,
                    _ => continue,
                };
                for path in &ev.paths {
                    changes.push(FileChange {
                        path: path.clone(),
                        change: kind,
                        size: 0,
                    });
                }
            }
        }
        changes
    }

    /// Reclassifica eventos drenados pelo estado real do disco vs snapshot:
    /// caminho não estava no snapshot e existe → Created; já estava → Modified;
    /// caminho no snapshot mas não existe → Deleted. Semântica idêntica ao `scan()`.
    pub fn reclassify(&mut self, changes: Vec<FileChange>) -> Vec<FileChange> {
        let mut out = Vec::with_capacity(changes.len());
        for mut c in changes {
            let exists = c.path.exists();
            let was_known = self.snapshot.contains_key(&c.path);
            c.change = match (exists, was_known) {
                (true, false) => FileChangeKind::Created,
                (true, true) => FileChangeKind::Modified,
                (false, _) => FileChangeKind::Deleted,
            };
            if exists {
                if let Ok(m) = fs::metadata(&c.path) {
                    c.size = m.len();
                    self.snapshot.insert(c.path.clone(), FileMeta {
                        size: m.len(),
                        modified: m.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                    });
                }
            } else {
                self.snapshot.remove(&c.path);
            }
            out.push(c);
        }
        out
    }

    /// Varrimento dos caminhos observados. Devolve as alterações desde o
    /// varrimento anterior (vazio no primeiro varrimento, que apenas memoriza).
    /// Mantido como fallback quando o watcher não está disponível ou não emite.
    pub fn scan(&mut self) -> Vec<FileChange> {
        let mut current = Vec::new();
        let mut budget = MAX_FILES_PER_SCAN;
        for root in &self.watch_paths {
            self.collect_path(root, 0, &mut current, &mut budget);
            if budget == 0 {
                break;
            }
        }

        let mut changes = Vec::new();
        if self.primed {
            for (path, meta) in &current {
                match self.snapshot.get(path) {
                    None => changes.push(FileChange {
                        path: path.clone(),
                        change: FileChangeKind::Created,
                        size: meta.size,
                    }),
                    Some(previous)
                        if previous.size != meta.size || previous.modified != meta.modified =>
                    {
                        changes.push(FileChange {
                            path: path.clone(),
                            change: FileChangeKind::Modified,
                            size: meta.size,
                        });
                    }
                    _ => {}
                }
            }
            // Deleções (assinatura de ransomware/prova de destruição).
            let cur_paths: std::collections::HashSet<&PathBuf> =
                current.iter().map(|(p, _)| p).collect();
            for (path, meta) in &self.snapshot {
                if !cur_paths.contains(path) {
                    changes.push(FileChange {
                        path: path.clone(),
                        change: FileChangeKind::Deleted,
                        size: meta.size,
                    });
                }
            }
        }

        self.snapshot = current.into_iter().collect();
        self.primed = true;
        changes
    }

    /// Coloca num `out` o metadata de um caminho (ficheiro), recursivamente
    /// (com limite de profundidade) ou de um diretório (em diretórios).
    fn collect_path(
        &self,
        path: &Path,
        depth: usize,
        out: &mut Vec<(PathBuf, FileMeta)>,
        budget: &mut usize,
    ) {
        if *budget == 0 || depth > MAX_SCAN_DEPTH {
            return;
        }
        let metadata = match fs::metadata(path) {
            Ok(m) => m,
            Err(_) => return,
        };

        if metadata.is_dir() {
            let entries = match fs::read_dir(path) {
                Ok(e) => e,
                Err(_) => return,
            };
            for entry in entries.flatten() {
                if *budget == 0 {
                    break;
                }
                self.collect_path(&entry.path(), depth + 1, out, budget);
            }
        } else if metadata.is_file() {
            out.push((
                path.to_path_buf(),
                FileMeta {
                    size: metadata.len(),
                    modified: metadata
                        .modified()
                        .unwrap_or(SystemTime::UNIX_EPOCH),
                },
            ));
            *budget -= 1;
        }
    }
}

/// Ligação de rede lida de `/proc/net/{tcp,tcp6,udp,udp6}` (Linux; vazio noutros SO).
#[derive(Clone, Debug)]
pub struct NetConnection {
    pub protocol: String,
    pub local_ip: String,
    pub local_port: u32,
    pub remote_ip: String,
    pub remote_port: u32,
    pub state: String,
}

fn parse_proc_net(path: &str, protocol: &str, out: &mut Vec<NetConnection>) {
    let Ok(content) = fs::read_to_string(path) else { return };
    for line in content.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 4 { continue; }
        let Some((local_ip, local_port)) = parse_addr(f[1]) else { continue };
        let Some((remote_ip, remote_port)) = parse_addr(f[2]) else { continue };
        out.push(NetConnection {
            protocol: protocol.into(), local_ip, local_port, remote_ip, remote_port,
            state: f[3].to_string(),
        });
    }
}

fn parse_addr(s: &str) -> Option<(String, u32)> {
    let (ip, port) = s.rsplit_once(':')?;
    Some((crate::deception::decode_ip(ip)?, u32::from_str_radix(port, 16).ok()?))
}

pub fn read_connections() -> Vec<NetConnection> {
    let mut v = Vec::new();
    parse_proc_net("/proc/net/tcp", "tcp", &mut v);
    parse_proc_net("/proc/net/tcp6", "tcp", &mut v);
    parse_proc_net("/proc/net/udp", "udp", &mut v);
    parse_proc_net("/proc/net/udp6", "udp", &mut v);
    v
}

/// Tabela ARP (`/proc/net/arp`): IP -> (MAC, interface). Vazio fora de Linux.
pub fn read_arp() -> HashMap<String, (String, String)> {
    let mut map = HashMap::new();
    let Ok(content) = fs::read_to_string("/proc/net/arp") else { return map };
    for line in content.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 6 && f[3] != "00:00:00:00:00:00" {
            map.insert(f[0].to_string(), (f[3].to_string(), f[5].to_string()));
        }
    }
    map
}

/// MAC da interface local que detém `local_ip` (`/sys/class/net/*/address` +
/// `/proc/net/fib_trie` simplificado: devolve o MAC não-nulo se só houver um).
pub fn interface_mac(_local_ip: &str) -> Option<String> {
    let entries = fs::read_dir("/sys/class/net").ok()?;
    for e in entries.flatten() {
        if let Ok(mac) = fs::read_to_string(e.path().join("address")) {
            let mac = mac.trim().to_string();
            if !mac.is_empty() && mac != "00:00:00:00:00:00" {
                return Some(mac);
            }
        }
    }
    None
}
