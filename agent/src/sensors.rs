//! Sensores de telemetria do endpoint (processos, rede, ficheiros e UEBA opt-in).

use crate::AgentState;
use fcf_core::{NormalizedEvent, Severity};
use log::{info, warn};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use sysinfo::{Networks, System};
use uuid::Uuid;

/// Profundidade máxima de varrimento do sensor de ficheiros (mantém o agente leve).
const MAX_SCAN_DEPTH: usize = 4;
/// Orçamento máximo de ficheiros analisados por ciclo do sensor de ficheiros.
const MAX_FILES_PER_SCAN: usize = 5_000;

pub struct EndpointSensorEngine {
    state: AgentState,
    sys: System,
    networks: Networks,
    file_sensor: FileSensor,
}

impl EndpointSensorEngine {
    pub fn new(state: AgentState) -> Self {
        let sys = System::new_all();
        let networks = Networks::new_with_refreshed_list();
        let file_sensor = FileSensor::new(
            state.config.watch_paths.iter().map(PathBuf::from).collect(),
        );
        Self {
            state,
            sys,
            networks,
            file_sensor,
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

        // Exemplo: recolher processos de alto uso ou suspeitos (placeholder para deteção)
        for (pid, proc) in self.sys.processes() {
            // Apenas para demonstração, geramos eventos de auditoria leve para processos
            // se necessário, ou monitorização normal.
            let name = proc.name().to_string();
            if name.contains("suspicious_malware_placeholder") {
                let mut attrs = HashMap::new();
                attrs.insert("pid".into(), pid.to_string());
                attrs.insert(
                    "executable".into(),
                    proc.exe().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default(),
                );

                events.push(NormalizedEvent {
                    event_id: Uuid::new_v4().to_string(),
                    client_id: self.state.client_id.clone(),
                    kind: "process_anomaly".into(),
                    source: format!("agent:{}", self.state.config.agent_id),
                    severity: Severity::Critical as i32,
                    attributes: attrs,
                    payload: format!("Processo suspeito detetado: {}", name),
                    ..Default::default()
                });
            }
        }

        events
    }

    /// Sensor de rede: tráfego por interface (rx/tx em bytes desde o último ciclo).
    ///
    /// Respeita a flag `monitoring.network_traffic` (INV-5): monitorização nasce
    /// DESATIVADA por predefinição e só se recolhe com opt-in explícito.
    pub fn collect_network_telemetry(&mut self) -> Vec<NormalizedEvent> {
        if !self.state.config.feature_flags.monitoring.network_traffic.enabled {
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
                ..Default::default()
            });
        }
        events
    }

    /// Sensor de ficheiros: deteta criação/alteração de ficheiros nos caminhos
    /// configurados (`watch_paths`). O primeiro varrimento apenas memoriza o
    /// estado inicial (prime) para não emitir uma rajada de eventos.
    pub fn collect_file_telemetry(&mut self) -> Vec<NormalizedEvent> {
        self.file_sensor
            .scan()
            .into_iter()
            .map(|change| {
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
                    ..Default::default()
                }
            })
            .collect()
    }

    /// Recolhe todos os sensores de sistema (processos, rede, ficheiros) de uma
    /// só vez, no schema normalizado do Passo 2 (NormalizedEvent).
    pub fn collect_all(&mut self) -> Vec<NormalizedEvent> {
        let mut events = self.collect_system_telemetry();
        events.extend(self.collect_network_telemetry());
        events.extend(self.collect_file_telemetry());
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
}

impl FileChangeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            FileChangeKind::Created => "created",
            FileChangeKind::Modified => "modified",
        }
    }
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
}

impl FileSensor {
    pub fn new(watch_paths: Vec<PathBuf>) -> Self {
        Self {
            watch_paths,
            snapshot: HashMap::new(),
            primed: false,
        }
    }

    /// Varrimento dos caminhos observados. Devolve as alterações desde o
    /// varrimento anterior (vazio no primeiro varrimento, que apenas memoriza).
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
