//! Camada de Atuadores (dry-run por defeito + execução real reversível).
//!
//! **Regra de segurança obrigatória (INV-2, fail-closed):** o atuador só
//! aceita executar (mesmo em dry-run) ordens vinculadas a um `decision_id`
//! com assinatura criptográfica válida emitida pelo `fcf-core` — rejeitando
//! (e auditando) qualquer comando não assinado ou com `decision_id` ausente.
//! A verificação acontece **antes** de qualquer chamada ao SO.
//!
//! Prompt 5: com `dry_run == false` (ordem `auto_contain` do Core) **e**
//! trava local `actuators_dry_run == false` na config, as operações são
//! delegadas a [`crate::os_actuator::OsActuator`] (Linux real ou mock); o
//! inverso mantém o comportamento legado de registo. Toda a execução real
//! fica no ledger com reversor tipado + expiração (TTL): rollback manual
//! (kill-switch via `rollback_action`), por expiração ou `rollback_all`.

use crate::os_actuator::{OsActuator, OsOutcome};
use crate::AgentState;
use fcf_core::signing::DecisionSigner;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Ação suportada pelo atuador.
#[derive(Clone, Debug, PartialEq)]
pub enum ActuatorAction {
    BlockIp(String),
    BlockPort(String),
    IsolateInterface(String),
    SuspendProcess(String),
    KillProcess(String),
    QuarantineProcess(String),
    TarpitSlowResponse(String),
    CaptureForensicSnapshot(String),
    TraceOrigin(String),
}

impl ActuatorAction {
    pub fn name(&self) -> &'static str {
        match self {
            ActuatorAction::BlockIp(_) => "block_ip",
            ActuatorAction::BlockPort(_) => "block_port",
            ActuatorAction::IsolateInterface(_) => "isolate_interface",
            ActuatorAction::SuspendProcess(_) => "suspend_process",
            ActuatorAction::KillProcess(_) => "kill_process",
            ActuatorAction::QuarantineProcess(_) => "quarantine_process",
            ActuatorAction::TarpitSlowResponse(_) => "tarpit_slow_response",
            ActuatorAction::CaptureForensicSnapshot(_) => "capture_forensic_snapshot",
            ActuatorAction::TraceOrigin(_) => "trace_origin",
        }
    }

    /// Nome canónico Core (`ContainmentActionRequest.action_type`).
    pub fn core_name(&self) -> &'static str {
        match self {
            ActuatorAction::BlockIp(_) => "block_ip",
            ActuatorAction::BlockPort(_) => "isolate_endpoint",
            ActuatorAction::IsolateInterface(_) => "isolate_endpoint",
            ActuatorAction::SuspendProcess(_) | ActuatorAction::KillProcess(_) | ActuatorAction::QuarantineProcess(_) => "kill_and_quarantine",
            ActuatorAction::TarpitSlowResponse(_) => "activate_tarpit",
            ActuatorAction::CaptureForensicSnapshot(_) => "capture_forensic_snapshot",
            ActuatorAction::TraceOrigin(_) => "trace_c2_origin",
        }
    }

    /// Aceita o nome canónico do Core e os sinónimos locais históricos.
    pub fn parse(name: &str, target: &str) -> Option<Self> {
        Some(match name {
            "block_ip" | "block_host" => ActuatorAction::BlockIp(target.to_string()),
            "block_port" => ActuatorAction::BlockPort(target.to_string()),
            "isolate_interface" => ActuatorAction::IsolateInterface(target.to_string()),
            "suspend_process" => ActuatorAction::SuspendProcess(target.to_string()),
            "kill_process" => ActuatorAction::KillProcess(target.to_string()),
            "quarantine_process" => ActuatorAction::QuarantineProcess(target.to_string()),
            "tarpit_slow_response" | "activate_tarpit" => ActuatorAction::TarpitSlowResponse(target.to_string()),
            "capture_forensic_snapshot" => ActuatorAction::CaptureForensicSnapshot(target.to_string()),
            "trace_origin" | "trace_c2_origin" => ActuatorAction::TraceOrigin(target.to_string()),
            "isolate_endpoint" => ActuatorAction::IsolateInterface(target.to_string()),
            "kill_and_quarantine" => ActuatorAction::QuarantineProcess(target.to_string()),
            _ => return None,
        })
    }
}

/// Ordem de atuador entregue ao agente (vinculada à decisão assinada do Core).
#[derive(Clone, Debug)]
pub struct ActuatorRequest {
    pub action: ActuatorAction,
    pub action_id: String,
    pub decision_id: String,
    /// Tenant + evento vinculados à assinatura (anti-replay/tamper).
    pub client_id: String,
    pub event_id: String,
    pub decision_signature: String,
    /// Prompt 5: parâmetros da ordem (pid, start_time, ttl_seconds...).
    pub params: HashMap<String, String>,
    /// Prompt 5: TTL efetivo (0 = sem TTL explícito).
    pub ttl_seconds: i64,
    /// Prompt 5: expiração absoluta epoch ms (0 = sem expiração).
    pub expires_at_ms: i64,
    /// Prompt 5: true = só registo (dry-run); false = executar de facto.
    /// Default seguro: pedidos à mão nascem dry-run — nunca real por omissão.
    pub dry_run: bool,
    /// Prompt 5: quando preenchido, é uma ordem de kill-switch que reverte
    /// a atuação `rollback_of` em vez de executar uma ação nova.
    pub rollback_of: String,
}

impl Default for ActuatorRequest {
    fn default() -> Self {
        Self {
            action: ActuatorAction::BlockIp(String::new()),
            action_id: String::new(),
            decision_id: String::new(),
            client_id: String::new(),
            event_id: String::new(),
            decision_signature: String::new(),
            params: HashMap::new(),
            ttl_seconds: 0,
            expires_at_ms: 0,
            dry_run: true,
            rollback_of: String::new(),
        }
    }
}

/// Resultado da execução (ou rejeição) de uma ordem.
#[derive(Clone, Debug)]
pub struct ActuatorOutcome {
    pub action_id: String,
    pub decision_id: String,
    pub status: ActuatorStatus,
    pub dry_run: bool,
    pub rollback_plan: Vec<String>,
    pub rejection_reason: Option<String>,
    /// Prompt 5: detalhe da operação de SO (ou motivo da falha).
    pub detail: String,
    /// Prompt 5: artefacto produzido (forense/quarentena), quando aplicável.
    pub artifact_path: Option<PathBuf>,
    /// Prompt 5: SHA-256 do artefacto, quando aplicável.
    pub sha256: Option<String>,
    /// Prompt 5: expiração aplicada (epoch ms; 0 = sem expiração).
    pub expires_at_ms: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub enum ActuatorStatus {
    DryRunRecorded,
    Executed,
    /// Ordem inválida/não assinada — rejeitada fail-closed (INV-2).
    Rejected,
    /// Assinatura válida mas a operação de SO falhou.
    Failed,
    /// Ordem de kill-switch que reverteu uma atuação anterior.
    RolledBack,
    /// Prompt 5 (fecho): `action_id` já processado (ledger/dedup persistido)
    /// — re-entrega do Core suprimida SEM tocar no SO (idempotente).
    DuplicateSuppressed,
}

/// Reversor tipado de uma atuação real (o que desfazer no SO, exatamente).
/// `Serialize`/`Deserialize`: o ledger durável (Prompt 5 fecho) persiste o
/// reversor para poder reverter/TTL após restart sem reconstruir contexto.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", content = "v", rename_all = "snake_case")]
pub enum Reverser {
    UnblockIp(String),
    UnblockPort(String, String),
    DeisolateInterface(String),
    ResumeProcess(u32, u64),
    NoOp(String),
    Dequarantine(PathBuf),
    DiscardSnapshot(PathBuf),
}

/// Verificador de assinaturas de decisão (testável/injetável).
pub trait ActuatorSignatureVerifier: Send + Sync {
    fn verify_decision(&self, decision_id: &str, client_id: &str, event_id: &str, signature_hex: &str) -> bool;
    /// `true` apenas com chave real configurada (fail-closed em produção).
    fn is_configured(&self) -> bool { true }
}

/// Verificador HMAC real do Core (`decision|id|client|event`).
pub struct CoreDecisionVerifier(pub DecisionSigner);

impl CoreDecisionVerifier {
    /// Chave via env `FCF_DECISION_HMAC_KEY` (mesma do Core).
    pub fn from_env() -> Self { Self(DecisionSigner::from_env()) }
    pub fn from_key(key: &[u8]) -> Self { Self(DecisionSigner::from_key(key)) }
}

impl ActuatorSignatureVerifier for CoreDecisionVerifier {
    fn verify_decision(&self, decision_id: &str, client_id: &str, event_id: &str, signature_hex: &str) -> bool {
        // Fail-closed: sem chave configurada NUNCA aceita, mesmo com assinatura vazia
        // (ao contrário de `DecisionSigner::disabled()` de dev).
        self.0.is_configured()
            && self.0.verify_decision(decision_id, client_id, event_id, signature_hex)
    }
    fn is_configured(&self) -> bool { self.0.is_configured() }
}

fn default_true_bool() -> bool { true }

/// Entrada do ledger de reversibilidade (Prompt 5): reversor tipado +
/// expiração para desfazer no SO sem reconstruir contexto.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub action_id: String,
    pub action_name: String,
    pub rollback_plan: Vec<String>,
    pub reverser: Option<Reverser>,
    pub expires_at_ms: i64,
    pub decision_id: String,
    /// Prompt 5 (fecho): true = entrada REAL (reversor executado no SO);
    /// false = registo dry-run legado. Persistido para restaurar com
    /// fidelidade (um restart nunca promove dry-run a real nem vice-versa).
    #[serde(default = "default_true_bool")]
    pub real: bool,
}

/// Estado durável do ledger do atuador (Prompt 5 fecho): entradas ativas +
/// conjunto de `action_id`s já processados (dedup anti-replay pós-restart).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LedgerState {
    pub entries: Vec<LedgerEntry>,
    /// `action_id`s executados/registados (inclui já revertidos): uma
    /// re-entrega do Core é suprimida sem tocar no SO.
    #[serde(default)]
    pub executed_ids: HashSet<String>,
}

/// Ficheiro de estado por omissão sob `spool_dir` (ou `ledger_state_path`).
pub fn default_ledger_path(state: &AgentState) -> PathBuf {
    let explicit = state.config.ledger_state_path.trim();
    if !explicit.is_empty() {
        return PathBuf::from(explicit);
    }
    PathBuf::from(&state.config.spool_dir).join("actuator_ledger.json")
}

/// Executor de atuadores do agente (dry-run por defeito, ledger INV-3).
pub struct ActuatorExecutor {
    state: AgentState,
    verifier: Arc<dyn ActuatorSignatureVerifier>,
    /// Trava-mestra local (config `actuators_dry_run`): true = nunca toca no SO.
    dry_run: bool,
    /// Operações de SO (Linux real em produção; mock em testes).
    os: Arc<dyn OsActuator>,
    ledger: Vec<LedgerEntry>,
    /// Prompt 5 (fecho): `action_id`s já processados (dedup persistido).
    executed_ids: HashSet<String>,
    /// Prompt 5 (fecho): ficheiro durável do ledger (None = só memória,
    /// usado por testes que não querem tocar no disco partilhado).
    ledger_path: Option<PathBuf>,
    /// Auditoria de rejeições (ação, decision_id, motivo).
    rejections: Vec<(String, String, String)>,
    /// Auditoria de falhas de SO (ação, decision_id, erro).
    failures: Vec<(String, String, String)>,
    /// Prompt 5: re-aplicações de reversão por TTL/kill-switch (auditoria).
    pub rolled_back_log: Vec<(String, String)>,
}

impl ActuatorExecutor {
    pub fn new(
        state: AgentState,
        verifier: Arc<dyn ActuatorSignatureVerifier>,
        dry_run: bool,
    ) -> Self {
        let ledger_path = default_ledger_path(&state);
        let mut e = Self {
            state,
            verifier,
            dry_run,
            os: Arc::new(crate::os_actuator::LinuxOsActuator::new()),
            ledger: Vec::new(),
            executed_ids: HashSet::new(),
            ledger_path: Some(ledger_path),
            rejections: Vec::new(),
            failures: Vec::new(),
            rolled_back_log: Vec::new(),
        };
        e.load_ledger();
        e
    }

    /// Prompt 5: construtor SEM ledger em disco (testes com mock: cada
    /// executor é isolado, sem partilhar `/var/lib/fcf/spool`).
    pub fn with_os(
        state: AgentState,
        verifier: Arc<dyn ActuatorSignatureVerifier>,
        dry_run: bool,
        os: Arc<dyn OsActuator>,
    ) -> Self {
        // `new` tentaria carregar o ficheiro do spool partilhado; limpar e
        // repor em memória-apenas antes de qualquer uso é suficiente porque
        // nenhum `execute` corre entre construção e esta limpeza.
        let mut e = Self::new(state, verifier, dry_run);
        e.os = os;
        e.ledger.clear();
        e.executed_ids.clear();
        e.ledger_path = None;
        e
    }

    /// Prompt 5 (fecho): construtor com atuador injetado E ledger durável
    /// explícito (integração/restart em testes).
    pub fn with_os_and_ledger(
        state: AgentState,
        verifier: Arc<dyn ActuatorSignatureVerifier>,
        dry_run: bool,
        os: Arc<dyn OsActuator>,
        ledger_path: PathBuf,
    ) -> Self {
        let mut e = Self::new(state, verifier, dry_run);
        e.os = os;
        e.ledger_path = Some(ledger_path);
        e.ledger.clear();
        e.executed_ids.clear();
        e.load_ledger();
        e
    }

    /// Carrega o estado durável (best-effort: ficheiro ausente/corrompido =
    /// ledger vazio com aviso — nunca inventa reversores).
    fn load_ledger(&mut self) {
        let Some(path) = self.ledger_path.clone() else { return };
        match std::fs::read_to_string(&path) {
            Ok(raw) if !raw.trim().is_empty() => match serde_json::from_str::<LedgerState>(&raw) {
                Ok(st) => {
                    self.ledger = st.entries;
                    self.executed_ids = st.executed_ids;
                    for e in &self.ledger {
                        self.executed_ids.insert(e.action_id.clone());
                    }
                    log::info!(
                        "ledger durável restaurado: {} entrada(s), {} action_id(s) processado(s) ({})",
                        self.ledger.len(), self.executed_ids.len(), path.display()
                    );
                }
                Err(e) => log::warn!("ledger durável ilegível ({}): {e} — a começar vazio", path.display()),
            },
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => log::warn!("ledger durável não lido ({}): {e}", path.display()),
        }
    }

    /// Persiste ledger + dedup de forma atómica (tmp + fsync + rename +
    /// fsync do diretório). Best-effort com auditoria: uma falha de disco
    /// não desfaz a atuação já feita no SO, mas fica registada ruidosamente.
    pub fn persist_ledger(&self) {
        let Some(path) = &self.ledger_path else { return };
        let state = LedgerState {
            entries: self.ledger.clone(),
            executed_ids: self.executed_ids.clone(),
        };
        let body = match serde_json::to_string_pretty(&state) {
            Ok(b) => b,
            Err(e) => {
                log::warn!("ledger: serialização falhou: {e}");
                return;
            }
        };
        let tmp = path.with_extension("json.tmp");
        if let Some(parent) = path.parent() {
            if let Err(e) = std::fs::create_dir_all(parent) {
                log::warn!("ledger: criar {} falhou: {e}", parent.display());
                return;
            }
        }
        let write_res = (|| -> anyhow::Result<()> {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(body.as_bytes())?;
            f.sync_all()?;
            std::fs::rename(&tmp, path)?;
            if let Some(parent) = path.parent() {
                let _ = std::fs::File::open(parent).and_then(|d| d.sync_all());
            }
            Ok(())
        })();
        if let Err(e) = write_res {
            log::warn!("ledger: persistência em {} falhou: {e:#}", path.display());
        }
    }

    pub fn ledger_entries(&self) -> &[LedgerEntry] { &self.ledger }
    pub fn ledger_path(&self) -> Option<&Path> { self.ledger_path.as_deref() }
    pub fn has_executed(&self, action_id: &str) -> bool {
        self.executed_ids.contains(action_id.trim())
    }

    pub fn local_dry_run(&self) -> bool { self.dry_run }

    fn isolate_whitelist(&self) -> Vec<String> {
        self.state.config.isolate_whitelist.clone()
    }

    fn quarantine_dir(&self) -> PathBuf {
        PathBuf::from(&self.state.config.quarantine_dir)
    }

    fn forensic_spool_dir(&self) -> PathBuf {
        let q = self.quarantine_dir();
        match q.parent() {
            Some(p) => p.join("forensic_spool"),
            None => PathBuf::from("/tmp/fcf_forensic_spool"),
        }
    }

    fn resolve_pid(&self, target: &str, params: &HashMap<String, String>) -> anyhow::Result<(u32, u64)> {
        let raw = params.get("pid").cloned().unwrap_or_else(|| target.to_string());
        let pid: u32 = raw.trim().parse()
            .map_err(|_| anyhow::anyhow!("pid inválido: '{raw}'"))?;
        let start_time: u64 = params.get("start_time")
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or_else(|| crate::os_actuator::proc_start_time(pid).unwrap_or(0));
        Ok((pid, start_time))
    }


    /// Prompt 5: dispatch real para o SO. Devolve (reversor, plano, outcome).
    /// Erros de SO propagam — o caller faz rollback-on-error quando aplicável.
    fn dispatch_real(
        &self,
        req: &ActuatorRequest,
    ) -> anyhow::Result<(Reverser, Vec<String>, OsOutcome)> {
        let os = self.os.as_ref();
        match &req.action {
            ActuatorAction::BlockIp(ip) => {
                let out = os.block_ip(ip)?;
                Ok((Reverser::UnblockIp(ip.clone()), vec![format!("unblock_ip:{ip}")], out))
            }
            ActuatorAction::BlockPort(target) => {
                // target pode ser "80", "80/tcp" ou "host:80".
                let port_part = target.rsplit(':').next().unwrap_or(target.as_str());
                let (port, proto) = match port_part.split_once('/') {
                    Some((p, pr)) => (p.to_string(), pr.to_string()),
                    None => (port_part.to_string(), "tcp".to_string()),
                };
                let proto = if proto.is_empty() { "tcp".into() } else { proto };
                let out = os.block_port(&port, &proto)?;
                Ok((
                    Reverser::UnblockPort(port.clone(), proto.clone()),
                    vec![format!("unblock_port:{port}/{proto}")],
                    out,
                ))
            }
            ActuatorAction::IsolateInterface(iface) => {
                let wl = self.isolate_whitelist();
                let out = os.isolate_interface(iface, &wl)?;
                Ok((
                    Reverser::DeisolateInterface(iface.clone()),
                    vec![format!("deisolate_interface:{iface}")],
                    out,
                ))
            }
            ActuatorAction::SuspendProcess(t) => {
                let (pid, st) = self.resolve_pid(t, &req.params)?;
                let out = os.suspend_process(pid, st)?;
                Ok((Reverser::ResumeProcess(pid, st), vec![format!("resume_process:{pid}")], out))
            }
            ActuatorAction::KillProcess(t) => {
                let (pid, st) = self.resolve_pid(t, &req.params)?;
                let out = os.kill_process(pid, st)?;
                Ok((Reverser::NoOp(format!("processo {pid} terminado (sem reversão possível)")), vec![format!("kill_process:{pid} (irreversível)")], out))
            }
            ActuatorAction::QuarantineProcess(t) => {
                let (pid, st) = self.resolve_pid(t, &req.params)?;
                let qdir = self.quarantine_dir();
                let out = os.quarantine_process(pid, st, &qdir)?;
                let sidecar = out.artifact_path.clone()
                    .unwrap_or_else(|| qdir.join(format!("{pid}.meta.json")));
                Ok((Reverser::Dequarantine(sidecar), vec![format!("dequarantine_process:{pid}")], out))
            }
            ActuatorAction::CaptureForensicSnapshot(case) => {
                let spool = self.forensic_spool_dir();
                let out = os.capture_forensic_snapshot(case, &spool)?;
                let path = out.artifact_path.clone().unwrap_or_else(|| spool.join("snapshot.json"));
                Ok((Reverser::DiscardSnapshot(path), vec![format!("discard_snapshot:{case}")], out))
            }
            ActuatorAction::TarpitSlowResponse(t) => {
                // Tarpit real é gerido pelo TarpitListener (deception.rs) via
                // política sincronizada; aqui regista-se apenas a intenção.
                Ok((Reverser::NoOp(format!("tarpit gerido por listener: {t}")), vec![format!("stop_tarpit:{t}")], OsOutcome::default()))
            }
            ActuatorAction::TraceOrigin(t) => {
                Ok((Reverser::NoOp(format!("trace apenas observacional: {t}")), vec![format!("stop_tracing:{t}")], OsOutcome::default()))
            }
        }
    }


    /// Prompt 5: executa (ou planeia, em dry-run) uma ordem.
    /// REJEITA (fail-closed, INV-2) sem `decision_id`, sem assinatura ou com
    /// assinatura inválida — **antes** de qualquer chamada ao SO. Ordem
    /// kill-switch (`rollback_of` preenchido) reverte a atuação indicada.
    /// Real apenas com `!req.dry_run && !self.dry_run` (Core + config local).
    pub fn execute(&mut self, req: &ActuatorRequest) -> ActuatorOutcome {
        // --- INV-2 fail-closed (antes de tudo, inclusive do SO) ------------
        if req.decision_id.trim().is_empty() {
            return self.reject(req, "decision_id_missing");
        }
        if req.decision_signature.trim().is_empty() {
            return self.reject(req, "signature_missing");
        }
        if !self.verifier.is_configured() {
            return self.reject(req, "signer_not_configured");
        }
        if !self.verifier.verify_decision(
            req.decision_id.trim(), req.client_id.trim(), req.event_id.trim(),
            req.decision_signature.trim(),
        ) {
            return self.reject(req, "signature_invalid");
        }

        // --- Prompt 5 (fecho): dedup anti-replay ---------------------------
        // Um `action_id` já processado (ledger restaurado ou execução
        // anterior nesta vida do processo) NÃO volta a tocar no SO: a
        // re-entrega do Core (restart de qualquer lado) é no-op auditado.
        // Exceção: ordens kill-switch têm action_id próprio e tratam-se
        // abaixo (idempotentes por natureza).
        if req.rollback_of.trim().is_empty() {
            let aid = req.action_id.trim();
            if !aid.is_empty() && self.executed_ids.contains(aid) {
                let cur = self.ledger.iter().find(|e| e.action_id == aid);
                let (status, dry, plan, detail) = match cur {
                    Some(e) if e.real => (
                        ActuatorStatus::DuplicateSuppressed,
                        false,
                        e.rollback_plan.clone(),
                        "duplicado suprimido: ação já executada e no ledger (sem tocar no SO)".to_string(),
                    ),
                    Some(_) => (
                        ActuatorStatus::DuplicateSuppressed,
                        true,
                        cur.unwrap().rollback_plan.clone(),
                        "duplicado suprimido: ação já registada em dry-run".to_string(),
                    ),
                    None => (
                        ActuatorStatus::DuplicateSuppressed,
                        self.dry_run,
                        Vec::new(),
                        "duplicado suprimido: action_id já processado (revertido/expirado)".to_string(),
                    ),
                };
                log::info!("atuador: duplicado suprimido {} ({})", req.action.name(), detail);
                return ActuatorOutcome {
                    action_id: req.action_id.clone(),
                    decision_id: req.decision_id.clone(),
                    status,
                    dry_run: dry,
                    rollback_plan: plan,
                    rejection_reason: None,
                    detail,
                    artifact_path: None,
                    sha256: None,
                    expires_at_ms: cur.map(|e| e.expires_at_ms).unwrap_or(0),
                };
            }
        }

        // --- Kill-switch (Prompt 5 Req. 4): reverter atuação anterior -----
        if !req.rollback_of.trim().is_empty() {
            let target = req.rollback_of.trim().to_string();
            let done = self.rollback_action_internal(&target);
            return ActuatorOutcome {
                action_id: req.action_id.clone(),
                decision_id: req.decision_id.clone(),
                status: ActuatorStatus::RolledBack,
                dry_run: self.dry_run,
                rollback_plan: if done { vec![format!("rolled_back:{target}")] } else { vec![] },
                rejection_reason: None,
                detail: if done {
                    format!("kill-switch aplicado a {target}")
                } else {
                    format!("nada para reverter ({target} já revertida ou desconhecida)")
                },
                artifact_path: None,
                sha256: None,
                expires_at_ms: 0,
            };
        }

        let want_real = !req.dry_run && !self.dry_run;
        if !want_real {
            // Legado/dry-run: regista plano, nunca toca no SO.
            let plan = self.rollback_plan(&req.action);
            self.ledger.push(LedgerEntry {
                action_id: req.action_id.clone(),
                action_name: req.action.name().to_string(),
                rollback_plan: plan.clone(),
                reverser: None,
                expires_at_ms: 0,
                decision_id: req.decision_id.clone(),
                real: false,
            });
            if !req.action_id.trim().is_empty() {
                self.executed_ids.insert(req.action_id.clone());
            }
            self.persist_ledger();
            return ActuatorOutcome {
                action_id: req.action_id.clone(),
                decision_id: req.decision_id.clone(),
                status: ActuatorStatus::DryRunRecorded,
                dry_run: true,
                rollback_plan: plan,
                rejection_reason: None,
                detail: "dry-run: apenas registado".into(),
                artifact_path: None,
                sha256: None,
                expires_at_ms: 0,
            };
        }

        // --- Execução real (dispatch -> ledger tipado) ----------------------
        match self.dispatch_real(req) {
            Ok((reverser, plan, os_out)) => {
                let expires = if req.expires_at_ms > 0 {
                    req.expires_at_ms
                } else if req.ttl_seconds > 0 {
                    crate::deception::now_utc_ms() + req.ttl_seconds.saturating_mul(1000)
                } else {
                    0
                };
                self.ledger.push(LedgerEntry {
                    action_id: req.action_id.clone(),
                    action_name: req.action.name().to_string(),
                    rollback_plan: plan.clone(),
                    reverser: Some(reverser),
                    expires_at_ms: expires,
                    decision_id: req.decision_id.clone(),
                    real: true,
                });
                if !req.action_id.trim().is_empty() {
                    self.executed_ids.insert(req.action_id.clone());
                }
                self.persist_ledger();
                ActuatorOutcome {
                    action_id: req.action_id.clone(),
                    decision_id: req.decision_id.clone(),
                    status: ActuatorStatus::Executed,
                    dry_run: false,
                    rollback_plan: plan,
                    rejection_reason: None,
                    detail: if os_out.detail.is_empty() { "executado".into() } else { os_out.detail.clone() },
                    artifact_path: os_out.artifact_path.clone(),
                    sha256: os_out.sha256.clone(),
                    expires_at_ms: expires,
                }
            }
            Err(e) => {
                // Rollback-on-error: falha de SO não entra no ledger e fica
                // auditada em failures.
                self.failures.push((req.action.name().to_string(), req.decision_id.clone(), format!("{e:#}")));
                log::warn!("atuador FALHOU {} decision_id={:?}: {e:#}", req.action.name(), req.decision_id);
                ActuatorOutcome {
                    action_id: req.action_id.clone(),
                    decision_id: req.decision_id.clone(),
                    status: ActuatorStatus::Failed,
                    dry_run: false,
                    rollback_plan: vec![],
                    rejection_reason: Some(format!("{e:#}")),
                    detail: format!("{e:#}"),
                    artifact_path: None,
                    sha256: None,
                    expires_at_ms: 0,
                }
            }
        }
    }


    fn reject(&mut self, req: &ActuatorRequest, reason: &str) -> ActuatorOutcome {
        // Auditoria fail-closed (INV-2): toda a rejeição fica registada.
        self.rejections.push((
            req.action.name().to_string(),
            req.decision_id.clone(),
            reason.to_string(),
        ));
        log::warn!("atuador REJEITOU {} decision_id={:?}: {}", req.action.name(), req.decision_id, reason);
        ActuatorOutcome {
            action_id: req.action_id.clone(),
            decision_id: req.decision_id.clone(),
            status: ActuatorStatus::Rejected,
            dry_run: self.dry_run,
            rollback_plan: Vec::new(),
            rejection_reason: Some(reason.to_string()),
            detail: reason.to_string(),
            artifact_path: None,
            sha256: None,
            expires_at_ms: 0,
        }
    }

    /// Aplica um reversor tipado no SO (best-effort com auditoria).
    fn apply_reverser(&self, reverser: &Reverser, reason: &str) {
        let res: anyhow::Result<OsOutcome> = match reverser {
            Reverser::UnblockIp(ip) => self.os.unblock_ip(ip),
            Reverser::UnblockPort(p, pr) => self.os.unblock_port(p, pr),
            Reverser::DeisolateInterface(i) => self.os.deisolate_interface(i),
            Reverser::ResumeProcess(pid, st) => self.os.resume_process(*pid, *st),
            Reverser::NoOp(d) => { log::info!("rollback noop ({reason}): {d}"); Ok(OsOutcome::default()) }
            Reverser::Dequarantine(sidecar) => self.os.dequarantine_process(sidecar),
            Reverser::DiscardSnapshot(path) => {
                let _ = std::fs::remove_file(path);
                Ok(OsOutcome { detail: format!("snapshot descartado: {}", path.display()), ..Default::default() })
            }
        };
        if let Err(e) = res {
            log::warn!("rollback ({reason}) falhou p/ {reverser:?}: {e:#}");
        }
    }

    /// Remove entrada do ledger aplicando o reversor (idempotente).
    /// Prompt 5 (fecho): persiste após reverter — o `executed_ids` mantém o
    /// id, para uma re-entrega posterior ser suprimida (não re-executar uma
    /// ação já revertida).
    fn rollback_action_internal(&mut self, action_id: &str) -> bool {
        if let Some(pos) = self.ledger.iter().position(|e| e.action_id == action_id) {
            let entry = self.ledger.remove(pos);
            if let Some(rev) = &entry.reverser {
                self.apply_reverser(rev, "kill-switch");
            }
            self.rolled_back_log.push((entry.action_id.clone(), "kill-switch".into()));
            if !entry.action_id.trim().is_empty() {
                self.executed_ids.insert(entry.action_id.clone());
            }
            self.persist_ledger();
            true
        } else {
            false
        }
    }

    /// Plano de rollback (INV-3/4) para cada tipo de ação (texto, legado).
    pub fn rollback_plan(&self, action: &ActuatorAction) -> Vec<String> {
        match action {
            ActuatorAction::BlockIp(ip) => vec![format!("unblock_ip:{ip}")],
            ActuatorAction::BlockPort(port) => vec![format!("unblock_port:{port}")],
            ActuatorAction::IsolateInterface(iface) => vec![format!("deisolate_interface:{iface}")],
            ActuatorAction::SuspendProcess(pid) => vec![format!("resume_process:{pid}")],
            ActuatorAction::KillProcess(pid) => vec![format!("respawn_process:{pid}")],
            ActuatorAction::QuarantineProcess(pid) => vec![format!("dequarantine_process:{pid}")],
            ActuatorAction::TarpitSlowResponse(t) => vec![format!("stop_tarpit:{t}")],
            ActuatorAction::CaptureForensicSnapshot(case) => vec![format!("discard_snapshot:{case}")],
            ActuatorAction::TraceOrigin(t) => vec![format!("stop_tracing:{t}")],
        }
    }


    /// Kill-switch / rollback total: desfaz todas as ações no SO (ordem
    /// inversa — primeiro a mais recente) e devolve os planos.
    pub fn rollback_all(&mut self) -> Vec<(String, Vec<String>)> {
        let mut entries: Vec<LedgerEntry> = self.ledger.drain(..).collect();
        entries.reverse();
        let mut out = Vec::new();
        for entry in &entries {
            if let Some(rev) = &entry.reverser {
                self.apply_reverser(rev, "kill-switch-all");
            }
            self.rolled_back_log.push((entry.action_id.clone(), "kill-switch".into()));
            if !entry.action_id.trim().is_empty() {
                self.executed_ids.insert(entry.action_id.clone());
            }
            out.push((entry.action_id.clone(), entry.rollback_plan.clone()));
        }
        self.persist_ledger();
        out
    }

    /// Rollback pontual por `action_id` (idempotente): aplica o reversor no SO.
    pub fn rollback_action(&mut self, action_id: &str) -> bool {
        self.rollback_action_internal(action_id)
    }

    /// Prompt 5: rollback automático por expiração de TTL (timer do agente).
    /// Remove e reverte todas as entradas com `expires_at_ms <= now`.
    pub fn expire_elapsed(&mut self, now_ms: i64) -> Vec<String> {
        let mut expired: Vec<LedgerEntry> = Vec::new();
        let mut keep: Vec<LedgerEntry> = Vec::new();
        for e in self.ledger.drain(..) {
            if e.expires_at_ms > 0 && e.expires_at_ms <= now_ms {
                expired.push(e);
            } else {
                keep.push(e);
            }
        }
        self.ledger = keep;
        let mut ids = Vec::new();
        for entry in &expired {
            if let Some(rev) = &entry.reverser {
                self.apply_reverser(rev, "ttl-expired");
            }
            self.rolled_back_log.push((entry.action_id.clone(), "ttl-expired".into()));
            if !entry.action_id.trim().is_empty() {
                self.executed_ids.insert(entry.action_id.clone());
            }
            ids.push(entry.action_id.clone());
        }
        if !ids.is_empty() {
            self.persist_ledger();
        }
        ids
    }

    /// Relatório de auditoria de falhas de SO.
    pub fn failures(&self) -> &[(String, String, String)] { &self.failures }

    pub fn pending_count(&self) -> usize { self.ledger.len() }
    pub fn rejection_count(&self) -> usize { self.rejections.len() }
    pub fn rejections(&self) -> &[(String, String, String)] { &self.rejections }
    pub fn state(&self) -> &AgentState { &self.state }
}

/// Verificador em memória para testes/demos: aceita apenas o par configurado.
pub struct StaticVerifier {
    pub valid_decision_id: String,
    pub valid_signature: String,
}

impl ActuatorSignatureVerifier for StaticVerifier {
    fn verify_decision(&self, decision_id: &str, _client_id: &str, _event_id: &str, signature_hex: &str) -> bool {
        decision_id == self.valid_decision_id && signature_hex == self.valid_signature
    }
}

// Mantém `Path` usado mesmo em builds sem os helpers acima.
#[allow(dead_code)]
fn _path_marker(_: &Path) {}

