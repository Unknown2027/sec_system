//! Prompt 3 — Persistencia dinamica de politicas por tenant + registro de agentes.
//!
//! O Control Plane (`api`) envia snapshots completos via `SyncTenantPolicy`;
//! o Core persiste-os aqui (JSONL append-only em `audit.log_sink`, mesmo
//! padrao duravel de `decision.rs`: write + `sync_all` ANTES de responder)
//! e serve-os ao Data Plane:
//!  - `ensure_monitoring_allowed` (grpc_server) consulta opt-ins por
//!    `client_id` (fallback: YAML global; sem politica => tudo `false`, INV-1/INV-5);
//!  - `ContainmentActionService` consulta `protected_assets`/`deception` por tenant;
//!  - agentes recebem a politica vigente via `RegisterAgent`/`AgentHeartbeat`.
//!
//! Revisao monotonica por tenant: pedidos com `revision <= vigente` sao
//! rejeitados como obsoletos (protecao contra replay/reordenacao);
//! `revision == 0` no pedido => o Core atribui `vigente + 1`.

use crate::decision::{append_jsonl_line, load_jsonl, open_append_file};
use crate::{AgentCommand, AgentInfo, CanaryPolicy, DeceptionPolicy, OptInPolicy, TenantPolicy};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::path::Path;

/// Ficheiros JSONL (append-only) dentro de `audit.log_sink`.
pub const POLICIES_FILE: &str = "tenant_policies.jsonl";
pub const AGENTS_FILE: &str = "agents.jsonl";
pub const COMMANDS_FILE: &str = "agent_commands.jsonl";
/// Prompt 5 (fecho): entregas duráveis — um `action_id` só é marcado
/// entregue DEPOIS de append+`sync_all` (at-least-once: crash antes do
/// sync ⇒ re-entrega; o agente deduplica pelo ledger persistido).
pub const DELIVERED_FILE: &str = "agent_commands_delivered.jsonl";

/// Evento de entrega persistido (1 linha por comando entregue).
#[derive(Clone, Serialize, Deserialize)]
pub struct DeliveredEvent {
    pub action_id: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub delivered_at_ms: i64,
}

/// Evento de sincronizacao de politica persistido (1 linha por revisao aceite).
#[derive(Clone, Serialize, Deserialize)]
pub struct PolicySyncEvent {
    pub client_id: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub policy: TenantPolicyStored,
}

/// Forma persistida da politica (espelho serializavel de `TenantPolicy` proto).
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct TenantPolicyStored {
    pub client_id: String,
    #[serde(default)]
    pub automation_level: String,
    #[serde(default)]
    pub optins: HashMap<String, OptInStored>,
    #[serde(default)]
    pub protected_assets: Vec<String>,
    #[serde(default)]
    pub canaries: Vec<CanaryStored>,
    #[serde(default)]
    pub deception: DeceptionStored,
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub updated_at_ms: i64,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct OptInStored {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub consent_record_ref: String,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct CanaryStored {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub active: bool,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct DeceptionStored {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub honeypots: bool,
    #[serde(default)]
    pub canary_tokens: bool,
    #[serde(default)]
    pub tarpit: bool,
    #[serde(default)]
    pub tarpit_ports: Vec<u32>,
}

/// Registo persistido de agente (upsert por agent_id + client_id).
#[derive(Clone, Serialize, Deserialize)]
pub struct AgentRecord {
    pub agent_id: String,
    pub client_id: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub sensors: HashMap<String, String>,
    #[serde(default)]
    pub registered_at_ms: i64,
    #[serde(default)]
    pub last_seen_ms: i64,
    #[serde(default)]
    pub policy_revision: u64,
}

/// Comando pendente persistido: acao registrada ainda nao entregue a nenhum
/// agente (entrega = primeira resposta que o inclui). Prompt 5: carrega
/// tambem params/TTL/expiracao/modo para atuacao real reversivel no agente.
#[derive(Clone, Serialize, Deserialize)]
pub struct PendingCommandRecord {
    pub action_id: String,
    pub decision_id: String,
    #[serde(default)]
    pub event_id: String,
    pub client_id: String,
    pub action_type: String,
    pub target: String,
    #[serde(default)]
    pub decision_signature: String,
    #[serde(default)]
    pub created_at_ms: i64,
    /// Prompt 5: parametros da ordem (ttl_seconds, pid, interface, porta...).
    #[serde(default)]
    pub params: HashMap<String, String>,
    /// Prompt 5: TTL efetivo em segundos (0 = sem TTL explicito).
    #[serde(default)]
    pub ttl_seconds: i64,
    /// Prompt 5: expiracao absoluta (epoch ms); 0 = sem expiracao.
    #[serde(default)]
    pub expires_at_ms: i64,
    /// Prompt 5: true = registo apenas (dry_run); false = executar de facto.
    /// Default serde (bool) = false, porem registos antigos sem campo sao
    /// reclassificados como dry-run ao carregar (ver `open`) — nunca executar
    /// uma ordem legada por omissao.
    #[serde(default)]
    pub dry_run: bool,
    /// Prompt 5: action_id revertido quando action_type == "rollback_action".
    #[serde(default)]
    pub rollback_of: String,
}

/// Resultado de um `sync`: revisao vigente + detalhe auditavel.
pub struct SyncOutcome {
    pub status: &'static str, // "synced" | "stale_revision"
    pub revision: u64,
    pub detail: String,
}

pub struct PolicyStore {
    policies: Mutex<HashMap<String, TenantPolicyStored>>,
    agents: Mutex<HashMap<(String, String), AgentRecord>>,
    commands: Mutex<Vec<PendingCommandRecord>>,
    delivered: Mutex<HashSet<String>>,
    policies_sink: Option<Mutex<File>>,
    agents_sink: Option<Mutex<File>>,
    commands_sink: Option<Mutex<File>>,
    delivered_sink: Option<Mutex<File>>,
}

impl Default for PolicyStore {
    fn default() -> Self {
        Self {
            policies: Mutex::new(HashMap::new()),
            agents: Mutex::new(HashMap::new()),
            commands: Mutex::new(Vec::new()),
            delivered: Mutex::new(HashSet::new()),
            policies_sink: None,
            agents_sink: None,
            commands_sink: None,
            delivered_sink: None,
        }
    }
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Consentimento valido (mesma semantica de `config::consent_ref_is_valid`).
fn consent_ok(v: &str) -> bool {
    let t = v.trim();
    !t.is_empty() && !t.eq_ignore_ascii_case("null")
}

fn optin_from_proto(o: Option<&OptInPolicy>) -> OptInStored {
    match o {
        Some(p) => OptInStored {
            enabled: p.enabled,
            consent_record_ref: p.consent_record_ref.clone(),
        },
        None => OptInStored::default(),
    }
}

fn optin_to_proto(o: &OptInStored) -> OptInPolicy {
    OptInPolicy {
        enabled: o.enabled,
        consent_record_ref: o.consent_record_ref.clone(),
    }
}

pub fn policy_to_stored(p: &TenantPolicy) -> TenantPolicyStored {
    let mut optins = HashMap::new();
    optins.insert("ueba".to_string(), optin_from_proto(p.ueba.as_ref()));
    optins.insert("dlp".to_string(), optin_from_proto(p.dlp.as_ref()));
    optins.insert(
        "network_traffic".to_string(),
        optin_from_proto(p.network_traffic.as_ref()),
    );
    let deception = match &p.deception {
        Some(d) => DeceptionStored {
            enabled: d.enabled,
            honeypots: d.honeypots,
            canary_tokens: d.canary_tokens,
            tarpit: d.tarpit,
            tarpit_ports: d.tarpit_ports.clone(),
        },
        None => DeceptionStored::default(),
    };
    TenantPolicyStored {
        client_id: p.client_id.clone(),
        automation_level: p.automation_level.clone(),
        optins,
        protected_assets: p.protected_assets.clone(),
        canaries: p
            .canaries
            .iter()
            .map(|c| CanaryStored {
                id: c.id.clone(),
                kind: c.kind.clone(),
                target: c.target.clone(),
                active: c.active,
            })
            .collect(),
        deception,
        revision: p.revision,
        updated_at_ms: p.updated_at_ms,
    }
}

pub fn stored_to_policy(s: &TenantPolicyStored) -> TenantPolicy {
    let get = |m: &str| s.optins.get(m).cloned().unwrap_or_default();
    TenantPolicy {
        client_id: s.client_id.clone(),
        automation_level: s.automation_level.clone(),
        ueba: Some(optin_to_proto(&get("ueba"))),
        dlp: Some(optin_to_proto(&get("dlp"))),
        network_traffic: Some(optin_to_proto(&get("network_traffic"))),
        protected_assets: s.protected_assets.clone(),
        canaries: s
            .canaries
            .iter()
            .map(|c| CanaryPolicy {
                id: c.id.clone(),
                kind: c.kind.clone(),
                target: c.target.clone(),
                active: c.active,
            })
            .collect(),
        deception: Some(DeceptionPolicy {
            enabled: s.deception.enabled,
            honeypots: s.deception.honeypots,
            canary_tokens: s.deception.canary_tokens,
            tarpit: s.deception.tarpit,
            tarpit_ports: s.deception.tarpit_ports.clone(),
        }),
        revision: s.revision,
        updated_at_ms: s.updated_at_ms,
    }
}

fn agent_to_proto(a: &AgentRecord) -> AgentInfo {
    AgentInfo {
        agent_id: a.agent_id.clone(),
        client_id: a.client_id.clone(),
        os: a.os.clone(),
        version: a.version.clone(),
        status: a.status.clone(),
        sensors: a.sensors.clone(),
        last_seen_ms: a.last_seen_ms,
        registered_at_ms: a.registered_at_ms,
        policy_revision: a.policy_revision,
    }
}

impl PolicyStore {
    /// Store em memoria (testes unitarios).
    pub fn new_memory() -> Self {
        Self::default()
    }

    /// Abre store persistente em `dir` (o mesmo sink de auditoria do Core):
    /// carrega JSONLs e abre sinks append-only.
    pub fn open(dir: impl AsRef<Path>) -> anyhow::Result<Self> {
        let dir = dir.as_ref();
        let mut policies: HashMap<String, TenantPolicyStored> = HashMap::new();
        for ev in load_jsonl::<PolicySyncEvent>(&dir.join(POLICIES_FILE))? {
            let p = ev.policy;
            let cur = policies.get(&p.client_id).map(|c| c.revision).unwrap_or(0);
            if p.revision >= cur {
                policies.insert(p.client_id.clone(), p);
            }
        }
        let mut agents: HashMap<(String, String), AgentRecord> = HashMap::new();
        for a in load_jsonl::<AgentRecord>(&dir.join(AGENTS_FILE))? {
            agents.insert((a.agent_id.clone(), a.client_id.clone()), a);
        }
        let mut commands: Vec<PendingCommandRecord> =
            load_jsonl(&dir.join(COMMANDS_FILE))?;
        // Prompt 5 (migracao): registos antigos nao tinham `dry_run` (serde
        // default false). Nenhuma ordem legada pode correr como real por
        // omissao — sem expiracao/TTL explicitos reclassifica-se como dry-run.
        for c in &mut commands {
            if !c.dry_run && c.ttl_seconds <= 0 && c.expires_at_ms <= 0 && c.rollback_of.trim().is_empty() {
                c.dry_run = true;
            }
        }
        // Prompt 5 (fecho): restaura entregas duráveis — restart do Core
        // NUNCA re-entrega o que já foi entregue (o agente também deduplica).
        let mut delivered: HashSet<String> = HashSet::new();
        for ev in load_jsonl::<DeliveredEvent>(&dir.join(DELIVERED_FILE))? {
            if !ev.action_id.trim().is_empty() {
                delivered.insert(ev.action_id);
            }
        }
        Ok(Self {
            policies: Mutex::new(policies),
            agents: Mutex::new(agents),
            commands: Mutex::new(commands),
            delivered: Mutex::new(delivered),
            policies_sink: Some(Mutex::new(open_append_file(dir, POLICIES_FILE)?)),
            agents_sink: Some(Mutex::new(open_append_file(dir, AGENTS_FILE)?)),
            commands_sink: Some(Mutex::new(open_append_file(dir, COMMANDS_FILE)?)),
            delivered_sink: Some(Mutex::new(open_append_file(dir, DELIVERED_FILE)?)),
        })
    }

    /// Aplica um snapshot de politica do tenant (revisao monotonica).
    ///
    /// `revision == 0` no pedido => atribui `vigente + 1`. Revisao `<=`
    /// vigente => `stale_revision` (nada muda, nada persiste). Em sucesso,
    /// persiste (sync) ANTES de devolver — duravel antes de responder (INV-2).
    pub fn sync_policy(&self, incoming: TenantPolicyStored, source: &str) -> anyhow::Result<SyncOutcome> {
        let now = now_ms();
        let mut stored = incoming;
        if stored.updated_at_ms <= 0 {
            stored.updated_at_ms = now;
        }
        let client_id = stored.client_id.clone();
        let mut guard = self.policies.lock();
        let current_rev = guard.get(&client_id).map(|c| c.revision).unwrap_or(0);
        let wanted = if stored.revision == 0 {
            current_rev + 1
        } else {
            stored.revision
        };
        if wanted <= current_rev {
            return Ok(SyncOutcome {
                status: "stale_revision",
                revision: current_rev,
                detail: format!(
                    "revisao {wanted} obsoleta (vigente {current_rev}); ignorada"
                ),
            });
        }
        stored.revision = wanted;
        // INV-1 em profundidade: opt-in sem consentimento valido nunca fica
        // "enabled" no estado efetivo — normalizamos na persistencia.
        for o in stored.optins.values_mut() {
            if o.enabled && !consent_ok(&o.consent_record_ref) {
                o.enabled = false;
            }
        }
        let event = PolicySyncEvent {
            client_id: client_id.clone(),
            source: source.to_string(),
            policy: stored.clone(),
        };
        if let Some(sink) = &self.policies_sink {
            append_jsonl_line(sink, &event)?;
        }
        guard.insert(client_id, stored);
        log::info!(
            "politica sincronizada: tenant={} revision={} source={}",
            event.client_id, wanted, source
        );
        Ok(SyncOutcome {
            status: "synced",
            revision: wanted,
            detail: format!("politica aplicada (revision={wanted})"),
        })
    }

    /// Politica vigente do tenant (proto), se existir snapshot sincronizado.
    pub fn policy(&self, client_id: &str) -> Option<TenantPolicy> {
        self.policies
            .lock()
            .get(client_id.trim())
            .map(stored_to_policy)
    }

    /// Politica vigente em forma persistida (para PolicyStore consumidores internos).
    pub fn policy_stored(&self, client_id: &str) -> Option<TenantPolicyStored> {
        self.policies.lock().get(client_id.trim()).cloned()
    }

    /// Opt-in efetivo de um modulo para o tenant: `Some((enabled, consent_ok))`
    /// apenas com snapshot sincronizado; `None` = sem politica (caller usa YAML).
    pub fn optin(&self, client_id: &str, module: &str) -> Option<(bool, bool)> {
        let guard = self.policies.lock();
        let p = guard.get(client_id.trim())?;
        let o = p.optins.get(module)?;
        Some((o.enabled, consent_ok(&o.consent_record_ref)))
    }

    /// Ativos protegidos efetivos do tenant (`None` = sem snapshot => YAML).
    pub fn protected_assets(&self, client_id: &str) -> Option<Vec<String>> {
        let guard = self.policies.lock();
        guard
            .get(client_id.trim())
            .map(|p| p.protected_assets.clone())
    }

    pub fn is_protected(&self, client_id: &str, target: &str) -> Option<bool> {
        let t = target.trim();
        self.protected_assets(client_id)
            .map(|v| v.iter().any(|a| a.trim() == t))
    }

    /// Deception efetivo do tenant (`None` = sem snapshot => YAML).
    pub fn deception(&self, client_id: &str) -> Option<DeceptionStored> {
        let guard = self.policies.lock();
        guard.get(client_id.trim()).map(|p| p.deception.clone())
    }

    pub fn automation_level(&self, client_id: &str) -> Option<String> {
        let guard = self.policies.lock();
        guard
            .get(client_id.trim())
            .and_then(|p| {
                if p.automation_level.trim().is_empty() {
                    None
                } else {
                    Some(p.automation_level.clone())
                }
            })
    }

    /// Regista/atualiza um agente (upsert). Persiste antes de devolver.
    /// `registered_at_ms` e preservado do primeiro registo.
    pub fn register_agent(&self, incoming: &AgentInfo) -> anyhow::Result<AgentRecord> {
        let now = now_ms();
        let key = (incoming.agent_id.clone(), incoming.client_id.clone());
        let record = {
            let mut guard = self.agents.lock();
            let registered_at = guard
                .get(&key)
                .map(|a| a.registered_at_ms)
                .filter(|v| *v > 0)
                .unwrap_or(now);
            let rec = AgentRecord {
                agent_id: incoming.agent_id.clone(),
                client_id: incoming.client_id.clone(),
                os: incoming.os.clone(),
                version: incoming.version.clone(),
                status: if incoming.status.trim().is_empty() {
                    "online".to_string()
                } else {
                    incoming.status.clone()
                },
                sensors: incoming.sensors.clone(),
                registered_at_ms: registered_at,
                last_seen_ms: now,
                policy_revision: incoming.policy_revision,
            };
            guard.insert(key.clone(), rec.clone());
            rec
        };
        if let Some(sink) = &self.agents_sink {
            append_jsonl_line(sink, &record)?;
        }
        Ok(record)
    }

    /// Lista agentes registados (filtro opcional por tenant), ordenados por id.
    pub fn list_agents(&self, client_id: &str) -> Vec<AgentInfo> {
        let tenant = client_id.trim();
        let mut out: Vec<AgentInfo> = self
            .agents
            .lock()
            .values()
            .filter(|a| tenant.is_empty() || a.client_id == tenant)
            .map(agent_to_proto)
            .collect();
        out.sort_by(|x, y| x.agent_id.cmp(&y.agent_id));
        out
    }

    /// Enfileira um comando pendente para agentes do tenant (chamado quando
    /// uma acao dry-run e registrada). Persiste antes de devolver.
    pub fn enqueue_command(&self, cmd: PendingCommandRecord) -> anyhow::Result<()> {
        if let Some(sink) = &self.commands_sink {
            append_jsonl_line(sink, &cmd)?;
        }
        self.commands.lock().push(cmd);
        Ok(())
    }

    /// Comandos pendentes do tenant ainda nao entregues (marca entregues).
    ///
    /// Prompt 5 (fecho): entrega DURÁVEL — persiste `DeliveredEvent`
    /// (append + `sync_all`) ANTES de devolver ao agente. Crash antes do
    /// sync ⇒ nada marcado, re-entrega depois (at-least-once; o agente
    /// deduplica pelo ledger persistido). Falha de disco ⇒ devolve vazio
    /// sem marcar nada (regras nunca se perdem em silêncio).
    pub fn drain_commands(&self, client_id: &str) -> Vec<AgentCommand> {
        let tenant = client_id.trim();
        let fresh: Vec<PendingCommandRecord> = {
            let list = self.commands.lock();
            let delivered = self.delivered.lock();
            list.iter()
                .filter(|c| (tenant.is_empty() || c.client_id == tenant)
                    && !delivered.contains(&c.action_id))
                .cloned()
                .collect()
        };
        if fresh.is_empty() {
            return Vec::new();
        }
        if let Some(sink) = &self.delivered_sink {
            for c in &fresh {
                let ev = DeliveredEvent {
                    action_id: c.action_id.clone(),
                    client_id: c.client_id.clone(),
                    delivered_at_ms: now_ms(),
                };
                if let Err(e) = append_jsonl_line(sink, &ev) {
                    log::error!(
                        "drain_commands: persistir entrega de {} falhou ({e}) — nada entregue (at-least-once)",
                        c.action_id
                    );
                    return Vec::new();
                }
            }
        }
        {
            let mut delivered = self.delivered.lock();
            for c in &fresh {
                delivered.insert(c.action_id.clone());
            }
        }
        fresh.into_iter().map(|c| AgentCommand {
            action_id: c.action_id,
            decision_id: c.decision_id,
            event_id: c.event_id,
            client_id: c.client_id,
            action_type: c.action_type,
            target: c.target,
            decision_signature: c.decision_signature,
            created_at_ms: c.created_at_ms,
            params: c.params,
            ttl_seconds: c.ttl_seconds,
            expires_at_ms: c.expires_at_ms,
            dry_run: c.dry_run,
            rollback_of: c.rollback_of,
        }).collect()
    }

    /// Nº de comandos pendentes nao entregues do tenant.
    pub fn pending_count(&self, client_id: &str) -> usize {
        let tenant = client_id.trim();
        let delivered = self.delivered.lock();
        self.commands
            .lock()
            .iter()
            .filter(|c| (tenant.is_empty() || c.client_id == tenant) && !delivered.contains(&c.action_id))
            .count()
    }
}
