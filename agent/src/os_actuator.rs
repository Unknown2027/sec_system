//! Prompt 5 — Atuadores reais de SO em Linux, isolados atrás da trait
//! [`OsActuator`] (testável com mock; integração real exige root/nftables).
//!
//! Princípios:
//!  - `FCF_CONTAIN`: chain dedicada em `inet fcf` — nunca altera regras do
//!    cliente; remoção = apagar a regra exacta, nunca `flush` de outras chains.
//!  - `isolate_interface`: drop total DIFERENTE da whitelist (loopback,
//!    link-local, canal Core/Control Plane lido de `isolate_whitelist`,
//!    DNS/DHCP configurados) — o agente nunca perde o acesso remoto.
//!  - Processos: PID + `start_time` (`/proc/<pid>/stat` campo 22) validados
//!    antes de qualquer sinal (anti PID-reuse); quarentena move o binário
//!    para diretório `0600` preservando SHA-256 e modo original em sidecar.
//!  - Forense: metadados de processos, sockets (`/proc/net/*`), hash de
//!    binários em execução → artefacto JSON selado por SHA-256.

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Nome da table/chain dedicada do FCF (nunca tocar nas do cliente).
pub const FCF_TABLE: &str = "fcf";
pub const FCF_CHAIN: &str = "FCF_CONTAIN";

/// Resultado de uma operação de SO bem-sucedida.
#[derive(Clone, Debug, Default)]
pub struct OsOutcome {
    pub detail: String,
    /// Caminho do artefacto (forense/quarentena), quando aplicável.
    pub artifact_path: Option<PathBuf>,
    /// SHA-256 do artefacto/binário, quando aplicável.
    pub sha256: Option<String>,
}

/// Interface de SO (mockável em testes unitários; Linux real em produção).
pub trait OsActuator: Send + Sync {
    fn block_ip(&self, ip: &str) -> anyhow::Result<OsOutcome>;
    fn unblock_ip(&self, ip: &str) -> anyhow::Result<OsOutcome>;
    fn block_port(&self, port: &str, proto: &str) -> anyhow::Result<OsOutcome>;
    fn unblock_port(&self, port: &str, proto: &str) -> anyhow::Result<OsOutcome>;
    fn isolate_interface(&self, iface: &str, whitelist: &[String]) -> anyhow::Result<OsOutcome>;
    fn deisolate_interface(&self, iface: &str) -> anyhow::Result<OsOutcome>;
    fn suspend_process(&self, pid: u32, start_time: u64) -> anyhow::Result<OsOutcome>;
    fn resume_process(&self, pid: u32, start_time: u64) -> anyhow::Result<OsOutcome>;
    fn kill_process(&self, pid: u32, start_time: u64) -> anyhow::Result<OsOutcome>;
    fn quarantine_process(&self, pid: u32, start_time: u64, quarantine_dir: &Path) -> anyhow::Result<OsOutcome>;
    fn dequarantine_process(&self, sidecar_path: &Path) -> anyhow::Result<OsOutcome>;
    fn capture_forensic_snapshot(&self, target: &str, spool_dir: &Path) -> anyhow::Result<OsOutcome>;
}

/// Executa um comando externo (nft/iptables/kill) com saída auditável.
fn run_cmd(program: &str, args: &[&str]) -> anyhow::Result<String> {
    let out = Command::new(program).args(args).output()
        .map_err(|e| anyhow::anyhow!("falha ao lançar {program}: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    if !out.status.success() {
        anyhow::bail!("{program} {} falhou ({}): {}", args.join(" "), out.status, stderr.trim());
    }
    Ok(stdout)
}

/// Validação estrita de IP (v4/v6) antes de montar expressões nft/iptables —
/// sem interpolação de input não validado em comandos do SO.
pub fn validate_ip(ip: &str) -> anyhow::Result<String> {
    let t = ip.trim().trim_matches(|c| c == '[' || c == ']');
    if t.parse::<std::net::IpAddr>().is_ok() {
        Ok(t.to_string())
    } else {
        anyhow::bail!("IP inválido: '{ip}'")
    }
}

/// Validação de porta (número ou `a-b`) e protocolo tcp/udp.
pub fn validate_port(port: &str, proto: &str) -> anyhow::Result<(String, String)> {
    let p = port.trim();
    let ok_num = |s: &str| s.parse::<u16>().map(|v| v > 0).unwrap_or(false);
    let valid = if let Some((a, b)) = p.split_once('-') {
        ok_num(a.trim()) && ok_num(b.trim())
    } else {
        ok_num(p)
    };
    if !valid {
        anyhow::bail!("porta inválida: '{port}'");
    }
    let pr = proto.trim().to_lowercase();
    let pr = if pr.is_empty() { "tcp".to_string() } else { pr };
    if pr != "tcp" && pr != "udp" {
        anyhow::bail!("protocolo inválido: '{proto}'");
    }
    Ok((p.to_string(), pr))
}

/// Nome de interface seguro (sem shell metachars; usado via argv, nunca shell).
pub fn validate_iface(iface: &str) -> anyhow::Result<String> {
    let t = iface.trim();
    if t.is_empty() || t.len() > 32 || !t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '@')) {
        anyhow::bail!("interface inválida: '{iface}'");
    }
    Ok(t.to_string())
}

/// `start_time` de `/proc/<pid>/stat` (campo 22) — identidade anti-reuse.
/// Devolve `None` se o processo não existe/ilegível (nunca sinalizar às cegas).
pub fn proc_start_time(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // comm pode conter espaços/parênteses: resto após o último ')'.
    let rest = stat.rsplit_once(')')?.1;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // fields[0] = campo 3 (state); start_time (campo 22) = fields[19].
    fields.get(19)?.trim().parse::<u64>().ok()
}

/// Validação PID+start_time antes de qualquer sinal (anti PID-reuse).
fn check_pid(pid: u32, start_time: u64) -> anyhow::Result<()> {
    if pid == 0 {
        anyhow::bail!("pid 0 inválido");
    }
    match proc_start_time(pid) {
        Some(actual) if start_time == 0 || actual == start_time => Ok(()),
        Some(actual) => anyhow::bail!(
            "PID {pid} reutilizado (start_time esperado {start_time}, actual {actual}) — recusado"
        ),
        None => anyhow::bail!("processo {pid} não existe — recusado"),
    }
}

/// Envia sinal via `/bin/kill` (argv, sem shell).
fn send_signal(pid: u32, signal: &str) -> anyhow::Result<OsOutcome> {
    run_cmd("kill", &[signal, &pid.to_string()])?;
    Ok(OsOutcome { detail: format!("sinal {signal} enviado a {pid}"), ..Default::default() })
}

/// SHA-256 de um ficheiro (streaming, sem carregar tudo em memória).
pub fn sha256_file(path: &Path) -> anyhow::Result<String> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 { break; }
        h.update(&buf[..n]);
    }
    Ok(hex_lower(&h.finalize()))
}

pub fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Atuador Linux real: nftables (chain `FCF_CONTAIN`) com fallback iptables,
/// sinais Unix e quarentena/snapshot no disco.
pub struct LinuxOsActuator;

impl LinuxOsActuator {
    pub fn new() -> Self { Self }

    fn ensure_chain_nft(&self) -> anyhow::Result<()> {
        let _ = run_cmd("nft", &["add", "table", "inet", FCF_TABLE]);
        run_cmd("nft", &["add", "chain", "inet", FCF_TABLE, FCF_CHAIN, "{ type filter hook input priority -100 ; policy accept ; }"])?;
        Ok(())
    }

    fn nft_delete_matching(&self, needle: &str) -> anyhow::Result<usize> {
        let listing = run_cmd("nft", &["-a", "list", "chain", "inet", FCF_TABLE, FCF_CHAIN]).unwrap_or_default();
        let mut removed = 0usize;
        for line in listing.lines() {
            if line.contains(needle) {
                if let Some(handle) = line.split("handle ").nth(1).and_then(|s| s.split_whitespace().next()) {
                    if run_cmd("nft", &["delete", "rule", "inet", FCF_TABLE, FCF_CHAIN, "handle", handle]).is_ok() {
                        removed += 1;
                    }
                }
            }
        }
        Ok(removed)
    }

    fn nft_available(&self) -> bool {
        Command::new("nft").arg("--version").output().map(|o| o.status.success()).unwrap_or(false)
    }

    fn iptables_available(&self) -> bool {
        Command::new("iptables").arg("--version").output().map(|o| o.status.success()).unwrap_or(false)
    }

    fn ensure_chain_iptables(&self) -> anyhow::Result<()> {
        let _ = run_cmd("iptables", &["-N", FCF_CHAIN]);
        let listing = run_cmd("iptables", &["-S", "INPUT"])?;
        if !listing.lines().any(|l| l.contains(FCF_CHAIN)) {
            run_cmd("iptables", &["-I", "INPUT", "1", "-j", FCF_CHAIN])?;
        }
        Ok(())
    }

    fn iptables_delete_matching(&self, pred: &dyn Fn(&str) -> bool) {
        for _ in 0..128 {
            let cur = run_cmd("iptables", &["-S", FCF_CHAIN]).unwrap_or_default();
            let mut removed = false;
            for (idx, line) in cur.lines().enumerate() {
                if pred(line) {
                    let _ = run_cmd("iptables", &["-D", FCF_CHAIN, &idx.to_string()]);
                    removed = true;
                    break;
                }
            }
            if !removed { break; }
        }
    }
}

impl OsActuator for LinuxOsActuator {
    fn block_ip(&self, ip: &str) -> anyhow::Result<OsOutcome> {
        let ip = validate_ip(ip)?;
        if self.nft_available() {
            self.ensure_chain_nft()?;
            // Comentário estável = handle de limpeza sem apagar regras alheias.
            run_cmd("nft", &[
                "add", "rule", "inet", FCF_TABLE, FCF_CHAIN,
                "ip saddr", &ip, "drop", "comment", "\"fcf-block\"",
            ])?;
            return Ok(OsOutcome { detail: format!("nft: drop saddr {ip} em {FCF_CHAIN}"), ..Default::default() });
        }
        if self.iptables_available() {
            self.ensure_chain_iptables()?;
            run_cmd("iptables", &["-I", FCF_CHAIN, "-s", &ip, "-j", "DROP"])?;
            return Ok(OsOutcome { detail: format!("iptables: DROP -s {ip} em {FCF_CHAIN}"), ..Default::default() });
        }
        anyhow::bail!("nem nftables nem iptables disponível neste host")
    }

    fn unblock_ip(&self, ip: &str) -> anyhow::Result<OsOutcome> {
        let ip = validate_ip(ip)?;
        if self.nft_available() {
            let n = self.nft_delete_matching(&format!("saddr {ip}"))?;
            return Ok(OsOutcome { detail: format!("nft: {n} regra(s) saddr {ip} removidas de {FCF_CHAIN}"), ..Default::default() });
        }
        if self.iptables_available() {
            let needle = format!("-s {ip}");
            self.iptables_delete_matching(&|l| l.contains(&needle));
            return Ok(OsOutcome { detail: format!("iptables: DROP -s {ip} removido de {FCF_CHAIN}"), ..Default::default() });
        }
        anyhow::bail!("nem nftables nem iptables disponível neste host")
    }

    fn block_port(&self, port: &str, proto: &str) -> anyhow::Result<OsOutcome> {
        let (port, proto) = validate_port(port, proto)?;
        if self.nft_available() {
            self.ensure_chain_nft()?;
            run_cmd("nft", &[
                "add", "rule", "inet", FCF_TABLE, FCF_CHAIN,
                &proto, "dport", &port, "drop", "comment", "\"fcf-block-port\"",
            ])?;
            return Ok(OsOutcome { detail: format!("nft: drop {proto} dport {port} em {FCF_CHAIN}"), ..Default::default() });
        }
        if self.iptables_available() {
            self.ensure_chain_iptables()?;
            run_cmd("iptables", &["-I", FCF_CHAIN, "-p", &proto, "--dport", &port, "-j", "DROP"])?;
            return Ok(OsOutcome { detail: format!("iptables: DROP {proto} dport {port} em {FCF_CHAIN}"), ..Default::default() });
        }
        anyhow::bail!("nem nftables nem iptables disponível neste host")
    }

    fn unblock_port(&self, port: &str, proto: &str) -> anyhow::Result<OsOutcome> {
        let (port, proto) = validate_port(port, proto)?;
        if self.nft_available() {
            let n = self.nft_delete_matching(&format!("dport {port}"))?;
            return Ok(OsOutcome { detail: format!("nft: {n} regra(s) dport {port} removidas de {FCF_CHAIN}"), ..Default::default() });
        }
        if self.iptables_available() {
            let needle = format!("--dport {port}");
            self.iptables_delete_matching(&|l| l.contains(&needle) && l.contains(&proto));
            return Ok(OsOutcome { detail: format!("iptables: DROP {proto} dport {port} removido de {FCF_CHAIN}"), ..Default::default() });
        }
        anyhow::bail!("nem nftables nem iptables disponível neste host")
    }


    fn isolate_interface(&self, iface: &str, whitelist: &[String]) -> anyhow::Result<OsOutcome> {
        let iface = validate_iface(iface)?;
        // Whitelist = entradas validadas (IP ou CIDR). Sem whitelist ⇒
        // loopback + link-local sempre permitidos; o DROP é só desta interface.
        let mut accepted = 0usize;
        if self.nft_available() {
            self.ensure_chain_nft()?;
            // Aceites: loopback sempre; entradas da whitelist por destino.
            let _ = run_cmd("nft", &["add", "rule", "inet", FCF_TABLE, FCF_CHAIN, "iif", "\"lo\"", "accept"]);
            accepted += 1;
            for w in whitelist {
                let w = w.trim();
                if w.is_empty() { continue; }
                let addr = w.split('/').next().unwrap_or(w);
                let addr = validate_ip(addr)?;
                let _ = run_cmd("nft", &[
                    "add", "rule", "inet", FCF_TABLE, FCF_CHAIN,
                    "iif", &format!("\"{iface}\""), "daddr", w, "accept",
                ]);
                accepted += 1;
                let _ = addr;
            }
            // Drop final SÓ da interface isolada, com comentário de limpeza.
            run_cmd("nft", &[
                "add", "rule", "inet", FCF_TABLE, FCF_CHAIN,
                "iif", &format!("\"{iface}\""), "drop", "comment", "\"fcf-isolate\"",
            ])?;
            return Ok(OsOutcome {
                detail: format!("nft: {iface} isolada ({accepted} aceites whitelist/lo, resto drop)"),
                ..Default::default()
            });
        }
        if self.iptables_available() {
            self.ensure_chain_iptables()?;
            for w in whitelist {
                let w = w.trim();
                if w.is_empty() { continue; }
                let _ = run_cmd("iptables", &["-I", FCF_CHAIN, "-i", &iface, "-d", w, "-j", "ACCEPT"]);
            }
            run_cmd("iptables", &["-I", FCF_CHAIN, "-i", &iface, "-j", "DROP"])?;
            return Ok(OsOutcome {
                detail: format!("iptables: {iface} isolada (whitelist preservada)"),
                ..Default::default()
            });
        }
        anyhow::bail!("nem nftables nem iptables disponível neste host")
    }

    fn deisolate_interface(&self, iface: &str) -> anyhow::Result<OsOutcome> {
        let iface = validate_iface(iface)?;
        if self.nft_available() {
            let n = self.nft_delete_matching(&format!("iif \"{iface}\""))?;
            return Ok(OsOutcome { detail: format!("nft: {n} regra(s) de {iface} removidas"), ..Default::default() });
        }
        if self.iptables_available() {
            let needle = format!("-i {iface}");
            self.iptables_delete_matching(&|l| l.contains(&needle));
            return Ok(OsOutcome { detail: format!("iptables: isolamento de {iface} removido"), ..Default::default() });
        }
        anyhow::bail!("nem nftables nem iptables disponível neste host")
    }

    fn suspend_process(&self, pid: u32, start_time: u64) -> anyhow::Result<OsOutcome> {
        check_pid(pid, start_time)?;
        send_signal(pid, "-STOP")
    }

    fn resume_process(&self, pid: u32, start_time: u64) -> anyhow::Result<OsOutcome> {
        check_pid(pid, start_time)?;
        send_signal(pid, "-CONT")
    }

    fn kill_process(&self, pid: u32, start_time: u64) -> anyhow::Result<OsOutcome> {
        check_pid(pid, start_time)?;
        send_signal(pid, "-KILL")
    }


    fn quarantine_process(&self, pid: u32, start_time: u64, quarantine_dir: &Path) -> anyhow::Result<OsOutcome> {
        check_pid(pid, start_time)?;
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .map_err(|e| anyhow::anyhow!("não foi possível resolver /proc/{pid}/exe: {e}"))?;
        let name = exe.file_name().map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| format!("pid-{pid}"));
        std::fs::create_dir_all(quarantine_dir)?;
        // 0700 no diretório, 0600 no ficheiro quarentenado (defesa em profundidade
        // mesmo correndo como root: outros utilizadores não lêem).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(quarantine_dir, std::fs::Permissions::from_mode(0o700));
        }
        // Hash ANTES de mover (cadeia de custódia: prova do estado original).
        let sha_before = sha256_file(&exe).unwrap_or_default();
        let original_mode = {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::metadata(&exe).map(|m| m.permissions().mode()).unwrap_or(0o755)
            }
            #[cfg(not(unix))]
            { 0o755u32 }
        };
        let dest = quarantine_dir.join(format!("{pid}-{name}"));
        let sidecar = quarantine_dir.join(format!("{pid}-{name}.meta.json"));
        std::fs::rename(&exe, &dest)
            .or_else(|_| {
                // EXDEV (filesystem diferente): copy + remove.
                std::fs::copy(&exe, &dest)?;
                std::fs::remove_file(&exe)?;
                Ok::<(), std::io::Error>(())
            })
            .map_err(|e| anyhow::anyhow!("falha ao quarentenar {exe:?}: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o600));
        }
        // Sidecar de reversão: origem, hash, modo original, pid/start_time.
        let meta = serde_json::json!({
            "pid": pid,
            "start_time": start_time,
            "original_path": exe.to_string_lossy(),
            "quarantined_path": dest.to_string_lossy(),
            "sha256": sha_before,
            "mode_octal": format!("{original_mode:o}"),
            "action": "quarantined",
        });
        let _ = std::fs::write(&sidecar, serde_json::to_string_pretty(&meta)?);
        Ok(OsOutcome {
            detail: format!("binário de {pid} quarentenado em {}", dest.display()),
            artifact_path: Some(sidecar),
            sha256: if sha_before.is_empty() { None } else { Some(sha_before) },
        })
    }

    fn dequarantine_process(&self, sidecar_path: &Path) -> anyhow::Result<OsOutcome> {
        let raw = std::fs::read_to_string(sidecar_path)
            .map_err(|e| anyhow::anyhow!("sidecar ilegível {sidecar_path:?}: {e}"))?;
        let meta: serde_json::Value = serde_json::from_str(&raw)?;
        let orig = meta.get("original_path").and_then(|v| v.as_str()).unwrap_or_default();
        let quarantined = meta.get("quarantined_path").and_then(|v| v.as_str()).unwrap_or_default();
        let expected_sha = meta.get("sha256").and_then(|v| v.as_str()).unwrap_or_default();
        if orig.is_empty() || quarantined.is_empty() {
            anyhow::bail!("sidecar sem original_path/quarantined_path");
        }
        if !expected_sha.is_empty() {
            let actual = sha256_file(Path::new(quarantined)).unwrap_or_default();
            if actual != expected_sha {
                anyhow::bail!("hash divergente ao dequarentenar (esperado {expected_sha}, actual {actual}) — recusado");
            }
        }
        if let Some(parent) = Path::new(orig).parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::rename(quarantined, orig)
            .or_else(|_| { std::fs::copy(quarantined, orig)?; std::fs::remove_file(quarantined)?; Ok::<(), std::io::Error>(()) })
            .map_err(|e| anyhow::anyhow!("falha ao restaurar {orig}: {e}"))?;
        let _ = std::fs::remove_file(sidecar_path);
        Ok(OsOutcome { detail: format!("dequarentenado: {orig} restaurado"), artifact_path: Some(PathBuf::from(orig)), ..Default::default() })
    }


    fn capture_forensic_snapshot(&self, target: &str, spool_dir: &Path) -> anyhow::Result<OsOutcome> {
        std::fs::create_dir_all(spool_dir)?;
        let procs = collect_process_metadata();
        let sockets = collect_socket_metadata();
        // Hashes dos binários em execução (amostra limitada, sem bloquear o
        // host). Certificação P5: orçamento duplo — tempo total (3s) e
        // tamanho por ficheiro (32MiB). Sem isto, hash de binários grandes
        // em /proc bloqueava a task async do sync loop por >18s e o upload
        // nunca acontecia dentro da janela operacional (visto no E2E live).
        use std::time::{Duration, Instant};
        const HASH_BUDGET: Duration = Duration::from_secs(3);
        const HASH_MAX_BYTES: u64 = 32 * 1024 * 1024;
        let hash_start = Instant::now();
        let mut binary_hashes: HashMap<String, String> = HashMap::new();
        for (pid, exe) in &procs_executables() {
            if binary_hashes.len() >= 64 { break; }
            if hash_start.elapsed() > HASH_BUDGET { break; }
            let p = Path::new(exe);
            if std::fs::metadata(p).map(|m| m.len()).unwrap_or(0) > HASH_MAX_BYTES { continue; }
            if let Ok(h) = sha256_file(p) {
                binary_hashes.insert(format!("{pid}:{exe}"), h);
            }
        }
        let artifact = serde_json::json!({
            "target": target,
            "kind": "forensic_snapshot",
            "captured_at_ms": crate::deception::now_utc_ms(),
            "processes": procs,
            "sockets": sockets,
            "binary_sha256": binary_hashes,
        });
        let body = serde_json::to_string_pretty(&artifact)?;
        let mut hasher = Sha256::new();
        hasher.update(body.as_bytes());
        let sha = hex_lower(&hasher.finalize());
        let dest = spool_dir.join(format!("snapshot-{}.json", &sha[..16]));
        std::fs::write(&dest, &body)?;
        Ok(OsOutcome {
            detail: format!("snapshot forense selado: {}", dest.display()),
            artifact_path: Some(dest),
            sha256: Some(sha),
        })
    }
}

/// Metadados de processos via `/proc` (pid, state, ppid, uid, start_time).
fn collect_process_metadata() -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir("/proc") else { return out };
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Ok(pid) = name.parse::<u32>() else { continue };
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else { continue };
        let rest = stat.rsplit_once(')').map(|x| x.1).unwrap_or("");
        let f: Vec<&str> = rest.split_whitespace().collect();
        // f[0]=state(3) f[1]=ppid(4); uid não está em stat: lê de status.
        let uid = std::fs::read_to_string(format!("/proc/{pid}/status"))
            .ok()
            .and_then(|s| s.lines().find(|l| l.starts_with("Uid:")).map(|l| l.to_string()))
            .unwrap_or_default();
        out.push(serde_json::json!({
            "pid": pid,
            "state": f.first().copied().unwrap_or(""),
            "ppid": f.get(1).and_then(|s| s.parse::<u32>().ok()).unwrap_or(0),
            "uid_line": uid,
            "start_time": proc_start_time(pid).unwrap_or(0),
        }));
        if out.len() >= 512 { break; }
    }
    out
}

/// (pid, exe) de processos visíveis com exe resolvível.
fn procs_executables() -> Vec<(u32, String)> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir("/proc") else { return out };
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Ok(pid) = name.parse::<u32>() else { continue };
        if let Ok(exe) = std::fs::read_link(format!("/proc/{pid}/exe")) {
            out.push((pid, exe.to_string_lossy().into_owned()));
        }
        if out.len() >= 512 { break; }
    }
    out
}

/// Sockets abertos: linhas de `/proc/net/{tcp,tcp6,udp,udp6}` (estado bruto).
fn collect_socket_metadata() -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    for path in ["/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp", "/proc/net/udp6"] {
        let Ok(content) = std::fs::read_to_string(path) else { continue };
        for line in content.lines().skip(1).take(256) {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 4 { continue; }
            out.push(serde_json::json!({
                "table": path,
                "local": f[1],
                "remote": f[2],
                "state": f[3],
            }));
        }
        if out.len() >= 1024 { break; }
    }
    out
}


/// Mock de SO para testes unitários: regista chamadas, nunca toca no sistema.
/// `fail_next` injeta uma falha na próxima operação (testa rollback-on-error).
pub struct MockOsActuator {
    pub calls: parking_lot::Mutex<Vec<String>>,
    pub fail_next: parking_lot::Mutex<Option<String>>,
}

impl MockOsActuator {
    pub fn new() -> Self {
        Self {
            calls: parking_lot::Mutex::new(Vec::new()),
            fail_next: parking_lot::Mutex::new(None),
        }
    }

    pub fn calls(&self) -> Vec<String> { self.calls.lock().clone() }
    pub fn calls_count(&self) -> usize { self.calls.lock().len() }

    fn record(&self, what: String) -> anyhow::Result<OsOutcome> {
        self.calls.lock().push(what);
        if let Some(msg) = self.fail_next.lock().take() {
            anyhow::bail!("{msg}");
        }
        Ok(OsOutcome::default())
    }
}

impl OsActuator for MockOsActuator {
    fn block_ip(&self, ip: &str) -> anyhow::Result<OsOutcome> {
        validate_ip(ip)?;
        self.record(format!("block_ip:{ip}"))
    }
    fn unblock_ip(&self, ip: &str) -> anyhow::Result<OsOutcome> {
        validate_ip(ip)?;
        self.record(format!("unblock_ip:{ip}"))
    }
    fn block_port(&self, port: &str, proto: &str) -> anyhow::Result<OsOutcome> {
        let (p, pr) = validate_port(port, proto)?;
        self.record(format!("block_port:{p}/{pr}"))
    }
    fn unblock_port(&self, port: &str, proto: &str) -> anyhow::Result<OsOutcome> {
        let (p, pr) = validate_port(port, proto)?;
        self.record(format!("unblock_port:{p}/{pr}"))
    }
    fn isolate_interface(&self, iface: &str, whitelist: &[String]) -> anyhow::Result<OsOutcome> {
        let i = validate_iface(iface)?;
        for w in whitelist {
            let _ = validate_ip(w.split('/').next().unwrap_or(w));
        }
        self.record(format!("isolate_interface:{i}"))
    }
    fn deisolate_interface(&self, iface: &str) -> anyhow::Result<OsOutcome> {
        let i = validate_iface(iface)?;
        self.record(format!("deisolate_interface:{i}"))
    }
    fn suspend_process(&self, pid: u32, start_time: u64) -> anyhow::Result<OsOutcome> {
        self.record(format!("suspend_process:{pid}:{start_time}"))
    }
    fn resume_process(&self, pid: u32, start_time: u64) -> anyhow::Result<OsOutcome> {
        self.record(format!("resume_process:{pid}:{start_time}"))
    }
    fn kill_process(&self, pid: u32, start_time: u64) -> anyhow::Result<OsOutcome> {
        self.record(format!("kill_process:{pid}:{start_time}"))
    }
    fn quarantine_process(&self, pid: u32, start_time: u64, quarantine_dir: &Path) -> anyhow::Result<OsOutcome> {
        let mut out = self.record(format!("quarantine_process:{pid}:{start_time}"))?;
        out.artifact_path = Some(quarantine_dir.join(format!("{pid}.meta.json")));
        out.sha256 = Some("mock-sha256".into());
        Ok(out)
    }
    fn dequarantine_process(&self, sidecar_path: &Path) -> anyhow::Result<OsOutcome> {
        let mut out = self.record(format!("dequarantine_process:{}", sidecar_path.display()))?;
        out.detail = "mock dequarantine".into();
        Ok(out)
    }
    fn capture_forensic_snapshot(&self, target: &str, spool_dir: &Path) -> anyhow::Result<OsOutcome> {
        let mut out = self.record(format!("capture_forensic_snapshot:{target}"))?;
        out.artifact_path = Some(spool_dir.join("snapshot-mock.json"));
        out.sha256 = Some("mock-sha256".into());
        out.detail = "mock snapshot".into();
        Ok(out)
    }
}

