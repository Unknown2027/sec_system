//! Prompt 6: abstração multiplataforma (`#[cfg(target_os = "...")]`) para
//! sensores de rede, processos e executores de contenção.
//!
//! Camadas: Linux (`/proc`, auditd opcional para execve efêmeros) /
//! Windows (tasklist/netstat via CLI) / macOS (ps/lsof/pfctl).

use std::collections::HashMap;
use std::process::Command;
use std::time::Duration;

/// Capacidades detectadas no SO corrente.
#[derive(Clone, Debug, Default)]
pub struct PlatformInfo {
    pub os: &'static str,
    pub arch: &'static str,
    pub proc_net: bool,
    pub net_cli: bool,
    pub proc_cli: bool,
    pub ebpf: bool,
    pub auditd: bool,
    pub fs_backend: &'static str,
}

/// Processo observado (plataforma-agnóstico).
#[derive(Clone, Debug, Default)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub exe: String,
    pub cmdline: String,
    pub user: String,
    pub cpu_pct: f32,
    pub mem_bytes: u64,
    pub start_time_secs: u64,
}

/// Ligação de rede observada (tupla anti-CGNAT).
#[derive(Clone, Debug, Default)]
pub struct ConnInfo {
    pub protocol: String,
    pub local_ip: String,
    pub local_port: u32,
    pub remote_ip: String,
    pub remote_port: u32,
    pub state: String,
    pub pid: Option<u32>,
    pub process: String,
}

/// Trait de sensores de plataforma. Implementações por OS atrás de `#[cfg]`.
pub trait PlatformSensors: Send + Sync {
    fn processes(&self) -> Vec<ProcInfo>;
    fn connections(&self) -> Vec<ConnInfo>;
    fn ephemeral_execs(&self) -> Vec<ProcInfo>;
    fn info(&self) -> PlatformInfo;
}

fn which(prog: &str) -> bool {
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&path_var) {
        if dir.join(prog).is_file() || (cfg!(target_os = "windows") && dir.join(format!("{prog}.exe")).is_file()) {
            return true;
        }
    }
    false
}

#[cfg(target_os = "linux")]
fn has_cap_bpf() -> bool {
    if let Ok(s) = std::fs::read_to_string("/proc/sys/kernel/unprivileged_bpf_disabled") {
        if s.trim() == "2" { return false; }
    }
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("CapEff:") {
                if let Ok(v) = u64::from_str_radix(rest.trim(), 16) {
                    return (v >> 39) & 1 == 1;
                }
            }
        }
    }
    false
}
#[cfg(not(target_os = "linux"))]
fn has_cap_bpf() -> bool { false }

pub fn platform_info() -> PlatformInfo {
    #[cfg(target_os = "linux")]
    let (os, fs_backend) = ("linux", "inotify");
    #[cfg(target_os = "windows")]
    let (os, fs_backend) = ("windows", "ReadDirectoryChangesW");
    #[cfg(target_os = "macos")]
    let (os, fs_backend) = ("macos", "FSEvents");
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    let (os, fs_backend) = ("generic", "poll-fallback");

    let net_cli_tool: &str = if cfg!(target_os = "linux") { "ss" } else if cfg!(target_os = "windows") { "netstat" } else if cfg!(target_os = "macos") { "lsof" } else { "" };
    let proc_cli_tool: &str = if cfg!(target_os = "windows") { "tasklist" } else { "ps" };
    PlatformInfo {
        os,
        arch: std::env::consts::ARCH,
        proc_net: cfg!(target_os = "linux") && std::path::Path::new("/proc/net/tcp").exists(),
        net_cli: !net_cli_tool.is_empty() && which(net_cli_tool),
        proc_cli: !proc_cli_tool.is_empty() && which(proc_cli_tool),
        ebpf: cfg!(target_os = "linux") && has_cap_bpf(),
        auditd: cfg!(target_os = "linux") && which("auditctl"),
        fs_backend,
    }
}

/// Metadata de host (hostname/OS) sem crates externos.
pub fn host_metadata() -> HashMap<String, String> {
    let info = platform_info();
    let mut m = HashMap::new();
    m.insert("os".into(), info.os.into());
    m.insert("arch".into(), info.arch.into());
    m.insert("fs_backend".into(), info.fs_backend.into());
    if let Ok(h) = std::fs::read_to_string("/etc/hostname") {
        m.insert("hostname".into(), h.trim().to_string());
    } else if let Ok(h) = std::env::var("COMPUTERNAME") {
        m.insert("hostname".into(), h);
    }
    m
}

/// Subprocesso com timeout (usado por parsers que delegam ao CLI do SO).
///
/// Stdout/stderr são drenados EM THREADS separadas desde o spawn: ler só
/// depois de `try_wait` pode bloquear quando o filho enche o buffer do pipe
/// (>64KiB) e nunca termina — deadlock clássico evitado aqui.
pub fn run_with_timeout(prog: &str, args: &[&str], timeout: Duration) -> anyhow::Result<String> {
    use std::io::Read;
    let mut child = Command::new(prog).args(args)
        .stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped())
        .spawn()?;
    let mut out_pipe = child.stdout.take().expect("stdout piped");
    let mut err_pipe = child.stderr.take().expect("stderr piped");
    let out_thread = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = out_pipe.read_to_string(&mut s);
        s
    });
    let err_thread = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = err_pipe.read_to_string(&mut s);
        s
    });
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match child.try_wait()? {
            Some(status) => {
                let out = out_thread.join().unwrap_or_default();
                let err = err_thread.join().unwrap_or_default();
                if status.success() { return Ok(out); }
                anyhow::bail!("{prog} falhou ({status}): {err}");
            }
            None => {
                if std::time::Instant::now() > deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_thread.join();
                    let _ = err_thread.join();
                    anyhow::bail!("{prog} excedeu timeout de {timeout:?}");
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        }
    }
}

/// Valida um IP antes de o passar como argumento a comandos de firewall
/// (`netsh`/`pfctl`): qualquer coisa que não seja um IP literal é rejeitada
/// (prevenção de injeção de argumentos via regra FCF-Block-<ip>).
fn validate_ip_literal(ip: &str) -> anyhow::Result<()> {
    let ip = ip.trim();
    if ip.parse::<std::net::IpAddr>().is_ok() {
        Ok(())
    } else {
        anyhow::bail!("IP inválido para firewall: {ip:?}")
    }
}

// ------------------------------------------------------------------ Linux

/// Lê processos direto de `/proc/<pid>/cmdline` (sem subprocesso).
#[cfg(target_os = "linux")]
fn linux_processes() -> Vec<ProcInfo> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc") else { return out };
    for e in entries.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
        let Ok(cmdline) = std::fs::read_to_string(format!("/proc/{pid}/cmdline")) else { continue };
        let parts: Vec<&str> = cmdline.split('\0').filter(|s| !s.is_empty()).collect();
        if parts.is_empty() { continue; }
        let cmdline_joined = parts.join(" ");
        let exe = parts[0].to_string();
        let name = parts[0].rsplit('/').next().unwrap_or(parts[0]).to_string();
        out.push(ProcInfo { pid, ppid: 0, name, exe, cmdline: cmdline_joined, user: String::new(),
            cpu_pct: 0.0, mem_bytes: 0, start_time_secs: 0 });
    }
    out
}

/// execve efêmeros via auditd (`ausearch`) quando disponível; vazio caso contrário.
#[cfg(target_os = "linux")]
fn linux_ephemeral_execs() -> Vec<ProcInfo> {
    if !which("ausearch") { return Vec::new(); }
    let out = Command::new("ausearch").args(["-k", "fcf_execve", "-i"]).output();
    let Ok(out) = out else { return Vec::new() };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some(idx) = line.find("exe=") {
            let exe = line[idx + 4..].split_whitespace().next().unwrap_or("").trim_matches('"');
            if !exe.is_empty() {
                out.push(ProcInfo { pid: 0, ppid: 0,
                    name: exe.rsplit('/').next().unwrap_or(exe).to_string(),
                    exe: exe.to_string(), cmdline: line.to_string(), user: String::new(),
                    cpu_pct: 0.0, mem_bytes: 0, start_time_secs: 0 });
            }
        }
    }
    out
}

/// Sensor Linux: `/proc` para processos, `/proc/net/*` (via `crate::sensors::read_connections`)
/// para conexões; auditd para execve efêmeros.
#[cfg(target_os = "linux")]
pub struct LinuxSensors;
#[cfg(target_os = "linux")]
impl PlatformSensors for LinuxSensors {
    fn processes(&self) -> Vec<ProcInfo> { linux_processes() }
    fn connections(&self) -> Vec<ConnInfo> {
        crate::sensors::read_connections().into_iter().map(|c| ConnInfo {
            protocol: c.protocol, local_ip: c.local_ip, local_port: c.local_port,
            remote_ip: c.remote_ip, remote_port: c.remote_port, state: c.state,
            pid: None, process: String::new(),
        }).collect()
    }
    fn ephemeral_execs(&self) -> Vec<ProcInfo> { linux_ephemeral_execs() }
    fn info(&self) -> PlatformInfo { platform_info() }
}

/// Sensor Windows: `tasklist` + `netstat` via CLI do sistema.
#[cfg(target_os = "windows")]
pub struct WindowsSensors;
#[cfg(target_os = "windows")]
impl PlatformSensors for WindowsSensors {
    fn processes(&self) -> Vec<ProcInfo> {
        let out = Command::new("tasklist").args(["/FO", "CSV", "/NH"]).output();
        let Ok(out) = out else { return Vec::new() };
        let text = String::from_utf8_lossy(&out.stdout);
        let mut result = Vec::new();
        for line in text.lines() {
            let f: Vec<&str> = line.split(',').collect();
            if f.len() < 5 { continue; }
            let name = f[0].trim().trim_matches('"').to_string();
            let Ok(pid) = f[1].trim().trim_matches('"').parse::<u32>() else { continue };
            let mem_kb: u64 = f[4].replace(" K", "").replace(',', "").trim().parse().unwrap_or(0);
            result.push(ProcInfo { pid, ppid: 0, name, exe: name.clone(),
                cmdline: String::new(), user: String::new(),
                cpu_pct: 0.0, mem_bytes: mem_kb * 1024, start_time_secs: 0 });
        }
        result
    }
    fn connections(&self) -> Vec<ConnInfo> {
        run_with_timeout("netstat", &["-ano"], Duration::from_secs(5)).map(|text| {
            let mut out = Vec::new();
            for line in text.lines() {
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() >= 4 && (f[0].eq_ignore_ascii_case("TCP") || f[0].eq_ignore_ascii_case("UDP")) {
                    let parse_ep = |s: &str| -> (String, u32) {
                        match s.rsplit_once(':') {
                            Some((ip, p)) => (ip.trim_matches(|c| c == '[' || c == ']').to_string(), p.parse().unwrap_or(0)),
                            None => (s.to_string(), 0),
                        }
                    };
                    let (lip, lport) = parse_ep(f[1]);
                    let (rip, rport) = parse_ep(f[2]);
                    out.push(ConnInfo { protocol: if f[0].eq_ignore_ascii_case("TCP") { "tcp".into() } else { "udp".into() },
                        local_ip: lip, local_port: lport, remote_ip: rip.to_string(), remote_port: rport,
                        state: f.get(3).copied().unwrap_or("").to_string(), pid: f.get(4).and_then(|s| s.parse().ok()), process: String::new() });
                }
            }
            out
        }).unwrap_or_default()
    }
    fn ephemeral_execs(&self) -> Vec<ProcInfo> { Vec::new() }
    fn info(&self) -> PlatformInfo { platform_info() }
}

/// Sensor macOS: `ps` + `lsof` via CLI.
#[cfg(target_os = "macos")]
pub struct MacSensors;
#[cfg(target_os = "macos")]
impl PlatformSensors for MacSensors {
    fn processes(&self) -> Vec<ProcInfo> {
        let out = Command::new("ps").args(["-axo", "pid=,ppid=,%cpu=,rss=,comm=,args="]).output();
        let Ok(out) = out else { return Vec::new() };
        let text = String::from_utf8_lossy(&out.stdout);
        parse_ps_linux_style(&text)
    }
    fn connections(&self) -> Vec<ConnInfo> {
        let out = Command::new("lsof").args(["-nPi"]).output();
        let Ok(out) = out else { return Vec::new() };
        let text = String::from_utf8_lossy(&out.stdout);
        parse_lsof(&text)
    }
    fn ephemeral_execs(&self) -> Vec<ProcInfo> { Vec::new() }
    fn info(&self) -> PlatformInfo { platform_info() }
}

/// Sensor genérico (fallback): usa `ps` + `ss`/`netstat` onde existirem.
pub struct GenericSensors;
impl PlatformSensors for GenericSensors {
    fn processes(&self) -> Vec<ProcInfo> { GenericSensors::processes_generic() }
    fn connections(&self) -> Vec<ConnInfo> { GenericSensors::connections_generic() }
    fn ephemeral_execs(&self) -> Vec<ProcInfo> { Vec::new() }
    fn info(&self) -> PlatformInfo { platform_info() }
}

impl GenericSensors {
    fn processes_generic() -> Vec<ProcInfo> {
        let out = Command::new("ps").args(["-axo", "pid=,ppid=,%cpu=,rss=,comm=,args="]).output();
        let Ok(out) = out else { return Vec::new() };
        parse_ps_linux_style(&String::from_utf8_lossy(&out.stdout))
    }
    fn connections_generic() -> Vec<ConnInfo> {
        let candidates = [("ss", vec!["-tanup"]), ("netstat", vec!["-ano"]), ("lsof", vec!["-nPi"])];
        for (prog, args) in &candidates {
            if let Ok(out) = Command::new(prog).args(args).output() {
                if out.status.success() {
                    let text = String::from_utf8_lossy(&out.stdout);
                    if *prog == "lsof" { return parse_lsof(&text) } else { return parse_netstat(&text) };
                }
            }
        }
        Vec::new()
    }
}

/// Dispatcher do sensor da plataforma corrente.
#[cfg(target_os = "linux")]
pub fn current_sensors() -> Box<dyn PlatformSensors> { Box::new(LinuxSensors) }
#[cfg(target_os = "windows")]
pub fn current_sensors() -> Box<dyn PlatformSensors> { Box::new(WindowsSensors) }
#[cfg(target_os = "macos")]
pub fn current_sensors() -> Box<dyn PlatformSensors> { Box::new(MacSensors) }
#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
pub fn current_sensors() -> Box<dyn PlatformSensors> { Box::new(GenericSensors) }

/// Trait de firewall por plataforma (atuador de contenção de rede).
pub trait PlatformFirewall: Send + Sync {
    fn block_ip(&self, ip: &str) -> anyhow::Result<String>;
    fn unblock_ip(&self, ip: &str) -> anyhow::Result<String>;
    fn backend(&self) -> &'static str;
}

/// Linux: nftables via `crate::os_actuator` (Prompt 5).
#[cfg(target_os = "linux")]
pub struct LinuxFirewall(pub std::sync::Arc<crate::os_actuator::LinuxOsActuator>);
#[cfg(target_os = "linux")]
impl PlatformFirewall for LinuxFirewall {
    fn block_ip(&self, ip: &str) -> anyhow::Result<String> {
        crate::os_actuator::OsActuator::block_ip(&*self.0, ip).map(|o| o.detail)
    }
    fn unblock_ip(&self, ip: &str) -> anyhow::Result<String> {
        crate::os_actuator::OsActuator::unblock_ip(&*self.0, ip).map(|o| o.detail)
    }
    fn backend(&self) -> &'static str { "nftables" }
}

/// Windows: `netsh advfirewall`.
#[cfg(target_os = "windows")]
pub struct WindowsFirewall;
#[cfg(target_os = "windows")]
impl PlatformFirewall for WindowsFirewall {
    fn block_ip(&self, ip: &str) -> anyhow::Result<String> {
        validate_ip_literal(ip)?;
        let name = format!("FCF-Block-{ip}");
        let out = Command::new("netsh").args(["advfirewall", "firewall", "add", "rule",
            &format!("name={name}"), "dir=in", "action=block", "protocol=any",
            &format!("remoteip={ip}")]).output()?;
        if out.status.success() { Ok(format!("netsh: regra {name} criada")) }
        else { anyhow::bail!("netsh falhou: {}", String::from_utf8_lossy(&out.stderr)) }
    }
    fn unblock_ip(&self, ip: &str) -> anyhow::Result<String> {
        validate_ip_literal(ip)?;
        let name = format!("FCF-Block-{ip}");
        let out = Command::new("netsh").args(["advfirewall", "firewall", "delete", "rule",
            &format!("name={name}")]).output()?;
        if out.status.success() { Ok(format!("netsh: regra {name} removida")) }
        else { anyhow::bail!("netsh falhou: {}", String::from_utf8_lossy(&out.stderr)) }
    }
    fn backend(&self) -> &'static str { "netsh/Windows Firewall (WFP)" }
}

/// macOS: `pfctl` com tabela `fcf_block`.
#[cfg(target_os = "macos")]
pub struct MacFirewall;
#[cfg(target_os = "macos")]
impl PlatformFirewall for MacFirewall {
    fn block_ip(&self, ip: &str) -> anyhow::Result<String> {
        validate_ip_literal(ip)?;
        let out = Command::new("pfctl").args(["-t", "fcf_block", "-T", "add", ip]).output()?;
        if out.status.success() { Ok(format!("pfctl: {ip} adicionado a fcf_block")) }
        else { anyhow::bail!("pfctl falhou (root/pf?): {}", String::from_utf8_lossy(&out.stderr)) }
    }
    fn unblock_ip(&self, ip: &str) -> anyhow::Result<String> {
        validate_ip_literal(ip)?;
        let out = Command::new("pfctl").args(["-t", "fcf_block", "-T", "delete", ip]).output()?;
        if out.status.success() { Ok(format!("pfctl: {ip} removido de fcf_block")) }
        else { anyhow::bail!("pfctl falhou: {}", String::from_utf8_lossy(&out.stderr)) }
    }
    fn backend(&self) -> &'static str { "pfctl (Packet Filter)" }
}

/// Sem backend: falha fechado com instrução.
pub struct NullFirewall;
impl PlatformFirewall for NullFirewall {
    fn block_ip(&self, _ip: &str) -> anyhow::Result<String> {
        anyhow::bail!("sem backend de firewall nesta plataforma (instale nftables/netsh/pfctl)")
    }
    fn unblock_ip(&self, _ip: &str) -> anyhow::Result<String> {
        anyhow::bail!("sem backend de firewall nesta plataforma")
    }
    fn backend(&self) -> &'static str { "none" }
}

/// Firewall da plataforma corrente.
#[cfg(target_os = "windows")]
pub fn current_firewall() -> Box<dyn PlatformFirewall> { Box::new(WindowsFirewall) }
#[cfg(target_os = "macos")]
pub fn current_firewall() -> Box<dyn PlatformFirewall> { Box::new(MacFirewall) }
#[cfg(target_os = "linux")]
pub fn current_firewall() -> Box<dyn PlatformFirewall> { Box::new(LinuxFirewall(std::sync::Arc::new(crate::os_actuator::LinuxOsActuator::new()))) }
#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
pub fn current_firewall() -> Box<dyn PlatformFirewall> { Box::new(NullFirewall) }

fn parse_ps_linux_style(text: &str) -> Vec<ProcInfo> {
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 5 { continue; }
        let Ok(pid) = f[0].parse() else { continue };
        let ppid = f[1].parse().unwrap_or(0);
        let cpu: f32 = f[2].parse().unwrap_or(0.0);
        let rss_kb: u64 = f[3].parse().unwrap_or(0);
        let name = f[4].to_string();
        let cmdline = f[5..].join(" ");
        out.push(ProcInfo { pid, ppid, name, exe: f[4].into(), cmdline, user: String::new(),
            cpu_pct: cpu, mem_bytes: rss_kb * 1024, start_time_secs: 0 });
    }
    out
}

fn parse_lsof(text: &str) -> Vec<ConnInfo> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let Some((_, rest)) = line.split_once(char::is_whitespace) else { continue };
        let f: Vec<&str> = rest.split_whitespace().collect();
        if f.len() < 8 { continue; }
        let Some((local, remote)) = f[7].split_once("->") else { continue };
        let parse_ep = |s: &str| -> (String, u32) {
            match s.rsplit_once(':') {
                Some((ip, p)) => (ip.trim_matches(|c| c == '[' || c == ']').to_string(), p.parse().unwrap_or(0)),
                None => (s.to_string(), 0),
            }
        };
        let (lip, lport) = parse_ep(local);
        let (rip, rport) = parse_ep(remote);
        out.push(ConnInfo { protocol: if f[4].contains("TCP") { "tcp".into() } else { "udp".into() },
            local_ip: lip, local_port: lport, remote_ip: rip.to_string(), remote_port: rport,
            state: f.get(8).copied().unwrap_or("").trim_matches(|c| c == '(' || c == ')').to_string(),
            pid: f.get(1).and_then(|s| s.parse().ok()), process: String::new() });
    }
    out
}

fn parse_netstat(text: &str) -> Vec<ConnInfo> {
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 4 && (f[0].eq_ignore_ascii_case("TCP") || f[0].eq_ignore_ascii_case("UDP")) {
            let parse_ep = |s: &str| -> (String, u32) {
                match s.rsplit_once(':') {
                    Some((ip, p)) => (ip.trim_matches(|c| c == '[' || c == ']').to_string(), p.parse().unwrap_or(0)),
                    None => (s.to_string(), 0),
                }
            };
            let (lip, lport) = parse_ep(f[1]);
            let (rip, rport) = parse_ep(f[2]);
            out.push(ConnInfo { protocol: if f[0].eq_ignore_ascii_case("TCP") { "tcp".into() } else { "udp".into() },
                local_ip: lip, local_port: lport, remote_ip: rip.to_string(), remote_port: rport,
                state: f.get(3).copied().unwrap_or("").to_string(), pid: f.get(4).and_then(|s| s.parse().ok()), process: String::new() });
        }
    }
    out
}
