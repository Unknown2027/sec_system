//! Prompt 5 — integração Linux real (gated): só corre com
//! `FCF_P5_LINUX_IT=1` E root (ou `unshare -rn`), para não quebrar
//! `cargo test` normal nem tocar no firewall do host de desenvolvimento.
//!
//! Cobre: `nft` em `FCF_CONTAIN` dentro de netns isolado e sinais a um
//! processo dummy (`sleep`) com validação PID+start_time.

use fcf_agent::os_actuator::{proc_start_time, LinuxOsActuator, OsActuator};
use std::process::{Child, Command};
use std::time::Duration;

fn gated() -> bool {
    std::env::var("FCF_P5_LINUX_IT").map(|v| v.trim() == "1").unwrap_or(false)
}

fn is_root() -> bool {
    std::process::Command::new("id")
        .arg("-u")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false)
}

fn spawn_sleep(secs: u64) -> Child {
    Command::new("sleep")
        .arg(secs.to_string())
        .spawn()
        .expect("spawn sleep dummy")
}

#[test]
fn linux_nft_block_unblock_in_isolated_netns() {
    if !gated() {
        eprintln!("skip: defina FCF_P5_LINUX_IT=1 (requer root/netns isolado)");
        return;
    }
    if !is_root() {
        eprintln!("skip: requer root (CAP_NET_ADMIN)");
        return;
    }
    let os = LinuxOsActuator::new();
    // Bloquear TEST-NET-3 (reservada p/ documentação) e verificar via `nft list`.
    let ip = "203.0.113.200";
    os.block_ip(ip).expect("block_ip (nft/iptables)");
    let listing = Command::new("nft")
        .args(["-a", "list", "chain", "inet", "fcf", "FCF_CONTAIN"])
        .output()
        .expect("nft list");
    let text = String::from_utf8_lossy(&listing.stdout).into_owned();
    // Em fallback iptables a listagem nft pode não existir: aceita-se a
    // presença da regra via iptables -S como alternativa equivalente.
    if text.contains(ip) {
        eprintln!("regra presente em FCF_CONTAIN:\n{}", text.lines().find(|l| l.contains(ip)).unwrap_or(""));
    } else {
        let ipt = Command::new("iptables").args(["-S", "FCF_CONTAIN"])
            .output().expect("iptables -S");
        assert!(String::from_utf8_lossy(&ipt.stdout).contains(ip),
            "regra deve existir na chain dedicada");
    }
    os.unblock_ip(ip).expect("unblock_ip");
}

#[test]
fn linux_process_signals_with_start_time_validation() {
    if !gated() {
        eprintln!("skip: defina FCF_P5_LINUX_IT=1");
        return;
    }
    let os = LinuxOsActuator::new();
    let mut child = spawn_sleep(30);
    let pid = child.id();
    let st = proc_start_time(pid).expect("start_time do dummy");
    assert!(st > 0);
    os.suspend_process(pid, st).expect("SIGSTOP");
    std::thread::sleep(Duration::from_millis(100));
    os.resume_process(pid, st).expect("SIGCONT");
    // start_time errado (processo reutilizado simulado) deve recusar.
    assert!(os.kill_process(pid, st + 1).is_err(), "PID-reuse deve ser recusado");
    os.kill_process(pid, st).expect("SIGKILL válido");
    let _ = child.wait();
}

#[test]
fn linux_tarpit_and_forensic_smoke() {
    // Smoke sem privilégios: snapshot forense lê /proc e escreve no spool.
    let os = LinuxOsActuator::new();
    let spool = std::env::temp_dir().join(format!("fcf-p5-spool-{}", std::process::id()));
    let out = os.capture_forensic_snapshot("smoke", &spool).expect("snapshot");
    assert!(out.artifact_path.is_some());
    assert!(out.sha256.is_some());
    let _ = std::fs::remove_dir_all(&spool);
}
