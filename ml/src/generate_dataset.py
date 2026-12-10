"""generate_dataset.py — gerador de dados sinteticos realistas (Passo 5).

Gera eventos no formato NormalizedEvent (JSON) cobrindo:
  - benigno: heartbeats, trafego/auditoria normais, logons em horario util;
  - ataque multi-etapa: port scan -> brute force -> lateral -> canary ->
    C2 beaconing; ransomware burst; exfiltracao DLP; processo malicioso.

Balanceado por construcao (n_benign ~ n_attack), reproduzivel com --seed.
Saida: data/dataset.jsonl (um evento por linha, com labels sinteticas).
"""

from __future__ import annotations

import argparse
import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from features import extract_features  # noqa: E402

BASE_TS_MS = 1_700_000_000_000  # 2023-11-14T22:13:20Z

PUBLIC_IPS = ["203.0.113.9", "198.51.100.23", "192.0.2.77", "45.155.204.10", "185.220.101.4"]
PRIVATE_IPS = ["10.0.0.5", "10.0.1.22", "172.16.4.8", "192.168.1.50", "10.10.0.9"]
HOSTS = ["ws-01", "ws-02", "srv-db-01", "dc-01", "laptop-7"]
USERS = ["alice", "bob", "carol", "dave", "erin", "svc-backup"]
WORK_HOURS = list(range(7, 19))
OFF_HOURS = list(range(0, 6)) + list(range(20, 24))


def _ts(rng: random.Random, hour_pool: list[int]) -> int:
    hour = rng.choice(hour_pool)
    return BASE_TS_MS + hour * 3_600_000 + rng.randint(0, 3_600_000)


def _event(rng: random.Random, kind: str, severity: int, payload: str,
           attrs: dict | None = None, **kw) -> dict:
    e = {
        "event_id": f"evt-{rng.getrandbits(48):012x}",
        "client_id": kw.pop("client_id", f"client-{rng.randint(1, 4):02d}"),
        "kind": kind,
        "source": kw.pop("source", "agent-01"),
        "severity": severity,
        "attributes": attrs or {},
        "payload": payload,
        "src_ip": "", "src_port": 0, "dst_ip": "", "dst_port": 0,
        "protocol": "", "timestamp_utc_ms": _ts(rng, WORK_HOURS),
        "canary_id": "", "mac_address": "", "evidence_hash_sha256": "",
    }
    e.update(kw)
    return e


def benign(rng: random.Random) -> dict:
    kind = rng.choices(
        ["endpoint_heartbeat", "network_traffic", "ueba_behavioral_event",
         "file_change", "process_anomaly"],
        weights=[35, 25, 15, 15, 10])[0]
    attrs = {"host": rng.choice(HOSTS)}
    if kind == "endpoint_heartbeat":
        return _event(rng, kind, 0, "heartbeat ok", attrs)
    if kind == "network_traffic":
        attrs.update({"dst_port": "443", "protocol": "tcp"})
        return _event(rng, kind, rng.choice([0, 0, 1]), "tls session to update server",
                      attrs, src_ip=rng.choice(PRIVATE_IPS), src_port=rng.randint(32768, 60999),
                      dst_ip=rng.choice(PUBLIC_IPS), dst_port=443, protocol="tcp",
                      timestamp_utc_ms=_ts(rng, WORK_HOURS))
    if kind == "ueba_behavioral_event":
        attrs["user"] = rng.choice(USERS)
        return _event(rng, kind, rng.choice([0, 1]), "login at usual hour from usual host", attrs)
    if kind == "file_change":
        attrs["path"] = rng.choice(["/home/user/doc.txt", "/opt/app/config.yaml", "/tmp/report.csv"])
        return _event(rng, kind, 0, "file modified by user editor", attrs)
    attrs["process"] = rng.choice(["code", "firefox", "excel", "python3"])
    return _event(rng, kind, rng.choice([0, 1]), "process started by user shell", attrs)



def _net(rng: random.Random, src: str, dst_port: int, proto: str = "tcp") -> dict:
    return dict(src_ip=src, src_port=rng.randint(1024, 60999),
                dst_ip=rng.choice(PRIVATE_IPS), dst_port=dst_port, protocol=proto)


def attack(rng: random.Random) -> dict:
    """Um evento ofensivo de um dos cenarios multi-etapa do enunciado."""
    scenario = rng.choices(
        ["portscan", "bruteforce", "beacon", "lateral", "ransomware",
         "exfil", "canary", "malicious_process", "correlated_chain"],
        weights=[14, 14, 14, 12, 12, 10, 10, 8, 6])[0]
    src = rng.choice(PUBLIC_IPS)
    host = rng.choice(HOSTS)
    night = rng.random() < 0.5

    if scenario == "portscan":
        return _event(rng, "network_traffic", rng.choice([1, 2]),
                      "port scan sweep across perimeter ports", {"host": host},
                      timestamp_utc_ms=_ts(rng, OFF_HOURS if night else WORK_HOURS),
                      **_net(rng, src, rng.choice([445, 3389, 22, 135])))
    if scenario == "bruteforce":
        return _event(rng, "ueba_behavioral_event", 2,
                      "bruteforce failed logons burst from external", {"user": rng.choice(USERS), "host": host},
                      timestamp_utc_ms=_ts(rng, OFF_HOURS if night else WORK_HOURS),
                      **_net(rng, src, 22))
    if scenario == "beacon":
        return _event(rng, "network_traffic", 2,
                      "c2 beaconing at fixed 60s interval to rare dst", {"host": host},
                      **_net(rng, rng.choice(PRIVATE_IPS), rng.choice([4444, 443, 8443]), "tcp"))
    if scenario == "lateral":
        return _event(rng, "network_traffic", 2,
                      "lateral movement psexec to workstation", {"host": host, "user": rng.choice(USERS)},
                      **_net(rng, rng.choice(PRIVATE_IPS), rng.choice([445, 135])))
    if scenario == "ransomware":
        return _event(rng, "file_change", 2,
                      "ransomware burst: 140 files encrypted in 60s", {"host": host, "path": "/home/user/documents"},
                      evidence_hash_sha256=f"{rng.getrandbits(256):064x}")
    if scenario == "exfil":
        return _event(rng, "dlp_violation", 2,
                      "dlp exfiltration: large transfer upload to external", {"host": host, "user": rng.choice(USERS)},
                      **_net(rng, rng.choice(PRIVATE_IPS), 443))
    if scenario == "canary":
        return _event(rng, "canary_hit", 2, "canary file touched by unauthorized process",
                      {"host": host}, canary_id=f"canary-{rng.randint(1, 9):03d}",
                      **_net(rng, src, rng.choice([445, 3389])))
    if scenario == "malicious_process":
        payload = rng.choice([
            "process anomaly: encoded powershell spawn from temp",
            "mimikatz credential dumping detected",
            "new process tree from curl download-drop",
        ])
        return _event(rng, "process_anomaly", rng.choice([1, 2]), payload,
                      {"host": host, "pid": str(rng.randint(1000, 9999))})
    # correlated_chain: evento sintetico do Passo 4 (cadeia completa)
    return _event(rng, "anomaly", 2,
                  "Cadeia de ataque correlacionada (recon->brute_force->canary_hit->c2_beaconing) em " + host,
                  {"incident_id": f"inc-client-01-{src}-1-1", "host": host,
                   "chain_stages": "recon->brute_force->canary_hit->c2_beaconing",
                   "event_count": str(rng.randint(4, 12))},
                  source="pipeline:correlator", **_net(rng, src, 22))



def stage_of(e: dict) -> str:
    text = (e["payload"] + " " + e["kind"]).lower()
    if e["kind"] == "endpoint_heartbeat":
        return "benign"
    if "port scan" in text:
        return "reconnaissance"
    if "bruteforce" in text or "failed logon" in text:
        return "credential-access"
    if "beacon" in text:
        return "command-and-control"
    if "lateral" in text or "psexec" in text:
        return "lateral-movement"
    if "ransomware" in text:
        return "impact"
    if "exfiltr" in text or e["kind"] == "dlp_violation":
        return "exfiltration"
    if "mimikatz" in text:
        return "credential-access"
    if e["kind"] == "process_anomaly":
        return "execution"
    if e["kind"] == "canary_hit":
        return "initial-access"
    if e["kind"] == "anomaly":
        return "initial-access"
    return "benign"


def response_of(e: dict, stage: str, is_attack: bool) -> str:
    if not is_attack:
        return "observe"
    if e["kind"] == "canary_hit" or stage in ("exfiltration", "impact"):
        return "escalate_authorized_active_response"
    if stage in ("command-and-control", "lateral-movement", "credential-access"):
        return "contain_perimeter"
    return "deception_tarpit"


def generate(n_total: int = 4000, seed: int = 42) -> list[dict]:
    rng = random.Random(seed)
    rows: list[dict] = []
    n_attack = n_total // 2
    n_benign = n_total - n_attack
    for _ in range(n_benign):
        e = benign(rng)
        rows.append({**e, "label": 0, "attack_stage": "benign", "response_level": "observe"})
    for _ in range(n_attack):
        e = attack(rng)
        stage = stage_of(e)
        rows.append({**e, "label": 1, "attack_stage": stage, "response_level": response_of(e, stage, True)})
    rng.shuffle(rows)
    return rows


def main() -> None:
    ap = argparse.ArgumentParser(description="Gera dataset sintetico FCF (Passo 5)")
    ap.add_argument("--n", type=int, default=4000)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "..", "data", "dataset.jsonl"))
    args = ap.parse_args()

    rows = generate(args.n, args.seed)
    for r in rows[:200]:  # valida o contrato num subconjunto
        extract_features(r)
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    n_att = sum(r["label"] for r in rows)
    print(f"dataset: {len(rows)} linhas ({n_att} ataques, {len(rows)-n_att} benignos) seed={args.seed} -> {args.out}")


if __name__ == "__main__":
    main()