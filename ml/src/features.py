"""features.py — extracao de features a partir de NormalizedEvent (JSON).

Fonte unica de verdade do contrato (ml/schemas/feature_contract.json).
Reutilizado por generate_dataset.py, train.py, export_onnx.py e testes.
O Core Rust reimplementa exatamente esta mesma extracao (core/src/ml_scorer.rs)
— os testes de paridade garantem que os dois lados concordam.
"""

from __future__ import annotations

import ipaddress
import json
import math
import os
from datetime import datetime, timezone

_CONTRACT_PATH = os.path.join(os.path.dirname(__file__), "..", "schemas", "feature_contract.json")

RISKY_PORTS = {22, 23, 3389, 445, 135, 139, 5900, 21, 25, 110, 143, 993, 995, 4444}

# (nome da feature, substrings procuradas em payload+attrs em minusculas)
KEYWORDS = [
    ("kw_portscan", ("port scan", "port-scan")),
    ("kw_bruteforce", ("bruteforce", "brute force")),
    ("kw_beacon", ("beacon",)),
    ("kw_lateral", ("lateral", "psexec", "pass-the-hash")),
    ("kw_ransomware", ("ransomware",)),
    ("kw_exfil", ("exfiltr",)),
    ("kw_encoded_ps", ("encoded",)),
    ("kw_mimikatz", ("mimikatz",)),
    ("kw_curl_sh", ("curl",)),
    ("kw_temp_exec", ("temp",)),
    ("kw_off_hours", ("off-hours", "unusual hour")),
    ("kw_failed_logons", ("failed logon",)),
    ("kw_new_process_tree", ("new process", "spawn")),
    ("kw_large_transfer", ("large transfer", "upload")),
]


def load_contract() -> dict:
    with open(_CONTRACT_PATH, encoding="utf-8") as fh:
        return json.load(fh)


def feature_names() -> list[str]:
    return [f["name"] for f in load_contract()["features"]]


def _is_private(ip: str) -> float:
    if not ip:
        return 0.0
    try:
        return 1.0 if ipaddress.ip_address(ip).is_private else 0.0
    except ValueError:
        return 0.0


def _get(attrs: dict, *keys: str) -> str:
    for k in keys:
        v = attrs.get(k, "")
        if v:
            return str(v)
    return ""


def extract_features(event: dict) -> list[float]:
    """NormalizedEvent (dict JSON) -> vetor de 42 floats na ordem do contrato."""
    attrs = event.get("attributes") or {}
    kind = str(event.get("kind", "")).lower()
    payload = str(event.get("payload", ""))
    text = (payload + " " + " ".join(f"{k} {v}" for k, v in attrs.items())).lower()

    def kw(*subs: str) -> float:
        return 1.0 if any(s in text for s in subs) else 0.0

    chain = str(attrs.get("chain_stages", ""))
    chain_count = float(chain.count("->") + 1) if chain else 0.0

    ts_ms = event.get("timestamp_utc_ms") or 0
    if ts_ms:
        hour = datetime.fromtimestamp(ts_ms / 1000.0, tz=timezone.utc).hour
    else:
        hour = 12
    angle = 2 * math.pi * hour / 24.0

    try:
        event_count_ok = 1.0 if int(attrs.get("event_count", "")) >= 0 else 0.0
    except (TypeError, ValueError):
        event_count_ok = 0.0

    dst_port = int(event.get("dst_port") or 0)
    values = [
        float(event.get("severity", 0) or 0),
        1.0 if kind == "canary_hit" or event.get("canary_id") else 0.0,
        1.0 if attrs.get("incident_id") else 0.0,
        chain_count,
        1.0 if event.get("src_ip") or event.get("dst_ip") else 0.0,
        _is_private(str(event.get("src_ip", ""))),
        _is_private(str(event.get("dst_ip", ""))),
        1.0 if dst_port in RISKY_PORTS else 0.0,
        1.0 if int(event.get("src_port") or 0) >= 1024 else 0.0,
        1.0 if str(event.get("protocol", "")).lower() == "udp" else 0.0,
        math.log1p(len(payload)),
        1.0 if event.get("evidence_hash_sha256") else 0.0,
        1.0 if event.get("mac_address") else 0.0,
        float(len(attrs)),
        math.sin(angle),
        math.cos(angle),
        1.0 if kind == "process_anomaly" else 0.0,
        1.0 if kind == "network_traffic" else 0.0,
        1.0 if kind == "file_change" else 0.0,
        1.0 if kind in ("ueba_signal", "ueba_behavioral_event") else 0.0,
        1.0 if kind == "dlp_violation" else 0.0,
        1.0 if kind == "anomaly" else 0.0,
        1.0 if kind == "endpoint_heartbeat" else 0.0,
        1.0 if kind not in (
            "process_anomaly", "network_traffic", "file_change", "ueba_signal",
            "ueba_behavioral_event", "dlp_violation", "anomaly",
            "endpoint_heartbeat", "canary_hit") else 0.0,
    ]
    values += [kw(*subs) for _, subs in KEYWORDS]
    values += [
        1.0 if _get(attrs, "user", "username") else 0.0,
        1.0 if _get(attrs, "host", "hostname") else 0.0,
        1.0 if _get(attrs, "dst_port", "port") else 0.0,
        event_count_ok,
    ]
    assert len(values) == len(feature_names()), (len(values), len(feature_names()))
    assert all(math.isfinite(v) for v in values)
    return values
