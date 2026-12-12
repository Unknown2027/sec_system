"""ingest_real.py — validador de dataset REAL para treino ML (Passo 5+).

Objectivo: permitir treinar `threat_scoring` com eventos reais rotulados,
SEM nunca confundir sintético com real. Este módulo NÃO gera dados: apenas
valida um JSONL exportado de um sistema real (SIEM/EDR/repositório de
incidentes) e emite um relatório de proveniência determinístico.

Formato esperado por linha (NormalizedEvent + labels de analista):
  event_id, client_id, kind, severity, source, payload (objeto JSON),
  timestamp_utc_ms, label (0|1), attack_stage, response_level,
  provenance: {"origin": "real", "source_system": "<nome>",
               "exported_at_utc_ms": <int>, "export_hash_sha256": "<hex64>"}

Regras (fail-closed): origin exatamente "real"; hash hex64 válido; labels
completos e coerentes; sem event_id duplicados; mínimos por classe/estágio.

Uso:
  python ingest_real.py --input export_real.jsonl --report provenance_report.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from collections import Counter

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_STAGES = {
    "reconnaissance", "initial-access", "execution", "persistence",
    "privilege-escalation", "defense-evasion", "credential-access",
    "discovery", "lateral-movement", "collection", "command-and-control",
    "exfiltration", "impact", "benign",
}
_RESPONSES = {
    "observe", "deception_tarpit", "contain_perimeter",
    "escalate_authorized_active_response",
}
REQUIRED_FIELDS = (
    "event_id", "client_id", "kind", "severity", "source", "payload",
    "timestamp_utc_ms", "label", "attack_stage", "response_level", "provenance",
)
MIN_PER_CLASS = 200        # mínimo de benignos e de ataques
MIN_PER_STAGE = 50         # por estágio de ataque presente
MIN_ATTACK_STAGES = 3      # diversidade de estágios atacantes


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def validate_rows(rows: list[dict]) -> dict:
    """Valida as linhas já carregadas; devolve o relatório (sem hashes de ficheiro)."""
    errors: list[str] = []
    seen: set[str] = set()
    labels: Counter = Counter()
    stages: Counter = Counter()
    systems: Counter = Counter()
    for i, r in enumerate(rows):
        where = f"linha {i + 1}"
        missing = [f for f in REQUIRED_FIELDS if f not in r]
        for f in missing:
            errors.append(f"{where}: campo obrigatório em falta: {f}")
        if missing:
            continue
        eid = str(r.get("event_id", ""))
        if not eid:
            errors.append(f"{where}: event_id vazio")
        elif eid in seen:
            errors.append(f"{where}: event_id duplicado {eid!r}")
        seen.add(eid)
        prov = r.get("provenance") or {}
        if prov.get("origin") != "real":
            errors.append(f"{where}: provenance.origin != 'real' ({prov.get('origin')!r}) — sintético não é elegível")
        if not _HEX64.match(str(prov.get("export_hash_sha256", ""))):
            errors.append(f"{where}: export_hash_sha256 inválido (esperado hex64)")
        if not str(prov.get("source_system", "")).strip():
            errors.append(f"{where}: source_system vazio")
        if not isinstance(prov.get("exported_at_utc_ms"), int):
            errors.append(f"{where}: exported_at_utc_ms tem de ser inteiro (epoch ms)")
        systems[str(prov.get("source_system", ""))] += 1
        lab = r.get("label")
        if lab not in (0, 1):
            errors.append(f"{where}: label inválido {lab!r} (esperado 0|1)")
            continue
        labels[lab] += 1
        stage = str(r.get("attack_stage", ""))
        if stage not in _STAGES:
            errors.append(f"{where}: attack_stage desconhecido {stage!r}")
        if lab == 1 and stage == "benign":
            errors.append(f"{where}: label=1 com attack_stage benign")
        if lab == 0 and stage != "benign":
            errors.append(f"{where}: label=0 com attack_stage {stage!r} (esperado benign)")
        if str(r.get("response_level", "")) not in _RESPONSES:
            errors.append(f"{where}: response_level inválido {r.get('response_level')!r}")
        if lab == 1:
            stages[stage] += 1
    eligibility: list[str] = []
    if labels.get(0, 0) < MIN_PER_CLASS:
        eligibility.append(f"benignos insuficientes: {labels.get(0, 0)} < {MIN_PER_CLASS}")
    if labels.get(1, 0) < MIN_PER_CLASS:
        eligibility.append(f"ataques insuficientes: {labels.get(1, 0)} < {MIN_PER_CLASS}")
    attack_stages = {s for s, n in stages.items() if n >= MIN_PER_STAGE}
    if len(attack_stages) < MIN_ATTACK_STAGES:
        eligibility.append(
            f"estágios de ataque com >= {MIN_PER_STAGE} amostras: {len(attack_stages)} < {MIN_ATTACK_STAGES}")
    return {
        "n_rows": len(rows),
        "n_benign": int(labels.get(0, 0)),
        "n_attack": int(labels.get(1, 0)),
        "attack_stages": dict(sorted(stages.items())),
        "source_systems": dict(sorted(systems.items())),
        "validation_errors": errors[:50],
        "n_validation_errors": len(errors),
        "eligibility_errors": eligibility,
        "origin": "real",
        "eligible": not errors and not eligibility,
    }


def validate_file(path: str) -> dict:
    rows: list[dict] = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    report = validate_rows(rows)
    report["input_path"] = os.path.abspath(path)
    report["input_sha256"] = _sha256_file(path)
    return report


# Adapters datasets públicos (Prompt 8): CSV/log -> NormalizedEvent JSONL.
import csv
from datetime import datetime, timezone

_CIC_STAGE = {
    "portscan": ("reconnaissance", "port scan"), "infiltration": ("exfiltration", "exfiltration infiltration"),
    "bot": ("command-and-control", "beacon bot"), "web attack": ("execution", "exploit web attack"),
    "heartbleed": ("exfiltration", "exfiltration heartbleed"),
    "brute force": ("credential-access", "bruteforce failed logon"),
    "brute force -ftp": ("credential-access", "bruteforce failed logon"),
    "brute force -ssh": ("credential-access", "bruteforce failed logon"),
    "ddos": ("impact", "dos impact"), "dos": ("impact", "dos impact"),
}
_UNSW_STAGE = {
    "fuzzers": ("execution", "exploit fuzzing"), "analysis": ("reconnaissance", "port scan analysis"),
    "backdoor": ("command-and-control", "beacon backdoor"), "dos": ("impact", "dos impact"),
    "exploits": ("initial-access", "exploit"), "generic": ("execution", "exploit generic"),
    "reconnaissance": ("reconnaissance", "port scan"), "shellcode": ("execution", "shellcode exploit"),
    "worms": ("lateral-movement", "lateral worm"),
}
_TON_STAGE = {
    "normal": ("benign", ""), "dos": ("impact", "dos impact"), "ddos": ("impact", "ddos impact"),
    "injection": ("execution", "injection exploit"), "password": ("credential-access", "bruteforce failed logon"),
    "scanning": ("reconnaissance", "port scan"), "ransomware": ("impact", "ransomware"),
    "backdoor": ("command-and-control", "beacon backdoor"), "xss": ("execution", "xss exploit"),
    "mitm": ("command-and-control", "beacon mitm"), "fingerprinting": ("reconnaissance", "port scan"),
}


def _norm_key(row):
    return {str(k).strip().lower(): (v.strip() if isinstance(v, str) else v) for k, v in row.items() if k is not None}


def _to_int(v, default=0):
    try:
        return int(float(str(v))) if str(v).strip() else default
    except (TypeError, ValueError):
        return default


def _proto(v):
    s = str(v or "").strip().lower()
    return {"6": "tcp", "17": "udp", "1": "icmp"}.get(s, s or "tcp")


def _ts_ms(v):
    if v in (None, ""):
        return 0
    if isinstance(v, (int, float)):
        return int(v * 1000) if v < 10**11 else int(v)
    s = str(v).strip()
    try:
        f = float(s); return int(f * 1000) if f < 10**11 else int(f)
    except ValueError:
        pass
    for fmt in ("%d/%m/%Y %H:%M:%S", "%m/%d/%Y %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            return int(datetime.strptime(s, fmt).replace(tzinfo=timezone.utc).timestamp() * 1000)
        except ValueError:
            continue
    return 0


def _mk_event(dataset, idx, raw, *, src, dst, sport, dport, proto, ts_ms, label, stage, phrase, kind,
              source_system, export_hash, exported_at, extra=None):
    attrs = {"dst_port": str(dport), "host": dst or "unknown"}
    if extra:
        attrs.update({k: str(v) for k, v in extra.items() if v not in (None, "")})
    payload = ((phrase + " ") if phrase else "") + f"{dataset} flow {src}->{dst}:{dport}/{proto}"
    h = hashlib.sha256(json.dumps(raw, sort_keys=True, default=str).encode()).hexdigest()[:16]
    resp = "observe" if label == 0 else (
        "escalate_authorized_active_response" if stage in ("exfiltration", "impact")
        else "contain_perimeter" if stage in ("command-and-control", "lateral-movement", "credential-access")
        else "deception_tarpit")
    return {
        "event_id": f"{dataset}-{idx}-{h}", "client_id": f"tenant-{dataset}", "kind": kind,
        "severity": 2 if label else 0, "source": f"ingest:{dataset}", "attributes": attrs,
        "payload": payload, "src_ip": src, "src_port": sport, "dst_ip": dst, "dst_port": dport,
        "protocol": proto, "timestamp_utc_ms": ts_ms, "canary_id": "", "mac_address": "",
        "evidence_hash_sha256": "", "label": label, "attack_stage": stage, "response_level": resp,
        "provenance": {"origin": "real", "source_system": source_system,
                       "exported_at_utc_ms": int(exported_at), "export_hash_sha256": export_hash},
    }


def ingest_cic_ids(rows, *, export_hash, exported_at, source_system="cic-ids2017/2018"):
    out = []
    for i, raw in enumerate(rows):
        r = _norm_key(raw)
        low = str(r.get("label", "")).strip().lower()
        benign = low in ("benign", "normal", "0", "")
        stage, phrase = ("benign", "") if benign else _CIC_STAGE.get(low, ("initial-access", f"exploit {low}"))
        out.append(_mk_event("cic-ids", i, raw, src=str(r.get("source ip", "")), dst=str(r.get("destination ip", "")),
            sport=_to_int(r.get("source port")), dport=_to_int(r.get("destination port")),
            proto=_proto(r.get("protocol", "tcp")), ts_ms=_ts_ms(r.get("timestamp")), label=int(not benign),
            stage=stage, phrase=phrase, kind="network_traffic", source_system=source_system,
            export_hash=export_hash, exported_at=exported_at, extra={"dataset_label": r.get("label", "")}))
    return out


def ingest_unsw_nb15(rows, *, export_hash, exported_at, source_system="unsw-nb15"):
    out = []
    for i, raw in enumerate(rows):
        r = _norm_key(raw)
        lab = _to_int(r.get("label", 0))
        cat = str(r.get("attack_cat", "")).strip()
        stage, phrase = ("benign", "") if lab == 0 else _UNSW_STAGE.get(cat.lower(), ("execution", f"exploit {cat.lower()}"))
        out.append(_mk_event("unsw-nb15", i, raw, src=str(r.get("srcip", "")), dst=str(r.get("dstip", "")),
            sport=_to_int(r.get("sport")), dport=_to_int(r.get("dport")), proto=_proto(r.get("proto", "tcp")),
            ts_ms=_ts_ms(r.get("record_start_time") or r.get("starttime") or r.get("timestamp")), label=lab,
            stage=stage, phrase=phrase, kind="network_traffic", source_system=source_system,
            export_hash=export_hash, exported_at=exported_at,
            extra={"dataset_label": cat, "service": r.get("service", "")}))
    return out


def ingest_ton_iot(rows, *, export_hash, exported_at, source_system="ton_iot"):
    out = []
    for i, raw in enumerate(rows):
        r = _norm_key(raw)
        lab = _to_int(r.get("label", 0))
        typ = str(r.get("type", "")).strip().lower()
        stage, phrase = _TON_STAGE.get(typ, ("benign" if lab == 0 else "execution", "" if lab == 0 else f"exploit {typ}"))
        if lab == 0:
            stage, phrase = "benign", ""
        out.append(_mk_event("ton_iot", i, raw, src=str(r.get("src_ip", r.get("srcip", ""))),
            dst=str(r.get("dst_ip", r.get("dstip", ""))), sport=_to_int(r.get("src_port", r.get("sport"))),
            dport=_to_int(r.get("dst_port", r.get("dport"))), proto=_proto(r.get("proto", "tcp")),
            ts_ms=_ts_ms(r.get("ts") or r.get("timestamp")), label=lab, stage=stage, phrase=phrase,
            kind="network_traffic", source_system=source_system, export_hash=export_hash,
            exported_at=exported_at, extra={"dataset_label": typ}))
    return out


def ingest_zeek(rows, *, export_hash, exported_at, source_system="zeek-conn.log"):
    """conn.log real é maioritariamente benigno; não inventar ataques sem
    labels de analista — linhas anómalas ficam benignas (revisão humana à parte)."""
    out = []
    for i, raw in enumerate(rows):
        r = _norm_key(raw)
        out.append(_mk_event("zeek", i, raw, src=str(r.get("id.orig_h", "")), dst=str(r.get("id.resp_h", "")),
            sport=_to_int(r.get("id.orig_p")), dport=_to_int(r.get("id.resp_p")),
            proto=_proto(r.get("proto", "tcp")), ts_ms=_ts_ms(r.get("ts")), label=0, stage="benign",
            phrase="", kind="network_traffic", source_system=source_system, export_hash=export_hash,
            exported_at=exported_at,
            extra={"dataset_label": r.get("service", "") or "conn", "uid": r.get("uid", ""),
                   "conn_state": r.get("conn_state", "")}))
    return out


def ingest_sysmon(rows, *, export_hash, exported_at, source_system="sysmon"):
    suspicious = ("mimikatz", "powershell -enc", "encodedcommand", "psexec", "rundll32",
                  "certutil -urlcache", "bitsadmin", "vssadmin delete", "bcdedit")
    out = []
    for i, raw in enumerate(rows):
        r = _norm_key(raw) if isinstance(raw, dict) else {}
        text = (str(r.get("imageload", r.get("image", ""))) + " " + str(r.get("commandline", ""))).lower()
        label = 1 if any(s in text for s in suspicious) else 0
        if "mimikatz" in text or "lsass" in text:
            stage, phrase = "credential-access", "mimikatz credential dumping"
        elif "psexec" in text:
            stage, phrase = "lateral-movement", "lateral psexec"
        elif "encoded" in text or "-enc" in text:
            stage, phrase = "execution", "encoded powershell spawn"
        elif any(s in text for s in ("vssadmin delete", "bcdedit", "ransomware")):
            stage, phrase = "impact", "ransomware impact"
        elif label:
            stage, phrase = "execution", "suspicious execution"
        else:
            stage, phrase = "benign", ""
        ev = _mk_event("sysmon", i, raw, src=str(r.get("sourceip", "")), dst=str(r.get("destinationip", "")),
            sport=_to_int(r.get("sourceport")), dport=_to_int(r.get("destinationport", r.get("destinationportname"))),
            proto=_proto(r.get("protocol", "tcp")), ts_ms=_ts_ms(r.get("utctime") or r.get("timestamp")), label=label,
            stage=stage, phrase=phrase, kind="process_anomaly", source_system=source_system,
            export_hash=export_hash, exported_at=exported_at,
            extra={"sysmon_event_id": _to_int(r.get("eventid", 0)), "image": text.split()[0] if text.split() else "",
                   "commandline": r.get("commandline", ""), "host": r.get("computer", ""), "user": r.get("user", "")})
        out.append(ev)
    return out


_ADAPTERS = {"cic-ids": ingest_cic_ids, "unsw-nb15": ingest_unsw_nb15, "ton-iot": ingest_ton_iot,
             "zeek": ingest_zeek, "sysmon": ingest_sysmon}


def ingest_file(dataset: str, path: str, *, exported_at: int | None = None) -> list[dict]:
    if dataset not in _ADAPTERS:
        raise ValueError(f"dataset desconhecido: {dataset} (esperado {sorted(_ADAPTERS)})")
    export_hash = _sha256_file(path)
    exported_at = exported_at or int(datetime.now(timezone.utc).timestamp() * 1000)
    raw_rows: list[dict] = []
    with open(path, encoding="utf-8", errors="ignore", newline="") as fh:
        head = fh.readline(); fh.seek(0)
        if path.endswith((".jsonl", ".ndjson")):
            raw_rows = [json.loads(l) for l in fh if l.strip()]
        elif head.startswith("#"):
            fields = None
            for line in fh:
                if line.startswith("#fields"):
                    fields = line.strip().split("\t")[1:]; continue
                if line.startswith("#") or not line.strip():
                    continue
                raw_rows.append(dict(zip(fields or [], line.rstrip("\n").split("\t"))))
        else:
            raw_rows = list(csv.DictReader(fh, delimiter="\t" if "\t" in head else ","))
    events = _ADAPTERS[dataset](raw_rows, export_hash=export_hash, exported_at=exported_at)
    rep = validate_rows(events)
    if rep["n_validation_errors"]:
        raise ValueError(f"ingestão {dataset} falhou validação: {rep['validation_errors'][:5]}")
    return events


def main() -> None:
    ap = argparse.ArgumentParser(description="Valida proveniência de dataset REAL (Passo 5+)")
    ap.add_argument("--dataset", choices=sorted(_ADAPTERS), help="dataset público (Prompt 8): ingere CSV/log -> JSONL")
    ap.add_argument("--file", help="ficheiro fonte do dataset (CSV/TSV/JSONL/Zeek log)")
    ap.add_argument("--out", help="JSONL de saída (eventos normalizados + labels)")
    ap.add_argument("--input", help="JSONL exportado de sistema real (validação)")
    ap.add_argument("--report", default=os.path.join(
        os.path.dirname(__file__), "..", "artifacts", "provenance_report.json"))
    args = ap.parse_args()
    if args.dataset:
        if not (args.file and args.out):
            ap.error("--dataset requer --file e --out")
        events = ingest_file(args.dataset, args.file)
        with open(args.out, "w", encoding="utf-8") as fh:
            for e in events:
                fh.write(json.dumps(e, ensure_ascii=False) + "\n")
        rep = validate_rows(events)
        print(f"ingest {args.dataset}: {len(events)} eventos -> {args.out} eligible={rep['eligible']}")
        return
    if not args.input:
        ap.error("--input é obrigatório sem --dataset")
    report = validate_file(args.input)
    with open(args.report, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False)
    print(f"linhas={report['n_rows']} benignos={report['n_benign']} ataques={report['n_attack']} "
          f"eligible={report['eligible']} -> {args.report}")
    for e in report["validation_errors"][:10]:
        print(f"  - {e}", file=sys.stderr)
    for e in report["eligibility_errors"]:
        print(f"  - elegibilidade: {e}", file=sys.stderr)
    sys.exit(0 if report["eligible"] else 2)


if __name__ == "__main__":
    main()


