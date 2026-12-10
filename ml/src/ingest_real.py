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


def main() -> None:
    ap = argparse.ArgumentParser(description="Valida proveniência de dataset REAL (Passo 5+)")
    ap.add_argument("--input", required=True, help="JSONL exportado de sistema real")
    ap.add_argument("--report", default=os.path.join(
        os.path.dirname(__file__), "..", "artifacts", "provenance_report.json"))
    args = ap.parse_args()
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


