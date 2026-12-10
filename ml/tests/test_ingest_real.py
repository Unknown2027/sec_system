"""test_ingest_real.py — proveniência real: sintético nunca é elegível."""

import hashlib
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from ingest_real import validate_rows  # noqa: E402

_HASH = hashlib.sha256(b"export-teste").hexdigest()


def _row(eid: str, label: int, stage: str, origin: str = "real") -> dict:
    return {
        "event_id": eid, "client_id": "tenant-real", "kind": "network_traffic",
        "severity": 2 if label else 0, "source": "siem:export",
        "payload": {"dst_port": 443}, "timestamp_utc_ms": 1796823333000,
        "label": label, "attack_stage": stage,
        "response_level": "observe" if not label else "contain_perimeter",
        "provenance": {
            "origin": origin, "source_system": "siem-lab",
            "exported_at_utc_ms": 1796823400000, "export_hash_sha256": _HASH,
        },
    }


def _eligible_rows() -> list[dict]:
    rows = [_row(f"b-{i}", 0, "benign") for i in range(200)]
    for stage in ("initial-access", "command-and-control", "exfiltration"):
        rows += [_row(f"a-{stage}-{i}", 1, stage) for i in range(70)]
    return rows


def test_valid_real_dataset_is_eligible():
    rep = validate_rows(_eligible_rows())
    assert rep["eligible"] is True, rep["validation_errors"] + rep["eligibility_errors"]
    assert rep["n_benign"] == 200 and rep["n_attack"] == 210
    assert rep["origin"] == "real"


def test_synthetic_origin_never_eligible():
    rows = _eligible_rows()
    for r in rows:
        r["provenance"]["origin"] = "synthetic"
    rep = validate_rows(rows)
    assert rep["eligible"] is False
    assert rep["n_validation_errors"] >= len(rows)


def test_missing_provenance_rejected():
    rows = _eligible_rows()
    del rows[0]["provenance"]
    rep = validate_rows(rows)
    assert rep["eligible"] is False


def test_bad_export_hash_rejected():
    rows = _eligible_rows()
    rows[0]["provenance"]["export_hash_sha256"] = "curto"
    rep = validate_rows(rows)
    assert rep["eligible"] is False


def test_label_stage_incoherence_rejected():
    rows = _eligible_rows()
    rows[5]["attack_stage"] = "execution"  # label=0 mas estágio de ataque
    rep = validate_rows(rows)
    assert rep["eligible"] is False


def test_duplicate_event_id_rejected():
    rows = _eligible_rows()
    rows[1]["event_id"] = rows[0]["event_id"]
    rep = validate_rows(rows)
    assert rep["eligible"] is False


def test_too_few_rows_not_eligible():
    rep = validate_rows(_eligible_rows()[:100])
    assert rep["eligible"] is False
    assert rep["eligibility_errors"]
