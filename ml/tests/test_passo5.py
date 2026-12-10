"""test_passo5.py — testes do pipeline ML (Passo 5).

Cobrem: contrato de 42 features (ordem/valores), reproduutibilidade do
gerador, gates de metricas, paridade ONNX e rationale XAI nao-vazio,
e inferencia ponta-a-ponta via onnxruntime (sem sklearn em runtime).
"""

import json
import os
import sys

import numpy as np
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from features import extract_features, feature_names  # noqa: E402
from generate_dataset import generate  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")
ART = os.path.join(ROOT, "artifacts")


def _base_event(**over):
    e = {
        "event_id": "evt-t1", "client_id": "client-01", "kind": "anomaly",
        "source": "agent-01", "severity": 2, "attributes": {"host": "ws-01"},
        "payload": "test", "src_ip": "", "src_port": 0, "dst_ip": "", "dst_port": 0,
        "protocol": "", "timestamp_utc_ms": 1_700_000_000_000,
        "canary_id": "", "mac_address": "", "evidence_hash_sha256": "",
    }
    e.update(over)
    return e


def test_contract_has_42_features_stable_order():
    names = feature_names()
    assert len(names) == 42
    assert names[0] == "severity" and names[1] == "is_canary_hit"
    assert "chain_stage_count" in names and "kw_beacon" in names


def test_extract_features_canary_and_correlation():
    v = extract_features(_base_event(
        kind="canary_hit", canary_id="canary-001",
        attributes={"incident_id": "inc-1", "chain_stages": "recon->brute_force->canary_hit",
                    "event_count": "5", "host": "ws-01"},
        src_ip="10.0.0.5", dst_ip="8.8.8.8", dst_port=445, payload="port scan beacon"))
    names = feature_names()
    d = dict(zip(names, v))
    assert d["is_canary_hit"] == 1.0
    assert d["has_correlation"] == 1.0 and d["chain_stage_count"] == 3.0
    assert d["is_private_src"] == 1.0 and d["dst_port_risk"] == 1.0
    assert d["kw_portscan"] == 1.0 and d["kw_beacon"] == 1.0
    assert d["attr_has_event_count"] == 1.0
    assert all(np.isfinite(v))


@pytest.mark.skipif(not os.path.exists(os.path.join(ART, "metrics.json")),
                    reason="artefactos nao gerados (correr train.py)")
def test_metrics_gates_pass():
    m = json.load(open(os.path.join(ART, "metrics.json"), encoding="utf-8"))
    assert m["gates_passed"] is True
    assert m["model2_scoring"]["f1"] >= 0.85
    assert m["model2_scoring"]["false_positive_rate"] <= 0.05
    assert m["model1_stage_accuracy"] >= 0.80
    assert len(m["features"]) == 42


def test_generator_reproducible_and_balanced():
    a = generate(400, seed=7)
    b = generate(400, seed=7)
    assert [r["event_id"] for r in a] == [r["event_id"] for r in b]
    assert sum(r["label"] for r in a) == 200  # balanceado 50/50
    stages = {r["attack_stage"] for r in a}
    assert {"reconnaissance", "command-and-control", "exfiltration", "impact", "benign"} <= stages


@pytest.mark.skipif(not os.path.exists(os.path.join(ART, "threat_scorer.onnx")),
                    reason="ONNX nao exportado (correr export_onnx.py)")
def test_onnx_parity_report_ok():
    r = json.load(open(os.path.join(ART, "onnx_parity.json"), encoding="utf-8"))
    assert r["parity_ok"] is True
    assert r["parity_max_abs_diff_scorer"] < 1e-5
    assert "fatores:" in r["example_rationale"]


@pytest.mark.skipif(not os.path.exists(os.path.join(ART, "threat_scorer.onnx")),
                    reason="ONNX nao exportado")
def test_onnxruntime_end_to_end_scores():
    import onnxruntime as ort
    sess = ort.InferenceSession(os.path.join(ART, "threat_scorer.onnx"),
                                providers=["CPUExecutionProvider"])
    name = sess.get_inputs()[0].name
    attack = _base_event(kind="canary_hit", canary_id="canary-001",
                         src_ip="203.0.113.9", dst_port=445,
                         payload="canary touched lateral movement")
    benign = _base_event(kind="endpoint_heartbeat", severity=0, payload="heartbeat ok")
    Xa = np.array([extract_features(attack)], dtype=np.float32)
    Xb = np.array([extract_features(benign)], dtype=np.float32)
    pa = sess.run(None, {name: Xa})[1]
    pb = sess.run(None, {name: Xb})[1]
    pa = pa[:, 1] if np.asarray(pa).ndim == 2 else pa
    pb = pb[:, 1] if np.asarray(pb).ndim == 2 else pb
    assert float(pa[0]) > 0.5, f"ataque devia ter score alto: {pa}"
    assert float(pb[0]) < 0.5, f"benigno devia ter score baixo: {pb}"


def test_rationale_mentions_top_factors():
    import pickle
    pkl = os.path.join(ART, "models.pkl")
    if not os.path.exists(pkl):
        pytest.skip("models.pkl nao gerado")
    from export_onnx import rationale_for
    models = pickle.load(open(pkl, "rb"))
    ev = _base_event(payload="bruteforce failed logons", dst_port=22)
    base = np.zeros(42)
    rat = rationale_for(models["scorer"], models["scaler"], ev, base, feature_names())
    assert "ml score=" in rat and "fatores:" in rat
    # com baseline zeros, os fatores dominantes sao severity/payload/porta;
    # o essencial e o rationale ser nao-vazio e citar >=1 fator com contribuicao
    assert any(k in rat for k in ("severity", "payload_len_log", "dst_port_risk", "kw_bruteforce"))