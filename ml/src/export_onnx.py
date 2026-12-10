"""export_onnx.py — exportacao validada para ONNX + explicabilidade XAI.

Exporta Modelo 2 (scoring) e Modelo 1 (estagio) para artifacts/*.onnx e
valida paridade numerica sklearn.predict_proba vs onnxruntime (max abs diff).
Gera `rationale` XAI por contribuicao permutacional sobre a baseline benigna
media: top-k features que mais aumentam o score — formato consumido pelo
Core Rust e gravado no audit-decision log.
"""

from __future__ import annotations

import argparse
import json
import os
import pickle
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from features import feature_names, extract_features  # noqa: E402


def _export(model, path: str, n_features: int) -> None:
    from skl2onnx import to_onnx
    try:
        from skl2onnx.common.data_types import FloatTensorType
    except ImportError:  # onnxconverter-common antigo
        from onnxconverter_common.data_types import FloatTensorType
    initial = [("ml_features", FloatTensorType([None, n_features]))]
    onx = to_onnx(model, initial, options={"zipmap": False}, target_opset=18)
    with open(path, "wb") as fh:
        fh.write(onx.SerializeToString())


def _ort_proba(path: str, X: np.ndarray) -> np.ndarray:
    import onnxruntime as ort
    sess = ort.InferenceSession(path, providers=["CPUExecutionProvider"])
    name = sess.get_inputs()[0].name
    return sess.run(None, {name: X.astype(np.float32)})[1]


def _max_diff(a: np.ndarray, b: np.ndarray) -> float:
    return float(np.abs(np.asarray(a, dtype=np.float64) - np.asarray(b, dtype=np.float64)).max())


def explain(scorer, scaler, x_raw: np.ndarray, baseline_raw: np.ndarray, names: list[str], top_k: int = 3) -> list[tuple[str, float]]:
    """Contribuicao no espaco logit (evita saturacao da probabilidade):
    delta_i = logit(x) - logit(x com i:=baseline). Para LogisticRegression
    isto e estavel e monotono nos coeficientes."""
    x = scaler.transform(np.asarray(x_raw, dtype=np.float64).reshape(1, -1))
    base_scaled = scaler.transform(np.asarray(baseline_raw, dtype=np.float64).reshape(1, -1))[0]

    def logit(row) -> float:
        p = float(scorer.predict_proba(row)[0, 1])
        p = min(max(p, 1e-9), 1 - 1e-9)
        return float(np.log(p / (1 - p)))

    full = logit(x)
    contribs = []
    for i, name in enumerate(names):
        xi = x.copy()
        xi[0, i] = base_scaled[i]
        delta = full - logit(xi)
        if abs(delta) > 1e-9:
            contribs.append((name, delta))
    contribs.sort(key=lambda kv: -abs(kv[1]))
    return contribs[:top_k]


def rationale_for(scorer, scaler, event: dict, baseline: np.ndarray, names: list[str]) -> str:
    x = np.array(extract_features(event), dtype=np.float64)
    score = float(scorer.predict_proba(scaler.transform(x.reshape(1, -1)))[0, 1])
    top = explain(scorer, scaler, x, baseline, names)
    parts = ", ".join(f"{n} (+{d:.2f})" if d >= 0 else f"{n} ({d:.2f})" for n, d in top)
    return f"ml score={score:.2f}; fatores: {parts}" if parts else f"ml score={score:.2f}; sem fatores dominantes"


def main() -> None:
    ap = argparse.ArgumentParser(description="Exporta modelos para ONNX + valida paridade (Passo 5)")
    ap.add_argument("--models", default=os.path.join(os.path.dirname(__file__), "..", "artifacts", "models.pkl"))
    ap.add_argument("--dataset", default=os.path.join(os.path.dirname(__file__), "..", "data", "dataset.jsonl"))
    ap.add_argument("--artifacts", default=os.path.join(os.path.dirname(__file__), "..", "artifacts"))
    args = ap.parse_args()

    with open(args.models, "rb") as fh:
        models = pickle.load(fh)
    scaler, scorer, stage_clf = models["scaler"], models["scorer"], models["stage_clf"]
    from sklearn.pipeline import Pipeline
    scorer_pipe = Pipeline([("scaler", scaler), ("clf", scorer)])
    stage_pipe = Pipeline([("scaler", scaler), ("clf", stage_clf)])
    names = feature_names()
    n_feat = len(names)

    rows = [json.loads(l) for l in open(args.dataset, encoding="utf-8")]
    sample = np.array([extract_features(r) for r in rows[:256]], dtype=np.float64)
    baseline = sample.mean(axis=0)

    scorer_onnx = os.path.join(args.artifacts, "threat_scorer.onnx")
    stage_onnx = os.path.join(args.artifacts, "attack_stage.onnx")
    _export(scorer_pipe, scorer_onnx, n_feat)
    _export(stage_pipe, stage_onnx, n_feat)

    # Paridade numerica sklearn (Pipeline) vs onnxruntime (probabilidade positiva)
    p_sk = scorer_pipe.predict_proba(sample)[:, 1]
    p_on = _ort_proba(scorer_onnx, sample)
    diff_scorer = _max_diff(p_sk, p_on[:, 1] if p_on.ndim == 2 else p_on)

    sp_sk = stage_pipe.predict_proba(sample)
    sp_on = _ort_proba(stage_onnx, sample)
    diff_stage = _max_diff(sp_sk, sp_on)

    # XAI: rationale de exemplo (evento de ataque) para inspecao
    attack_ev = next(r for r in rows if r["label"] == 1)
    rat = rationale_for(scorer, scaler, attack_ev, baseline, names)

    report = {
        "scorer_onnx": os.path.basename(scorer_onnx),
        "stage_onnx": os.path.basename(stage_onnx),
        "n_sample": int(len(sample)),
        "parity_max_abs_diff_scorer": diff_scorer,
        "parity_max_abs_diff_stage": diff_stage,
        "parity_ok": bool(diff_scorer < 1e-5 and diff_stage < 1e-5),
        "example_rationale": rat,
        "example_event_id": attack_ev["event_id"],
    }
    with open(os.path.join(args.artifacts, "onnx_parity.json"), "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False)

    print(f"exportado: {scorer_onnx} ({os.path.getsize(scorer_onnx)} bytes)")
    print(f"exportado: {stage_onnx} ({os.path.getsize(stage_onnx)} bytes)")
    print(f"paridade scorer max|diff|={diff_scorer:.2e} | stage max|diff|={diff_stage:.2e} | ok={report['parity_ok']}")
    print(f"rationale exemplo: {rat}")
    if not report["parity_ok"]:
        print("AVISO: paridade fora da tolerancia 1e-5 — nao promover o artefacto.", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()