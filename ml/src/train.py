"""train.py — treino dos dois modelos complementares (Passo 5).

Modelo 1 (anomalia + TTPs/estagio): IsolationForest (nao-supervisionado, so em
  benigno; fica em Python) + classificador tabular de estagio de ataque.
Modelo 2 (scoring tatico): regressao logistica -> score 0.0..1.0 e nivel de
  resposta por limiares calibrados (mesma regra no Core Rust).

Ambos os modelos exportaveis sao LogisticRegression: lineares, exportam para
ONNX sem TreeEnsemble (compativel com skl2onnx/onnx atuais) e os coeficientes
servem de XAI estavel. Gates de qualidade em metrics.json.

Saidas: artifacts/metrics.json e artifacts/models.pkl (para export_onnx.py).
Split estratificado fixo (seed).
"""

from __future__ import annotations

import argparse
import json
import os
import pickle
import sys

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from features import extract_features, feature_names  # noqa: E402

RESPONSES = ["observe", "deception_tarpit", "contain_perimeter", "escalate_authorized_active_response"]


def load_dataset(path: str) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, list[dict]]:
    rows = [json.loads(l) for l in open(path, encoding="utf-8")]
    X = np.array([extract_features(r) for r in rows], dtype=np.float64)
    y = np.array([r["label"] for r in rows], dtype=int)
    stages = np.array([r["attack_stage"] for r in rows])
    responses = np.array([r["response_level"] for r in rows])
    return X, y, stages, responses, rows


def _metrics(y_true: np.ndarray, y_pred: np.ndarray) -> dict:
    return {
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "false_positive_rate": float(((y_pred == 1) & (y_true == 0)).sum() / max(1, (y_true == 0).sum())),
        "accuracy": float((y_true == y_pred).mean()),
    }


def response_from_score(score: float, is_canary: bool) -> str:
    """Limiares do Modelo 2 (mesma regra usada no Core Rust).

    Espelha parcialmente a rotulacao do gerador (que tambem usa o estagio):
    canary ou score>=0.90 -> escalate; score>=0.50 -> contain; senao observe.
    O nivel `deception_tarpit` e decisoes por estagio (recon) sao compostos
    no Core Rust a partir de score+estagio+canary (ver ml_scorer.rs).
    A acc aqui (~0.66) mede apenas o sub-conjunto score+canary.
    """
    if is_canary or score >= 0.90:
        return "escalate_authorized_active_response"
    if score >= 0.50:
        return "contain_perimeter"
    return "observe"


def _make_logreg(seed: int) -> LogisticRegression:
    return LogisticRegression(max_iter=1000, C=1.0, solver="lbfgs", random_state=seed)


def train(dataset: str, artifacts_dir: str, seed: int = 42) -> dict:
    X, y, stages, responses, rows = load_dataset(dataset)
    Xtr, Xte, ytr, yte, str_, ste, rtr, rte = train_test_split(
        X, y, stages, responses, test_size=0.25, random_state=seed, stratify=stages)
    names = feature_names()

    # Escalonamento (guardado no pkl: export_onnx aplica o mesmo no grafo via Pipeline)
    scaler = StandardScaler()
    Xtr_s = scaler.fit_transform(Xtr)
    Xte_s = scaler.transform(Xte)

    # --- Modelo 2: scoring tatico (binario) ---------------------------------
    scorer = _make_logreg(seed)
    scorer.fit(Xtr_s, ytr)
    proba_te = scorer.predict_proba(Xte_s)[:, 1]
    m2 = _metrics(yte, (proba_te >= 0.5).astype(int))
    canary_te = Xte[:, names.index("is_canary_hit")] > 0.5
    resp_pred = np.array([response_from_score(s, bool(c)) for s, c in zip(proba_te, canary_te)])
    resp_acc = float((resp_pred == rte).mean())

    # --- Modelo 1a: IsolationForest (treinado so em benigno) ----------------
    iso = IsolationForest(n_estimators=200, contamination=0.05, random_state=seed)
    iso.fit(Xtr[ytr == 0])
    m1_iso = _metrics(yte, (iso.predict(Xte) == -1).astype(int))

    # --- Modelo 1b: classificador de estagio/TTP ----------------------------
    stage_clf = _make_logreg(seed)
    stage_clf.fit(Xtr_s, str_)
    stage_pred = stage_clf.predict(Xte_s)
    stage_acc = float((stage_pred == ste).mean())
    stage_prec = float(precision_score(ste, stage_pred, average="macro", zero_division=0))

    # Proveniência: dataset sintético (gerador) vs real validado. Artefactos
    # treinados com dados reais só são elegíveis com proveniência válida
    # (ver ingest_real.py); com sintético ficam marcados para sempre.
    provs = [str(r.get("provenance", {}).get("origin", "synthetic")) for r in rows]
    n_real = sum(1 for p in provs if p == "real")
    provenance = {
        "origin": "real" if n_real == len(rows) else "synthetic",
        "n_real_rows": n_real,
        "n_synthetic_rows": len(rows) - n_real,
        "eligible_for_production": False,  # definido abaixo para dados reais
    }
    if provenance["origin"] == "real":
        from ingest_real import validate_rows
        rep = validate_rows(rows)
        provenance["eligible_for_production"] = bool(rep["eligible"])
        provenance["real_validation_errors"] = rep["n_validation_errors"]

    metrics = {
        "seed": seed,
        "provenance": provenance,
        "n_train": int(len(Xtr)), "n_test": int(len(Xte)),
        "model2_scoring": m2,
        "model2_response_accuracy": resp_acc,
        "model1_isolation_forest": m1_iso,
        "model1_stage_accuracy": stage_acc,
        "model1_stage_precision_macro": stage_prec,
        "features": names,
        "gates": {"scorer_f1_min": 0.85, "scorer_fpr_max": 0.05, "stage_accuracy_min": 0.80},
    }
    metrics["gates_passed"] = bool(m2["f1"] >= 0.85 and m2["false_positive_rate"] <= 0.05 and stage_acc >= 0.80)

    os.makedirs(artifacts_dir, exist_ok=True)
    with open(os.path.join(artifacts_dir, "metrics.json"), "w", encoding="utf-8") as fh:
        json.dump(metrics, fh, indent=2, ensure_ascii=False)
    with open(os.path.join(artifacts_dir, "models.pkl"), "wb") as fh:
        pickle.dump({"scaler": scaler, "scorer": scorer, "isolation_forest": iso, "stage_clf": stage_clf}, fh)

    print(f"Modelo2 scoring : P={m2['precision']:.3f} R={m2['recall']:.3f} F1={m2['f1']:.3f} FPR={m2['false_positive_rate']:.3f}")
    print(f"Modelo2 resposta: acc={resp_acc:.3f}")
    print(f"Modelo1 iso     : P={m1_iso['precision']:.3f} R={m1_iso['recall']:.3f} F1={m1_iso['f1']:.3f} FPR={m1_iso['false_positive_rate']:.3f}")
    print(f"Modelo1 estagio : acc={stage_acc:.3f} (macro P={stage_prec:.3f})")
    print(f"gates_passed={metrics['gates_passed']} -> artifacts/metrics.json")
    return metrics


def main() -> None:
    ap = argparse.ArgumentParser(description="Treina os modelos FCF (Passo 5)")
    ap.add_argument("--dataset", default=os.path.join(os.path.dirname(__file__), "..", "data", "dataset.jsonl"))
    ap.add_argument("--artifacts", default=os.path.join(os.path.dirname(__file__), "..", "artifacts"))
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()
    m = train(args.dataset, args.artifacts, args.seed)
    if not m["gates_passed"]:
        print("AVISO: gates de qualidade nao cumpridos (ver metrics.json).", file=sys.stderr)


if __name__ == "__main__":
    main()
