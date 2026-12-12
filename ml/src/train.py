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
from sklearn.ensemble import IsolationForest, RandomForestClassifier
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


GATES = {"scorer_f1_min": 0.85, "scorer_fpr_max": 0.02, "stage_accuracy_min": 0.80,
         "critical_recall_min": 0.90}
CRITICAL_STAGES = {"exfiltration", "impact", "command-and-control", "lateral-movement", "credential-access"}
SCORE_BINS = [0.0, 0.1, 0.3, 0.5, 0.7, 0.9, 1.01]


def score_distribution(scores: np.ndarray) -> dict:
    """Telemetria de distribuição (base p/ drift PSI no Core)."""
    counts = np.histogram(np.asarray(scores, dtype=float), bins=SCORE_BINS)[0]
    total = int(counts.sum())
    return {"bins": SCORE_BINS, "counts": counts.tolist(), "total": total,
            "mean": float(np.mean(scores)) if total else 0.0,
            "frac_ge_0.5": float((np.asarray(scores) >= 0.5).mean()) if total else 0.0}


def _load_mixed(real_path: str | None, synth: str) -> tuple[list[dict], dict]:
    """Mistura controlada: reais (validados) + sintéticos; devolve proveniência."""
    rows: list[dict] = []
    n_real = 0
    if real_path:
        from ingest_real import validate_rows
        real = [json.loads(l) for l in open(real_path, encoding="utf-8")]
        rep = validate_rows(real)
        if rep["n_validation_errors"]:
            raise ValueError(f"dataset real inválido: {rep['validation_errors'][:5]}")
        rows += real; n_real = len(real)
    synth_rows = [json.loads(l) for l in open(synth, encoding="utf-8")]
    rows += synth_rows
    prov = {"origin": "real" if n_real and n_real == len(rows) else ("mixed" if n_real else "synthetic"),
            "n_real_rows": n_real, "n_synthetic_rows": len(rows) - n_real,
            "eligible_for_production": False}
    return rows, prov


def _critical_recall(y_true, y_pred, stages_te) -> float:
    crit = np.array([s in CRITICAL_STAGES for s in stages_te]) & (y_true == 1)
    return float(((y_pred == 1) & crit).sum() / max(1, crit.sum())) if crit.any() else 0.0


def train(dataset: str, artifacts_dir: str, seed: int = 42, real_dataset: str | None = None,
          model_kind: str = "logreg") -> dict:
    if real_dataset:
        rows, _prov0 = _load_mixed(real_dataset, dataset)
        X = np.array([extract_features(r) for r in rows], dtype=np.float64)
        y = np.array([r["label"] for r in rows], dtype=int)
        stages = np.array([r["attack_stage"] for r in rows]); responses = np.array([r["response_level"] for r in rows])
    else:
        X, y, stages, responses, rows = load_dataset(dataset)
        _prov0 = None
    Xtr, Xte, ytr, yte, str_, ste, rtr, rte = train_test_split(
        X, y, stages, responses, test_size=0.25, random_state=seed, stratify=stages)
    names = feature_names()

    # Escalonamento (guardado no pkl: export_onnx aplica o mesmo no grafo via Pipeline)
    scaler = StandardScaler()
    Xtr_s = scaler.fit_transform(Xtr)
    Xte_s = scaler.transform(Xte)

    # --- Modelo 2: scoring tatico (binario) ---------------------------------
    # "gbm"/"forest": RandomForest (robusto, exportável ONNX via skl2onnx
    # neste ambiente; HistGB falha no skl2onnx atual — verificado).
    scorer = (RandomForestClassifier(n_estimators=200, random_state=seed, n_jobs=-1)
              if model_kind in ("gbm", "forest") else _make_logreg(seed))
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
    provenance = (_prov0 or {
        "origin": "real" if n_real == len(rows) else "synthetic",
        "n_real_rows": n_real, "n_synthetic_rows": len(rows) - n_real,
        "eligible_for_production": False,
    })
    real_rows = [r for r in rows if str(r.get("provenance", {}).get("origin", "")) == "real"]
    real_ok = False
    if real_rows:
        from ingest_real import validate_rows
        rep = validate_rows(real_rows)
        real_ok = bool(rep["eligible"])
        provenance["real_validation_errors"] = rep["n_validation_errors"]
        if n_real == len(rows):
            provenance["origin"] = "real"
        elif provenance.get("origin") not in ("mixed",):
            provenance["origin"] = "mixed"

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
        "model_kind": model_kind,
        "critical_recall": _critical_recall(yte, (proba_te >= 0.5).astype(int), ste),
        "score_distribution_test": score_distribution(proba_te),
        "score_baseline_train": score_distribution(scorer.predict_proba(Xtr_s)[:, list(scorer.classes_).index(1)]),
        "gates": GATES,
    }
    metrics["gates_passed"] = bool(m2["f1"] >= GATES["scorer_f1_min"]
                                   and m2["false_positive_rate"] <= GATES["scorer_fpr_max"]
                                   and stage_acc >= GATES["stage_accuracy_min"]
                                   and metrics["critical_recall"] >= GATES["critical_recall_min"])
    # Elegibilidade (Prompt 8): SÓ com n_real_rows>0, proveniência real válida
    # (validate_rows sobre as linhas reais) E gates de produção aprovados.
    provenance["eligible_for_production"] = bool(n_real > 0 and real_ok and metrics["gates_passed"])
    provenance["requires_real_rows"] = True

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
    ap.add_argument("--real-dataset", default=None, help="JSONL real validado (ingest_real.py); mistura com sintético")
    ap.add_argument("--model", choices=["logreg", "gbm"], default="logreg", help="logreg (coef. XAI) ou gbm (HistGB, ONNX)")
    ap.add_argument("--artifacts", default=os.path.join(os.path.dirname(__file__), "..", "artifacts"))
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()
    m = train(args.dataset, args.artifacts, args.seed, real_dataset=args.real_dataset, model_kind=args.model)
    if not m["gates_passed"]:
        print("AVISO: gates de qualidade nao cumpridos (ver metrics.json).", file=sys.stderr)


if __name__ == "__main__":
    main()
