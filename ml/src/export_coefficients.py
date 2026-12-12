"""export_coefficients.py — exporta scaler+coeficientes para JSON.

Permite ao Core Rust reconstruir os modelos logisticos exatos SEM runtime
ONNX/espaco de nomes: score = sigmoid(intercept + sum_j w_j * (x_j-mean_j)/std_j).
Usado como fallback deterministico quando o .onnx nao existe (Passo 5) —
a paridade com o ONNX e validada em Rust e em Python.
"""

from __future__ import annotations

import json
import os
import pickle
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from features import feature_names  # noqa: E402


def main() -> None:
    here = os.path.dirname(os.path.abspath(__file__))
    art = os.path.join(here, "..", "artifacts")
    with open(os.path.join(art, "models.pkl"), "rb") as fh:
        m = pickle.load(fh)
    scaler, scorer, stage_clf = m["scaler"], m["scorer"], m["stage_clf"]
    nonlinear = getattr(scorer, "coef_", None) is None
    out = {
        "version": 1,
        "model_kind": "gbm" if nonlinear else "logreg",
        "nonlinear_onnx_only": nonlinear,
        "features": feature_names(),
        "scaler_mean": scaler.mean_.tolist(),
        "scaler_scale": scaler.scale_.tolist(),
        "scorer": {
            "coef": scorer.coef_[0].tolist() if not nonlinear else [],
            "intercept": float(scorer.intercept_[0]) if not nonlinear else 0.0,
            "classes": [int(c) for c in scorer.classes_],
        },
        "stage": {
            "coef": stage_clf.coef_.tolist(),
            "intercept": stage_clf.intercept_.tolist(),
            "classes": list(stage_clf.classes_),
        },
    }
    path = os.path.join(art, "coefficients.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=1, ensure_ascii=False)
    print(f"coeficientes: {path} ({len(out['features'])} features, {len(out['stage']['classes'])} estagios)")


if __name__ == "__main__":
    main()