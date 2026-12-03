"""A.4 Train and compare: baseline rules vs Logistic Regression vs Random Forest.

Split BY TIME (both captures): windows before 15:00 UTC train, windows from
15:00 UTC test. The model learns from the past and is judged on a later period
it never saw, as a deployed detector would be.

Model choice uses a VALIDATION hour (14:00-15:00, inside the training period),
never the test set: picking the winner on the test set would leak test
information into the choice and make the result look better than it is.

  uv run python -m detection.train
"""
import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler

from detection.features import FEATURES, WINDOW_S
from detection.labels import looks_abnormal

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data" / "processed" / "labeled_windows.csv"
MODEL_OUT = ROOT / "models" / "detector.joblib"
RESULTS_OUT = ROOT / "eval" / "detection_results.json"
SPLIT_HOUR, VALID_HOUR = 15, 14


def make_models():
    return {
        # log1p squashes huge counts (3,000 writes) so they don't dominate; then scale
        "logistic_regression": make_pipeline(
            FunctionTransformer(np.log1p), StandardScaler(),
            LogisticRegression(class_weight="balanced", max_iter=2000)),
        "random_forest": RandomForestClassifier(
            n_estimators=300, min_samples_leaf=2, class_weight="balanced",
            random_state=42, n_jobs=-1),
    }


def metrics(y, pred, score=None):
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    m = {"precision": precision_score(y, pred, zero_division=0),
         "recall": recall_score(y, pred, zero_division=0),
         "f1": f1_score(y, pred, zero_division=0),
         "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
         "confusion": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)}}
    if score is not None and len(set(y)) == 2:
        m["roc_auc"] = roc_auc_score(y, score)
    return {k: (round(v, 4) if isinstance(v, float) else v) for k, v in m.items()}


def per_type_recall(df, pred):
    out = {}
    for t, part in df[df["label"] == 1].groupby("attack_type"):
        out[t] = f"{int(pred[part.index].sum())}/{len(part)}"
    return out


def show(name, m):
    c = m["confusion"]
    auc = f"{m['roc_auc']:.3f}" if "roc_auc" in m else "  -  "
    print(f"  {name:20} P={m['precision']:.3f} R={m['recall']:.3f} F1={m['f1']:.3f} "
          f"FPR={m['false_positive_rate']:.4f} AUC={auc}   TP={c['tp']} FN={c['fn']} FP={c['fp']} TN={c['tn']}")


if __name__ == "__main__":
    df = pd.read_csv(DATA)
    df["hour"] = pd.to_datetime(df["window"], unit="s", utc=True).dt.hour
    train = df[df["hour"] < SPLIT_HOUR].reset_index(drop=True)
    test = df[df["hour"] >= SPLIT_HOUR].reset_index(drop=True)
    fit_part, valid = train[train["hour"] < VALID_HOUR], train[train["hour"] == VALID_HOUR]

    print(f"SPLIT by time at {SPLIT_HOUR}:00 UTC")
    for name, part in [("train", train), ("test", test)]:
        print(f"  {name:5}: {len(part):5} windows, {int(part['label'].sum()):3} attacks "
              f"({part['label'].mean():.2%})  types: {part[part['label'] == 1]['attack_type'].value_counts().to_dict()}")

    # 1) choose the model on the validation hour (never on the test set)
    print(f"\nVALIDATION ({VALID_HOUR}:00-{SPLIT_HOUR}:00 UTC, used to choose the model)")
    val_f1 = {}
    for name, model in make_models().items():
        model.fit(fit_part[FEATURES], fit_part["label"])
        val_f1[name] = f1_score(valid["label"], model.predict(valid[FEATURES]), zero_division=0)
        print(f"  {name:20} F1={val_f1[name]:.3f}")
    chosen = max(val_f1, key=val_f1.get)
    print(f"  chosen: {chosen}")

    # 2) refit on the whole training period, evaluate once on the test period
    results = {"split_utc_hour": SPLIT_HOUR, "chosen_model": chosen, "train": {}, "test": {},
               "per_type_recall_test": {}}
    print(f"\nTEST ({SPLIT_HOUR}:00 UTC onwards, never seen in training)")
    rules_test = looks_abnormal(test).astype(int).values
    results["test"]["baseline_rules"] = metrics(test["label"], rules_test)
    results["per_type_recall_test"]["baseline_rules"] = per_type_recall(test, rules_test)
    show("baseline_rules", results["test"]["baseline_rules"])

    fitted = {}
    for name, model in make_models().items():
        model.fit(train[FEATURES], train["label"])
        fitted[name] = model
        pred, score = model.predict(test[FEATURES]), model.predict_proba(test[FEATURES])[:, 1]
        results["test"][name] = metrics(test["label"], pred, score)
        results["train"][name] = metrics(train["label"], model.predict(train[FEATURES]),
                                         model.predict_proba(train[FEATURES])[:, 1])
        results["per_type_recall_test"][name] = per_type_recall(test, pred)
        show(name, results["test"][name])

    print("\nOVERFITTING CHECK (F1 on training period vs test period)")
    for name in fitted:
        print(f"  {name:20} train F1={results['train'][name]['f1']:.3f}   test F1={results['test'][name]['f1']:.3f}")

    print("\nATTACKS CAUGHT ON TEST, BY TYPE")
    for name, d in results["per_type_recall_test"].items():
        print(f"  {name:20} {d}")

    # 3) the leakage trap: a random split mixes neighbouring windows of the same attack
    tr, te = train_test_split(df, test_size=0.3, stratify=df["label"], random_state=42)
    leak = make_models()[chosen].fit(tr[FEATURES], tr["label"])
    leak_f1 = f1_score(te["label"], leak.predict(te[FEATURES]), zero_division=0)
    results["random_split_f1_for_comparison"] = round(leak_f1, 4)
    print(f"\nLEAKAGE COMPARISON ({chosen}): random split F1={leak_f1:.3f}  vs  "
          f"honest time split F1={results['test'][chosen]['f1']:.3f}")

    print("\nWHAT THE MODELS LEARNED")
    rf = fitted["random_forest"]
    imp = sorted(zip(FEATURES, rf.feature_importances_), key=lambda x: -x[1])
    print("  random forest, top features:", ", ".join(f"{f} {v:.2f}" for f, v in imp[:5]))
    lr = fitted["logistic_regression"][-1]
    coef = sorted(zip(FEATURES, lr.coef_[0]), key=lambda x: -abs(x[1]))
    print("  logistic regression, largest weights:", ", ".join(f"{f} {v:+.2f}" for f, v in coef[:5]))
    results["rf_feature_importance"] = {f: round(float(v), 4) for f, v in imp}
    results["lr_weights"] = {f: round(float(v), 4) for f, v in coef}

    MODEL_OUT.parent.mkdir(exist_ok=True)
    joblib.dump({"model": fitted[chosen], "name": chosen, "features": FEATURES,
                 "window_s": WINDOW_S, "split_utc_hour": SPLIT_HOUR,
                 "trained_utc": datetime.now(timezone.utc).isoformat(timespec="seconds")}, MODEL_OUT)
    RESULTS_OUT.parent.mkdir(exist_ok=True)
    RESULTS_OUT.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"\nsaved model -> {MODEL_OUT.relative_to(ROOT)}   results -> {RESULTS_OUT.relative_to(ROOT)}")