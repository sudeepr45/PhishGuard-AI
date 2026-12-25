"""Train the separate Phase 1 email text baseline and record held-out metrics."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

from .email_classifier import EMAIL_MODEL_VERSION, make_artifact

MAX_TRAINING_TEXT_CHARS = 262_144
RANDOM_STATE = 412


def _metrics(labels, predictions) -> dict:
    matrix = confusion_matrix(labels, predictions, labels=[0, 1])
    tn, fp, _, _ = (int(value) for value in matrix.ravel())
    return {
        "precision_phishing": float(precision_score(labels, predictions, pos_label=1, zero_division=0)),
        "recall_phishing": float(recall_score(labels, predictions, pos_label=1, zero_division=0)),
        "f1_phishing": float(f1_score(labels, predictions, pos_label=1, zero_division=0)),
        "false_positive_rate": float(fp / (fp + tn)) if fp + tn else 0.0,
        "confusion_matrix_labels": ["legitimate", "phishing"],
        "confusion_matrix": matrix.tolist(),
    }


def train(dataset: Path, output: Path, validation_dataset: Path | None = None) -> dict:
    raw_bytes = dataset.read_bytes()
    dataset_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    frame = pd.read_csv(dataset, usecols=["Email Text", "Email Type"])
    before = len(frame)
    frame = frame.dropna(subset=["Email Text", "Email Type"]).copy()
    frame["Email Text"] = frame["Email Text"].astype(str).str.strip()
    missing_removed = before - len(frame)
    too_long_removed = int((~frame["Email Text"].str.len().between(1, MAX_TRAINING_TEXT_CHARS)).sum())
    frame = frame[frame["Email Text"].str.len().between(1, MAX_TRAINING_TEXT_CHARS)]
    frame["_dedupe"] = frame["Email Text"].str.casefold().str.split().str.join(" ")
    unknown_labels_removed = int((~frame["Email Type"].isin(["Safe Email", "Phishing Email"])).sum())
    frame = frame[frame["Email Type"].isin(["Safe Email", "Phishing Email"])]
    label_counts = frame.groupby("_dedupe")["Email Type"].nunique()
    conflicting = set(label_counts[label_counts > 1].index)
    conflicting_removed = int(frame["_dedupe"].isin(conflicting).sum())
    frame = frame[~frame["_dedupe"].isin(conflicting)]
    dedupe_removed = len(frame) - frame["_dedupe"].nunique()
    frame = frame.drop_duplicates("_dedupe", keep="first")
    labels = frame["Email Type"].map({"Safe Email": 0, "Phishing Email": 1})
    known = labels.notna()
    frame = frame.loc[known]
    labels = labels.loc[known].astype(int)
    train_texts, test_texts, train_labels, test_labels = train_test_split(
        frame["Email Text"], labels, test_size=0.2, random_state=RANDOM_STATE, stratify=labels,
    )
    if set(train_texts.str.casefold().str.split().str.join(" ")) & set(test_texts.str.casefold().str.split().str.join(" ")):
        raise RuntimeError("Exact normalized duplicate leakage detected across train/test split.")
    model = Pipeline([
        ("tfidf", TfidfVectorizer(
            lowercase=True, strip_accents="unicode", ngram_range=(1, 2),
            max_features=80_000, min_df=2, max_df=0.995, sublinear_tf=True,
            token_pattern=r"(?u)\b\w+\b",
        )),
        ("classifier", LogisticRegression(max_iter=1000, class_weight="balanced", random_state=RANDOM_STATE)),
    ])
    model.fit(train_texts.tolist(), train_labels.to_numpy())
    predictions = model.predict(test_texts.tolist())
    metrics = {
        "dataset": dataset.name,
        "dataset_sha256": dataset_sha256,
        "rows_in_source": before,
        "rows_after_cleaning_and_exact_deduplication": len(frame),
        "removed_missing_text_or_label": missing_removed,
        "removed_oversized_or_empty_text": too_long_removed,
        "removed_unknown_labels": unknown_labels_removed,
        "removed_conflicting_exact_duplicates": conflicting_removed,
        "removed_exact_duplicate_rows": dedupe_removed,
        "test_rows": len(test_labels),
        "split": "stratified 80/20 holdout after normalized exact-duplicate removal",
        "random_state": RANDOM_STATE,
        "threshold": 0.5,
        **_metrics(test_labels, predictions),
        "limitations": [
            "Exact normalized duplicate messages were removed before splitting; near-duplicate campaigns or templates may still cross the random split.",
            "The source labels and collection process are externally curated and may be noisy or dated; scores do not establish real-world performance.",
            "The corpus is English text and does not include trustworthy message-level authentication evidence.",
        ],
    }
    if validation_dataset is not None:
        external_bytes = validation_dataset.read_bytes()
        external = pd.read_csv(validation_dataset, usecols=["Email Text", "Email Type"])
        external = external.dropna(subset=["Email Text", "Email Type"]).copy()
        external["Email Text"] = external["Email Text"].astype(str).str.strip()
        external["_dedupe"] = external["Email Text"].str.casefold().str.split().str.join(" ")
        training_texts = set(frame["_dedupe"])
        overlap = external["_dedupe"].isin(training_texts)
        external = external[~overlap]
        external_labels = external["Email Type"].map({"Safe Email": 0, "Phishing Email": 1})
        valid_external = external_labels.notna() & external["Email Text"].str.len().between(1, MAX_TRAINING_TEXT_CHARS)
        external = external.loc[valid_external]
        external_labels = external_labels.loc[valid_external].astype(int)
        external_predictions = model.predict(external["Email Text"].tolist())
        metrics["external_validation"] = {
            "dataset": validation_dataset.name,
            "dataset_sha256": hashlib.sha256(external_bytes).hexdigest(),
            "rows_in_source": int(len(pd.read_csv(validation_dataset, usecols=["Email Text"]))),
            "rows_scored_after_exact_overlap_filter": len(external),
            "exact_text_overlaps_with_training_corpus_removed": int(overlap.sum()),
            "split": "independent held-out source; no records used for fitting or threshold selection",
            "intended_use_note": "The source describes this 2,000-record collection as a validation set; 95% are generated from templates and 5% are de-identified real messages.",
            **_metrics(external_labels, external_predictions),
        }
    artifact = make_artifact(model, dataset_sha256, metrics)
    output.mkdir(parents=True, exist_ok=True)
    joblib.dump(artifact, output / "email_model.joblib", compress=3)
    (output / "evaluation.json").write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    return metrics


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", type=Path, default=Path("data/raw/Phishing_Email.csv"))
    parser.add_argument("--output", type=Path, default=Path("outputs/phase-email"))
    parser.add_argument("--validation-dataset", type=Path, default=None)
    args = parser.parse_args()
    metrics = train(args.dataset, args.output, args.validation_dataset)
    print(json.dumps({"model_version": EMAIL_MODEL_VERSION, **metrics}, indent=2))


if __name__ == "__main__":
    main()
