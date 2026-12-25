"""Separate text-only email classifier artifact and inference contract."""

from __future__ import annotations

import platform
from pathlib import Path
from typing import Any

import joblib
import sklearn
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer

EMAIL_MODEL_VERSION = "email-text-1"
EMAIL_ARTIFACT_SCHEMA = 1
DEFAULT_EMAIL_MODEL_PATH = Path("outputs/phase-email/email_model.joblib")


class EmailModelError(RuntimeError):
    pass


def validate_email_artifact(value: Any) -> dict:
    if not isinstance(value, dict) or value.get("schema_version") != EMAIL_ARTIFACT_SCHEMA or value.get("model_version") != EMAIL_MODEL_VERSION:
        raise EmailModelError("Email model artifact metadata is incompatible.")
    model = value.get("model")
    if not isinstance(model, Pipeline) or list(model.named_steps) != ["tfidf", "classifier"]:
        raise EmailModelError("Email model pipeline is incompatible.")
    if not isinstance(model.named_steps["tfidf"], TfidfVectorizer) or not isinstance(model.named_steps["classifier"], LogisticRegression):
        raise EmailModelError("Email model components are incompatible.")
    if not hasattr(model, "classes_") or list(model.classes_) != [0, 1]:
        raise EmailModelError("Email model classes are incompatible.")
    return value


def load_email_artifact(path: Path) -> dict:
    try:
        return validate_email_artifact(joblib.load(path))
    except EmailModelError:
        raise
    except Exception as exc:
        raise EmailModelError("Email model artifact is missing or unreadable.") from exc


def score_email_text(text: str, artifact: dict) -> dict:
    valid = validate_email_artifact(artifact)
    probabilities = valid["model"].predict_proba([text])[0]
    phishing_score = float(probabilities[list(valid["model"].classes_).index(1)])
    threshold = float(valid.get("decision_threshold", 0.5))
    phishing = phishing_score >= threshold
    return {
        "status": "available",
        "prediction": "phishing" if phishing else "legitimate",
        "phishing_score": phishing_score,
        "legitimate_score": 1.0 - phishing_score,
        "decision_threshold": threshold,
        "model_version": valid["model_version"],
        "model_algorithm": "tfidf_logistic_regression",
        "interpretation": "Separate email-text model score; not calibrated probability and not message authentication evidence.",
    }


def make_artifact(model: Pipeline, dataset_sha256: str, metrics: dict) -> dict:
    return {
        "schema_version": EMAIL_ARTIFACT_SCHEMA,
        "model_version": EMAIL_MODEL_VERSION,
        "model_algorithm": "tfidf_logistic_regression",
        "model": model,
        "decision_threshold": 0.5,
        "dataset_sha256": dataset_sha256,
        "metrics": metrics,
        "scikit_learn_version": sklearn.__version__,
        "python_version": platform.python_version(),
    }
