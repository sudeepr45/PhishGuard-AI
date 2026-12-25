from __future__ import annotations

import joblib
import pandas as pd
from fastapi.testclient import TestClient
import pytest
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

from backend.src.email_classifier import EmailModelError, load_email_artifact, make_artifact, score_email_text, validate_email_artifact
import backend.src.api as api_module
from backend.src.api import create_app
from backend.src.train_email_classifier import train
from backend.tests.test_api import make_artifact as make_url_artifact


def make_model():
    model = Pipeline([
        ("tfidf", TfidfVectorizer(ngram_range=(1, 2))),
        ("classifier", LogisticRegression(max_iter=100)),
    ])
    model.fit(
        ["normal meeting notes for today", "ordinary team update", "verify your account password now", "urgent account password reset"],
        [0, 0, 1, 1],
    )
    return model


def test_email_classifier_is_separate_text_model_and_scores_both_classes():
    artifact = make_artifact(make_model(), "dataset-hash", {})
    result = score_email_text("urgent verify your account password", artifact)
    assert result["status"] == "available"
    assert result["model_version"] == "email-text-1"
    assert result["model_algorithm"] == "tfidf_logistic_regression"
    assert result["prediction"] == "phishing"
    assert 0 <= result["phishing_score"] <= 1
    assert result["legitimate_score"] == pytest.approx(1 - result["phishing_score"])


def test_email_artifact_loads_from_its_own_path_and_rejects_bad_metadata(tmp_path):
    path = tmp_path / "email_model.joblib"
    joblib.dump(make_artifact(make_model(), "dataset-hash", {}), path)
    assert load_email_artifact(path)["model_version"] == "email-text-1"
    with pytest.raises(EmailModelError):
        validate_email_artifact({"model_version": "url-classifier-3"})


def test_training_removes_duplicate_and_conflicting_text_before_holdout(tmp_path):
    rows = []
    for index in range(12):
        rows.append({"Email Text": f"safe ordinary project status message number {index}", "Email Type": "Safe Email"})
        rows.append({"Email Text": f"phishing urgent verify password credential notice number {index}", "Email Type": "Phishing Email"})
    rows.extend([
        {"Email Text": "duplicate safe message", "Email Type": "Safe Email"},
        {"Email Text": "duplicate safe   message", "Email Type": "Safe Email"},
        {"Email Text": "conflict message exact", "Email Type": "Safe Email"},
        {"Email Text": "conflict   message exact", "Email Type": "Phishing Email"},
    ])
    dataset = tmp_path / "small.csv"
    pd.DataFrame(rows).to_csv(dataset, index=False)
    metrics = train(dataset, tmp_path / "output")
    assert metrics["removed_exact_duplicate_rows"] >= 1
    assert metrics["removed_conflicting_exact_duplicates"] == 2
    artifact = joblib.load(tmp_path / "output" / "email_model.joblib")
    assert artifact["metrics"]["test_rows"] == metrics["test_rows"]


def test_email_api_keeps_text_prediction_independent_from_url_link_predictions(monkeypatch, tmp_path):
    email_artifact = make_artifact(make_model(), "dataset-hash", {})
    model_path = tmp_path / "email_model.joblib"
    joblib.dump(email_artifact, model_path)
    monkeypatch.setenv("PHISHGUARD_PUBLIC_DEMO", "true")
    monkeypatch.setattr(api_module, "load_email_artifact", lambda _path: email_artifact)
    client = TestClient(create_app(artifact=make_url_artifact(), email_model_path=model_path))
    response = client.post("/analyze-email", json={
        "raw_email": "From: sender@example.org\nSubject: Review\n\nUrgent verify your account password now.",
    })
    assert response.status_code == 200
    body = response.json()
    assert body["email_classification"]["status"] == "available"
    assert body["email_classification"]["model_version"] == "email-text-1"
    assert body["email_classification"]["model_algorithm"] == "tfidf_logistic_regression"
    assert body["extracted_link_count"] == 0


def test_email_api_reports_missing_classifier_as_unavailable(monkeypatch):
    monkeypatch.setenv("PHISHGUARD_PUBLIC_DEMO", "true")
    monkeypatch.setattr(api_module, "load_email_artifact", lambda _path: (_ for _ in ()).throw(EmailModelError("missing")))
    client = TestClient(create_app(artifact=make_url_artifact()))
    result = client.post("/analyze-email", json={"raw_email": "Subject: Hello\n\nText only"}).json()
    assert result["email_classification"]["status"] == "unavailable"
    assert result["email_classification"]["reason"] == "model_not_configured"
