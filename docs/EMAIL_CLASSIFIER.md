# Separate email text classifier

`POST /analyze-email` keeps its existing URL-level link screening and adds an independent text-only email baseline. It uses TF-IDF word unigrams/bigrams and class-balanced Logistic Regression (`email-text-1`). It does not reuse the URL model, change its thresholds, or change link predictions. Email text is parsed and scored in memory and is not written to URL history.

## Dataset and reproducible training

The training source is the public `Phishing Email Dataset` mirrored by Hugging Face from the Kaggle `Phishing Email Detection` dataset. The mirror reports LGPL-3.0, 18,650 English rows, `Email Text` and `Email Type` columns, and a 52 MB CSV. The copied CSV was SHA-256 `18ef4fff1acb8986f0ab01e83ede6025420c829656af5a377560fce17e153b97`. The source corpus has 11,322 `Safe Email` and 7,328 `Phishing Email` labels before cleaning.

The local training run used `data/raw/Phishing_Email.csv`. It removed 16 rows missing text or label, 4 empty/oversize rows, 533 rows in exact normalized-text groups with conflicting labels, and 585 duplicate rows after conflict removal. The remaining 17,512 normalized unique messages were split stratified 80/20 using seed 412; exact normalized messages are checked not to overlap between partitions. The model uses an 80,000-feature maximum TF-IDF word vocabulary, 1–2 grams, and logistic regression at threshold 0.5. The compressed artifact is about 1.6 MB.

```powershell
New-Item -ItemType Directory -Force data\raw | Out-Null
Invoke-WebRequest -Uri 'https://huggingface.co/datasets/zefang-liu/phishing-email-dataset/resolve/main/Phishing_Email.csv' -OutFile data\raw\Phishing_Email.csv
Invoke-WebRequest -Uri 'https://zenodo.org/records/23954793/files/Phishing_validation_emails_v3.csv?download=1' -OutFile data\raw\Phishing_validation_emails_v3.csv
python -m backend.src.train_email_classifier --dataset data\raw\Phishing_Email.csv --validation-dataset data\raw\Phishing_validation_emails_v3.csv --output outputs\phase-email
```

## Measured results

The random holdout had 3,503 messages and confusion matrix `[[2153, 43], [17, 1290]]` with row/column order legitimate, phishing. Phishing precision was **0.9677**, recall **0.9870**, F1 **0.9773**, and legitimate false-positive rate **0.0196**.

The independent Zenodo v3 validation file had 2,000 messages, with no exact text overlap removed against the training corpus. Its confusion matrix was `[[650, 350], [18, 982]]`; precision **0.7372**, recall **0.9820**, F1 **0.8422**, and legitimate false-positive rate **0.3500**. The Zenodo record says 95% of its messages are generated from 26 templates per class and the remaining 100 are de-identified real email/SMS communications. This is not representative production evidence. The large false-positive rate is shown in the UI and means this model is not suitable for operational blocking.

## Limitations

The source's collection/label provenance is externally maintained and may be noisy or dated. Exact duplicate removal does not eliminate near-duplicate campaign/template leakage in the random split. The independent validation result is substantially worse than the random holdout. Text-only output does not validate sender identity, links, attachments, or message authentication. Scores are uncalibrated model outputs, not probabilities. The API returns an unavailable state when the model artifact is missing or inference fails.

The training CSVs and model output are local ignored files. Do not load joblib artifacts from untrusted sources. The default runtime artifact path is `outputs/phase-email/email_model.joblib`; override with backend-only `PHISHGUARD_EMAIL_MODEL_PATH`.
