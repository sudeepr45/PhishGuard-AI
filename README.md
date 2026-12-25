# PHISHGUARD AI

**AI-based phishing URL classification research prototype**<br>
Final-year B.Tech Information Science and Engineering project, REVA University<br>
Academic year 2025–2026

PhishGuard AI classifies HTTP(S) URL strings using 17 deterministic lexical and structural measurements. The React application displays the selected Logistic Regression prediction, uncalibrated model scores, model metadata, a separate novelty result, and mathematical contributions. It also offers transient email text/link screening, domain DNS policy inspection, an optional Safe Browsing lookup, capability-gated static website inspection, and URL history. In public-demo mode, redacted URL result records are kept only in browser local storage; they are never sent to backend history. Email content is never stored.

This is a research application, not a verified security verdict. URL classification never visits the submitted destination. Website inspection appears only when `/healthz` explicitly reports the capability; Render currently omits that route until destination-level egress and abuse controls are available.

## Abstract

PhishGuard AI is a research application for URL and email screening. URL classification validates HTTP(S) input, derives 17 deterministic URL features, and applies a frozen StandardScaler plus class-balanced Logistic Regression pipeline. A separately trained Isolation Forest reports structural novelty. Email analysis runs a separate TF-IDF text baseline and URL link screening; DNS policy checks and opt-in reputation lookup remain separate signals. Experiments show poor external URL and email generalization, including high false-positive rates.

## Problem and purpose

Phishing links can imitate legitimate services and exploit URL patterns to mislead people. This project studies whether URL-string characteristics can support binary phishing/legitimate classification using a prepared research dataset and a reproducible machine-learning pipeline. Its output is intended for academic demonstration and evaluation, not as a replacement for browser protections or human security judgment.

### Objectives

- Build a URL-only classification workflow with safe input validation; keep destination fetching in a separate, local-only inspection feature.
- Use reproducible preprocessing, ordered feature extraction, saved model artifacts, and a separate novelty signal.
- Provide transient email text and link screening without presenting it as email authentication.
- Inspect domain-level SPF, DKIM and DMARC DNS policy without claiming message-level authentication.
- Retain useful URL analysis history while minimizing stored URL secrets and automatically expiring old records.
- Report dataset, held-out, and external results separately, including known generalization failures.

### Existing and proposed systems

The existing baseline is manual inspection of a URL or email, which can be inconsistent and offers no reproducible model evidence. The proposed system adds deterministic URL features, a frozen Logistic Regression screening result, a separate Isolation Forest novelty result, structured API output, transient email link screening, and local history. It is a research aid and does not replace browser protection, reputation services, or sender authentication.

## What is implemented

- URL-only classification through a React 19 and TypeScript frontend.
- FastAPI inference using model version `url-classifier-3` and 17 ordered URL features.
- Prediction result, uncalibrated class scores, threshold and model metadata.
- Per-analysis Logistic Regression contributions that reconstruct the phishing logit, clearly separated from measured URL characteristics.
- A separately loaded `url-novelty-1` Isolation Forest result; missing novelty artifacts do not disable URL classification.
- Transient offline email header parsing and HTTP(S) link screening from plain text and HTML `href` values. Email messages and extracted email URLs are not saved.
- An independent email-text model, reported separately from URL link predictions. Its external legitimate false-positive rate is 35%, so it is not suitable for operational blocking.
- User-triggered SPF/DMARC DNS and selector-specific DKIM record checks. DNS presence does not establish that a message passed authentication.
- Optional Google Safe Browsing reputation lookup. The URL is sent to Google; a missing key or provider failure is unavailable, never a clean result.
- Local-development-only static website inspection with SSRF guards, bounded fetches and no script execution. It is disabled in production Vite builds and forcibly disabled on Render.
- Local SQLite analysis history outside public-demo mode; public-demo URL history is browser-local, capped, redacted, and deletable. Neither mode stores email content.
- Home, URL Analysis, local Website Inspection, Email Analysis, History and About pages.
- A class-balanced Logistic Regression baseline and Random Forest challenger, selected using the documented validation-only rule.
- Independent external dataset evaluation with raw URL feature recomputation, overlap exclusion, frozen thresholds and saved provenance.

**Technology:** React 19, TypeScript, Vite 8, FastAPI, Python 3.12.10, pandas, scikit-learn, `tldextract`, dnspython (non-Windows DNS), Windows `Resolve-DnsName`, certifi, and SQLite.

The model's 17 inputs are `url_length`, `hostname_length`, `hostname_dot_count`, `subdomain_count`, `hyphen_count`, `digit_count`, `is_ip_hostname`, `uses_https`, `authority_has_at_sign`, `percent_encoding_count`, `malformed_percent_count`, `path_length`, `path_segment_count`, `path_has_dot_segment`, `query_length`, `query_parameter_count`, and `has_fragment`. Definitions are in [backend/FEATURES.md](backend/FEATURES.md).

Website Inspection is a separate bounded static HTML check. It reports partial page indicators without executing scripts or submitting forms; it is not a safety verdict. The frontend checks `/healthz` and shows the route and LIVE PAGE selector only when the backend advertises the endpoint. The public Render service currently keeps it disabled. Email screening includes a separate text baseline, user-triggered DNS policy inspection, and URL link analysis. URL reputation is an optional Google Safe Browsing lookup that requires a backend API key. None of these results is a safety verdict or message authentication proof. Novelty detection is experimental and is not a phishing verdict.

## Architecture

```mermaid
flowchart LR
  U[User] --> R[React frontend]
  R -->|URL, email, DNS and capability API requests| V[Vite API proxy]
  V -->|rewrite /api prefix| F[FastAPI]
  F --> E[Offline email parsing and link extraction]
  E -->|supported HTTP(S) links| X[URL validation and 17-feature extraction]
  E --> EM[Separate email-text model]
  F --> X[URL validation and 17-feature extraction]
  F --> D[SPF, DKIM and DMARC DNS checks]
  F --> T[Optional Google Safe Browsing lookup]
  F --> I[SSRF-checked static HTML inspection (local only)]
  I -->|inspection JSON| V
  T -->|submitted URL text| G[Google Safe Browsing]
  X --> M[Trained Logistic Regression]
  M -->|prediction, scores, metadata and features| F
  F -->|local-mode URL history only| S[(SQLite history)]
  F -->|analysis JSON response| V
  V --> R
  R -->|history request outside public demo| V
  R -->|redacted result in public demo| B[(Browser local storage)]
  S -->|saved records| F
  F -->|history JSON response| V
```

The Vite proxy removes `/api` and forwards requests to the local API at `127.0.0.1:8000` by default; set `VITE_API_PROXY_TARGET` for a different local port. Vite serves the frontend at `http://localhost:5173`. URL analysis never fetches a destination. Website inspection controls appear only when the backend advertises the route through `/healthz`; Render currently omits it. The stack is React/TypeScript, Vite, FastAPI/Pydantic, scikit-learn/joblib, dnspython on non-Windows systems, Windows `Resolve-DnsName` on Windows, and SQLite for non-public local history.

For anonymous public deployment, see [deployment configuration](docs/DEPLOYMENT.md). Set `PHISHGUARD_PUBLIC_DEMO=true` on the backend and build the frontend with `VITE_PUBLIC_DEMO=true`; backend persistence and shared history routes stay disabled, while redacted URL result summaries can be stored in browser local storage. Vercel serves only the frontend. Render omits `/inspect-website`, and the frontend hides inspection unless the backend explicitly advertises the capability. Keep it disabled until destination-level egress and abuse controls exist.

## Dataset and model

Training uses the [UCI PhiUSIIL Phishing URL (Website) Dataset, ID 967](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+website+dataset). The training script reads only `URL` and `label`; precomputed fields such as `FILENAME` and `URLSimilarityIndex` are excluded. See [data/README.md](data/README.md) and [docs/MODEL_METHODOLOGY.md](docs/MODEL_METHODOLOGY.md) for provenance, cleaning, features, splitting, model selection, results and limitations.

The selected runtime model is class-balanced Logistic Regression (`url-classifier-3`). Its corrected validation results are accuracy **0.93415**, phishing precision **0.98043**, recall **0.86388**, F1 **0.91847**, false-positive rate **0.012976**, and ROC-AUC **0.97007**; confusion matrix `[[26547, 349], [2755, 17484]]`. Corrected final-test results are accuracy **0.93427**, precision **0.98055**, recall **0.86100**, F1 **0.91689**, false-positive rate **0.012425**, and ROC-AUC **0.96306**; confusion matrix `[[26467, 333], [2710, 16786]]`.

The corrected Random Forest validation result was accuracy **0.93357**, precision **0.98170**, recall **0.86136**, F1 **0.91760**, false-positive rate **0.012084**, and ROC-AUC **0.97185**, with confusion matrix `[[26571, 325], [2806, 17433]]`. It did not meet the existing selection rule because recall and F1 were below Logistic Regression. No final-test result is reported for the corrected Random Forest: only the validation-selected model is evaluated on the held-out test partition. The previous Random Forest (`url-classifier-2`) results came from the inconsistent raw-URL training pipeline and are historical, not current runtime performance. Test-set labels were used when constructing the grouped partition to balance prevalence; test metrics were not used for model selection. This random snapshot evaluation is not temporal or live-web validation. See [the methodology report](docs/MODEL_METHODOLOGY.md) for candidate and historical metrics and limitations.

## External evaluation

The frozen classifier and novelty detector were separately evaluated on Mendeley Data's *Phishing URL dataset*, version 1 (CC BY 4.0). Source labels `phishing` and `legitimate` were mapped to project labels 1 and 0. Features were recomputed from raw URL values. Exact URL overlaps were counted and all records sharing a registrable domain with the retained PhiUSIIL corpus were excluded, leaving **371,597** records (276,674 legitimate; 94,923 phishing). The result is record- and domain-disjoint, but the dataset names PhishTank among its sources and does not provide row-level lineage; full feed-level independence cannot be established.

The evaluator uses the same canonicalizer and exact ordered 17 features as runtime inference, does not use the external dataset's precomputed features, and loads frozen artifacts without fitting or selecting a threshold. The stored 0.5 classifier threshold was applied unchanged. Class prevalence differs from the PhiUSIIL test set (74.45% legitimate externally versus 57.89% in the test set). Legitimate external URLs also have a longer median URL length (52 versus 28 characters) and more median path segments (2 versus 0) than the internal test set; the external phishing-score median is 1.0 for both classes. This distribution shift and score saturation align with the operating-point failure: the model labeled 238,463 legitimate URLs phishing (86.19% false-positive rate), while detecting 94,623 of 94,923 phishing labels. ROC-AUC 0.771 indicates some ranking signal remains, but it does not rescue the frozen threshold's poor classification behavior. Shared source-feed lineage and label freshness remain unknown. No threshold was changed and no external result was used to tune or replace the model.

On that retained external set, `url-classifier-3` achieved accuracy **0.35747**, phishing precision **0.28408**, recall **0.99684**, F1 **0.44215**, legitimate false-positive rate **0.86189**, and ROC-AUC **0.77114**; confusion matrix `[[38211, 238463], [300, 94623]]`. The high recall accompanies a severe false-positive rate and low accuracy. The `url-novelty-1` unusualness result, treated only as a phishing-alert proxy for metrics, achieved accuracy **0.40733**, precision **0.22635**, recall **0.54597**, F1 **0.32002**, legitimate alert rate **0.64023**, and anomaly-score ROC-AUC **0.44129**; confusion matrix `[[99538, 177136], [43098, 51825]]`. The below-chance novelty ROC-AUC shows that structural unusualness did not rank phishing labels well in this sample. These results do not establish strong external generalization. Full provenance, audit, hashes, and limitations are in [the external evaluation report](docs/EXTERNAL_EVALUATION.md) and `outputs/external-evaluation/evaluation.json`.

## Fresh-checkout setup (Windows PowerShell)

Prerequisites: Python **3.12.10** and Node.js **20.19+ or 22.12+** with npm. Python, scientific-library and URL-suffix-list versions are pinned in `backend/requirements*.txt`; JavaScript packages are locked in `package-lock.json`.

From the repository root, create the backend environment and install its pinned development/test dependencies:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python --version
python -m pip install --upgrade pip
python -m pip install -r backend\requirements-dev.txt
```

In another PowerShell terminal at the repository root, install the frontend dependencies from the lockfile:

```powershell
node --version
npm.cmd ci
```

### Obtain the dataset and model

The working copy may contain the training dataset and runtime model artifacts, but they are Git-ignored and are **not provided by a fresh Git checkout**. There is no hosted model-download endpoint. For a complete demonstration, obtain the trusted classifier at `outputs/phase-a/url_model.joblib` (url-classifier-3) and novelty detector at `outputs/phase-a-novelty/novelty_detector.joblib` (url-novelty-1); their expected hashes and the complete launch checklist are in [docs/FINAL_SUBMISSION_CHECKLIST.md](docs/FINAL_SUBMISSION_CHECKLIST.md). The classifier is required; the novelty artifact is optional for URL classification but required for the separate novelty result.

To reproduce the artifact, download the source archive from the UCI URL already documented in [data/README.md](data/README.md), extract it to the training script's expected path, verify its checksum, and run training manually:

```powershell
New-Item -ItemType Directory -Force data\raw | Out-Null
Invoke-WebRequest -Uri 'https://archive.ics.uci.edu/static/public/967/phiusiil%2Bphishing%2Burl%2Bdataset.zip' -OutFile 'data\raw\phiusiil-uci-967.zip'
if ((Get-FileHash 'data\raw\phiusiil-uci-967.zip' -Algorithm SHA256).Hash -ne '0A639FD03AEA6308C5B1C10C92AA23C2CE1505447A9137271865CD0BADC9A59A') { throw 'UCI archive SHA-256 mismatch.' }
Expand-Archive -LiteralPath 'data\raw\phiusiil-uci-967.zip' -DestinationPath 'data\raw' -Force
if ((Get-FileHash 'data\raw\PhiUSIIL_Phishing_URL_Dataset.csv' -Algorithm SHA256).Hash -ne 'A236549CD369CD80BD478FF8E1779CBF44C58D5C3F79F7A51A1ADBED7D06D1C6') { throw 'UCI CSV SHA-256 mismatch.' }
python -m backend.src.training --dataset 'data\raw\PhiUSIIL_Phishing_URL_Dataset.csv' --output 'outputs\phase-a'
```

The archive SHA-256 recorded in `data/README.md` is `0A639FD03AEA6308C5B1C10C92AA23C2CE1505447A9137271865CD0BADC9A59A`; the CSV SHA-256 is `A236549CD369CD80BD478FF8E1779CBF44C58D5C3F79F7A51A1ADBED7D06D1C6`. Training writes `outputs/phase-a/url_model.joblib` and evaluation JSON files. Training is a deliberate manual step; startup does not train or simulate a model. Alternatively, obtain a trusted, compatible artifact through the project team and place it at `outputs/phase-a/url_model.joblib`. Joblib artifacts are pickle-based and must not be loaded from an untrusted source.

The model loader checks the Python, scikit-learn and `tldextract` versions and feature schema recorded in the artifact. Use the documented environment when reproducing or serving this model.

### Start the application

If the artifact has not yet been created or placed, complete the preceding model step first. In the first PowerShell terminal, from the repository root:

```powershell
.\.venv\Scripts\Activate.ps1
python -m backend.src.api
```

The API binds to `http://127.0.0.1:8000`. In a second terminal at the repository root:

```powershell
npm.cmd run dev
```

Open `http://localhost:5173`. The Vite dev and preview configurations proxy `/api` requests to the local backend. The optional `PHISHGUARD_DB_PATH` selects a SQLite file; otherwise the database is created at `backend/data/analysis_history.sqlite3`. `PHISHGUARD_HISTORY_RETENTION_DAYS` defaults to 30; set it to `0` to disable automatic expiry or to another integer from 1 to 36,500. In non-public mode, SQLite history strips URL credentials, query strings, and fragments, though feature snapshots still reflect the full URL. In public-demo mode, the backend does not initialize SQLite; the frontend stores only redacted URL result records in the current browser. Email content is not stored in either mode. See [.env.example](.env.example).

The API health endpoint is `http://127.0.0.1:8000/healthz`; interactive API documentation is at `http://127.0.0.1:8000/docs`.

## Testing and build

With the virtual environment active:

```powershell
python -m pytest backend\tests -q
npm.cmd run lint
npm.cmd run build
npm.cmd test
```

The build runs TypeScript project checks (`tsc -b`) before the Vite production build. The backend suite includes feature, training-pipeline, API and SQLite tests. Browser-based manual verification is still required for visual and interaction checks; see [docs/DELIVERY_CHECKLIST.md](docs/DELIVERY_CHECKLIST.md).

## API and user workflow

The frontend routes are Home (`/`), URL Analysis (`/analyze`), capability-gated Website Inspection (`/inspect`), Email Analysis (`/email`), History (`/history` and `/history/{id}`), and About (`/about`). The API provides `GET /healthz` with a website-inspection capability signal, URL/email/DNS/reputation routes, backend history routes outside public-demo mode, and `POST /inspect-website` only when the security gate allows it. See [docs/API_AND_DATABASE.md](docs/API_AND_DATABASE.md), [docs/WEBSITE_INSPECTION.md](docs/WEBSITE_INSPECTION.md), and [docs/EMAIL_CLASSIFIER.md](docs/EMAIL_CLASSIFIER.md).

## Future enhancements

- Evaluate on time-separated URL feeds with auditable labels and row-level source provenance.
- If operational use is ever considered, define a separate calibration dataset and false-positive/false-negative target before studying thresholds or retraining.
- Evaluate the separate email classifier on additional time-separated, independently sourced real-world corpora before operational use.
- Consider encrypted or per-user history only if a future product requires multi-user storage; the current local application does not provide identity or encryption.

## Limitations

- The URL classifier and separate novelty detector use URL text only. The email-text classifier is an independent research baseline with high false positives on its independent validation corpus. Domain DNS inspection does not establish message-level authentication. Opt-in Safe Browsing queries send submitted URL text to Google and depend on a backend API key and quota. Static website inspection fetches bounded HTML but misses JavaScript-rendered and later-loaded content.
- Its two class scores are uncalibrated classifier outputs, not calibrated probabilities.
- Logistic Regression coefficient contributions explain the model's additive logit arithmetic; they are not causal explanations. The separate measured URL features describe inputs and do not prove malicious intent.
- Isolation Forest novelty results identify structural deviation from legitimate training URLs. Unusual does not mean phishing, and familiar does not mean legitimate; novelty does not change the phishing prediction.
- The evaluation is a domain-grouped random split of one dataset snapshot, not temporal validation. Phishing prevalence in the held-out test labels was considered when selecting among candidate grouped splits.
- Results do not establish future or live-web generalization, and the dataset's source labels cannot be independently verified for every record.
- External testing is limited by shared public feed sources and absent row-level provenance. Its high false-positive rate and the novelty detector's below-chance ROC-AUC are reported without tuning.
- Non-public history is stored in local SQLite, which is not encrypted. Public-demo history stays in browser local storage, stores only the origin rather than the submitted path/query/fragment, and retains numeric model results needed for the history view. Browser-local records have a 100-record cap and can be individually deleted or cleared. Email content and email-analysis results are not stored.

Email content is handled transiently by an email-text model and URL triage; neither is saved. SPF, DKIM, and DMARC DNS policies can be inspected, but this does not authenticate an individual message. Website inspection uses bounded static HTML parsing; it does not render a browser DOM or execute scripts.

See [docs/DEMO_GUIDE.md](docs/DEMO_GUIDE.md) for a short demonstration plan and [docs/DELIVERY_CHECKLIST.md](docs/DELIVERY_CHECKLIST.md) for packaging and verification items.
