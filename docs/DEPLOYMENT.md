# Deployment configuration

PhishGuard AI has a local development mode and an explicit anonymous public demo mode. The public mode keeps URL inference, transient email text/link analysis, optional DNS checks, and optional reputation lookup available. The backend does not initialize SQLite or expose shared history routes. The frontend may keep a capped, redacted URL-result history in the current browser only. Email contents and email-analysis results are never stored. It does not add authentication or per-visitor backend storage.

## Environment variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `PHISHGUARD_PUBLIC_DEMO` | `false` | Set to `true` to disable URL-analysis persistence, all history endpoints, and OpenAPI/Swagger/ReDoc routes. Other values leave local behavior enabled. |
| `VITE_PUBLIC_DEMO` | `false` | Set to `true` when building the frontend for public demo mode. Keeps History in the interface but routes its operations to redacted browser-local storage; no backend history request is made. |
| `VITE_API_BASE_URL` | `/api` | Frontend API base. The default preserves the Vite `/api` development/preview proxy. For a separately hosted backend, use its origin, for example `https://api.example.org`; trailing slashes are removed. This is a build-time Vite variable. |
| `VITE_API_PROXY_TARGET` | `http://127.0.0.1:8000` | Local Vite dev/preview proxy destination when `VITE_API_BASE_URL=/api`. Set it to the local backend origin if the API listens on another port, such as `http://127.0.0.1:8001`. It is not used by production static hosting. |
| `VITE_ENABLE_WEBSITE_INSPECTION` | enabled | Optional frontend opt-out. Setting it to `false` hides inspection. Setting it to `true` cannot override the backend capability response or enable the backend route. |
| `HOST` | `127.0.0.1` | Host address passed to Uvicorn. Set to `0.0.0.0` when the hosting platform requires binding to all interfaces. |
| `PORT` | `8000` | Integer port passed to Uvicorn; set this from the hosting provider's assigned port. |
| `PHISHGUARD_MODEL_PATH` | `outputs/phase-a/url_model.joblib` | Optional path to the existing compatible URL classifier artifact. |
| `PHISHGUARD_NOVELTY_PATH` | `outputs/phase-a-novelty/novelty_detector.joblib` | Optional path to the existing novelty artifact. Missing/incompatible novelty remains unavailable without disabling URL inference. |
| `PHISHGUARD_EMAIL_MODEL_PATH` | `outputs/phase-email/email_model.joblib` | Optional path to the separately trained email-text artifact. A missing/incompatible artifact makes only the email-text result unavailable. |
| `PHISHGUARD_ENABLE_WEBSITE_INSPECTION` | `true` outside Render | Local backend inspection switch. Render always omits `/inspect-website` when its platform `RENDER=true` variable is present, even if this switch is true. |
| `GOOGLE_SAFE_BROWSING_API_KEY` | unset | Optional backend-only key for the opt-in Google Safe Browsing lookup. Never set a provider key in a `VITE_` variable. Safe Browsing's free API is restricted to non-commercial use and has project quota limits. |
| `PHISHGUARD_CORS_ORIGINS` | unset | Optional comma-separated exact HTTP(S) origins, with no paths or wildcards. If unset/empty, no CORS middleware is added. Credentials are never enabled. |
| `PHISHGUARD_DB_PATH` | `backend/data/analysis_history.sqlite3` | Local-mode SQLite database file. Public demo mode does not initialize or write this database. |
| `PHISHGUARD_HISTORY_RETENTION_DAYS` | `30` | Delete URL history older than this many days during startup and history reads/writes. Set `0` to disable expiration; valid range is 0–36,500. |

The two public-mode switches are intentionally set independently: `PHISHGUARD_PUBLIC_DEMO=true` protects the backend by disabling persistence and shared history routes, while `VITE_PUBLIC_DEMO=true` selects browser-local URL history and avoids backend history calls. Set both for a public deployment. Vite variables are embedded when the frontend is built; backend variables must be set in the API process environment before startup.

## Public demo deployment

Configure the API process with `PHISHGUARD_PUBLIC_DEMO=true`, the host's `HOST` and `PORT`, compatible model artifact paths if they differ from defaults, and the exact frontend origin in `PHISHGUARD_CORS_ORIGINS` when frontend and API are hosted separately. Build the frontend with `VITE_PUBLIC_DEMO=true` and `VITE_API_BASE_URL` set to the API origin. A same-origin reverse proxy can instead keep the default `/api` base and route that prefix to FastAPI.

For Render web services, set `HOST=0.0.0.0` and use the platform-assigned `PORT`; configure the Render health-check path as `/healthz`. Render sets `RENDER=true`, and this backend omits `/inspect-website` regardless of `PHISHGUARD_ENABLE_WEBSITE_INSPECTION`. `/healthz` reports `website_inspection_available=false`; the frontend checks this field before showing the Website inspection route or LIVE PAGE selector. Keep the backend gate until destination-level outbound controls and request abuse controls are available. Render outbound IP ranges describe source addresses, not destination restrictions. The Vercel setup is frontend-only: `.vercelignore` excludes `backend`, and `vercel.json` rewrites SPA routes. Vercel does not host FastAPI.

In this mode, `POST /analyze` still executes the selected model and returns its real prediction, explanations, and novelty result, but does not persist the URL or result on the backend. The frontend stores only a capped set of redacted URL result summaries in browser local storage; those records are device/browser-specific and clearable. Email parsing and extracted-link screening remain transient and email data is never added to browser history. Backend `GET /history`, `GET /history/{id}`, both history DELETE endpoints, and `/openapi.json`, `/docs`, and `/redoc` are unavailable. Local mode retains SQLite history and API documentation when `PHISHGUARD_PUBLIC_DEMO` is absent or false.

This is an anonymous demo, not an authenticated service. It does not provide per-user identity or rate limiting; configure appropriate platform or edge controls if public traffic requires them. Do not describe model scores as calibrated probabilities. Domain DNS policy checks do not verify individual message authentication, and the email model has substantial false positives in its independent validation set. Static inspection is local-development-only, not browser/DOM inspection.

## Deployment readiness checklist

- Provide the existing trusted `url-classifier-3` artifact at `PHISHGUARD_MODEL_PATH`; provide the optional `url-novelty-1` artifact at `PHISHGUARD_NOVELTY_PATH`. Do not rebuild artifacts as part of application startup.
- The URL classifier artifact is required for `/healthz` to be ready. Model files are Git-ignored; supply verified artifacts through the existing trusted release process or retrain from the documented, checksummed dataset. Do not add joblib files to Git or serve them from the public Vercel `public/` directory.
- The email model artifact is Git-ignored and optional at runtime. Until a trusted artifact delivery path is arranged, omit it and let the email-text result report unavailable. Do not commit the local trained artifact.
- Keep `PHISHGUARD_ENABLE_WEBSITE_INSPECTION` false on non-Render public API hosts; on Render the code-level guard omits the route whenever `RENDER=true`.
- Install the pinned backend requirements from `backend/requirements.txt` and build the frontend from the committed npm lockfile.
- Set `HOST` and `PORT` from the selected hosting environment. Bind to `0.0.0.0` only when required by the host.
- For an anonymous public demo, set both `PHISHGUARD_PUBLIC_DEMO=true` and `VITE_PUBLIC_DEMO=true`. Set `VITE_API_BASE_URL` to the API origin when the API is hosted separately, and configure its exact origin in `PHISHGUARD_CORS_ORIGINS`.
- Keep model and data files outside untrusted upload paths. Joblib model artifacts are pickle-based and must come from a trusted project source.
- Review the external false-positive rate before using any model output operationally. The public demo is not a protective security service and has no rate limiting or user authentication.
- Run the final local regression suite and a browser smoke test against the exact build and environment variables intended for deployment.

## Start locally

From the repository root, use two PowerShell terminals. In Terminal 1, the backend defaults to local inspection enabled and binds to `127.0.0.1:8000`:

```powershell
python -m backend.src.api
```

In Terminal 2:

```powershell
npm.cmd run dev
```

Vite enables the inspection page only in development, uses the `/api` proxy, and the API enables inspection by default outside Render. For backend port 8001, set `$env:PORT='8001'` before the backend command and `$env:VITE_API_PROXY_TARGET='http://127.0.0.1:8001'` before the frontend command. Successful local URL analyses are saved to the configured SQLite file.
