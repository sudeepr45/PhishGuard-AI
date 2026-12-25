# Static website inspection (Phase 1)

`POST /inspect-website` is a separate, transient service from URL classification. It accepts explicit HTTP or HTTPS URLs on standard ports and fetches one bounded HTML response at a time. It uses pinned direct sockets, Python's HTTP/TLS libraries plus the system and certifi public CA roots, and `html.parser`; it does not run JavaScript, load remote images, submit forms, click controls, or persist request URLs or results.

The static parser reports form and input counts, password and credential-related fields, credential-bearing forms whose action host differs from the inspected host, external-link counts, selected suspicious link signals, and likely displayed-domain/destination mismatches. These are heuristic observations, not a phishing verdict. No finding does not mean a page is benign. HTTPS is reported as a transport scheme observation; it does not certify site identity or TLS quality.

## Request

```json
{"url":"https://example.com/login"}
```

## Response states

- `inspected`: bounded HTML was fetched and parsed; the response includes the final URL, redirect list, HTTP status, HTTPS scheme observations, signal counts and limitations.
- `blocked`: a URL, DNS answer or redirect violated an SSRF policy. The blocked target was not fetched.
- `unavailable`: DNS, network, status, content-type, encoding, size, redirect or time limits prevented inspection. This is not a negative security finding.

Invalid input syntax is rejected with HTTP 422. The endpoint is independent of classifier and novelty artifact readiness. It does not write to SQLite in either local or public-demo mode.

## Network safety controls

- Only HTTP and HTTPS schemes and their standard ports (80 and 443) are accepted. Credentials in URLs, localhost names, `.localhost`, `.local`, `.internal`, metadata hostnames, and private, reserved, transition, translation, multicast, documentation, and other special-use IP ranges are rejected for both literal targets and every DNS answer.
- DNS results are resolved before each request and every returned address must be globally routable. The socket connects directly to the selected validated address. For HTTPS, the original hostname remains the TLS server name and certificate hostname check.
- Redirects are not followed automatically. Each target is parsed, resolved, checked and pinned again; at most four redirects are followed.
- The fetch has an 18-second total budget, a 3-second DNS timeout, 4-second connect/read socket timeouts and a 1,000,000-byte response cap. Only `text/html` and `application/xhtml+xml` with identity encoding are parsed.
- The request sends a basic GET with no credentials, cookies or referrer. The response is parsed as text only. No JavaScript is executed. Transport failures log only a failure category and exception class; URL paths, query values, credentials and raw exception text are not logged.
- URL queries and fragments are omitted from displayed result URLs. Request data and HTML are not logged or stored by this endpoint.

These application checks reduce SSRF exposure but do not replace network egress controls. The client opens a fresh socket for each request, connects only to the validated numeric socket address, and does not use environment-configured HTTP proxies or a reusable connection pool. HTTPS still verifies the requested hostname against the certificate. Redirects are validated before they are displayed or fetched. DNS rebinding between preflight and connect cannot change the pinned socket destination.

Live Website Inspection is capability-gated. It is enabled outside Render by default for local development and can be disabled with `PHISHGUARD_ENABLE_WEBSITE_INSPECTION=false`. Render sets `RENDER=true`; the backend omits `/inspect-website` even if the local switch is true and reports `website_inspection_available=false` from `/healthz`. The frontend waits for an explicit `true` before showing `/inspect`, the nav item, or LIVE PAGE. Missing, invalid, unreachable, or false capability information keeps those controls hidden. Keep public Render disabled until destination-level egress controls and request abuse controls are available. Render web services require binding to `0.0.0.0` and the assigned `PORT`; Render outbound IP settings identify source addresses, not destination allowlists. Vercel is a static frontend and `.vercelignore` excludes `backend`; it does not host this API.

For local development, `/inspect` is a frontend route. The browser sends `POST /api/inspect-website`; Vite removes `/api` and proxies to the backend. The default local proxy target is port 8000. If the API is on port 8001, set `VITE_API_PROXY_TARGET=http://127.0.0.1:8001` before starting Vite. `PHISHGUARD_PUBLIC_DEMO=true` disables OpenAPI docs but does not control inspection; `PHISHGUARD_ENABLE_WEBSITE_INSPECTION=false` removes the route.

## Limitations

Client-rendered content and post-load network activity are invisible. Form indicators can be absent, misleading or benign. External action host differences and anchor text mismatches are heuristics. The service does not validate certificates as a phishing verdict, query threat intelligence, or determine whether credentials would actually be collected. Treat results as partial page observations only.
