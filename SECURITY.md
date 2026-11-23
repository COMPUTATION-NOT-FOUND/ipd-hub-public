# Security model & threat assessment — IPD Hub (website)

This documents how the platform resists abuse, given that the **local app is given to every player** and is therefore fully under their control.

## Trust boundary

The **website (`ipd-hub`, this repo) is the only authoritative, trusted component.** The local
app (`ipd-app`) runs on each player's own machine and ships the **shared access token**
(`HUB_API_TOKEN`) in its `.env`. Consequences we design around:

- A player can read and modify their *local* copy of the app freely. We cannot prevent that,
  and we don't rely on the local app for any security guarantee.
- Every player knows the access token, so a token-authenticated request means **"some player"**, not a trusted caller. Treat token endpoints as untrusted input.

Therefore: **the website re-validates everything and never trusts data from the local app.**

## Threats & mitigations

### 1. Forcing illegal / malicious strategies onto the website
- Every code-ingestion path runs the hardened AST screen **`is_safe_code`** server-side before
  storing: player submission (`/save-tournament-strategy`), publish-time bot registration
  (`/admin/publish`), admin bot create (`/admin/add-bot-strategy`), and practice-strategy
  create/update. `is_safe_code` blocks imports outside an allow-list, `exec/eval/compile/open/
  input`, dunder/attribute traversal, `str.format` field-traversal tricks, and
  statically-detectable allocation bombs (`range(10**12)`, `int('9'*10**7)`), plus a code-size cap.
- The local app's screen + smoke-test is **UX only**; bypassing it (tampered local app, crafted
  handoff URL, direct POST) still hits the website screen. The browser submission page is
  read-only — there is no free-form authoring there.
- Strategy **names must be unique** across submissions (case-insensitive), so a player can't
  impersonate another entry by name.

### 2. Spoofing identity
- Sign-in is **Google, through Firebase**. The server trusts only the verified Firebase token,
  never a client-supplied identity.
- Session cookies are `HttpOnly`, `SameSite=Lax`, and `Secure` in production (HTTPS). A fresh
  per-request CSP nonce authorizes inline scripts (no `unsafe-inline`), reducing XSS impact.
- Sign-up and sign-in endpoints are rate-limited to slow address probing and spam.
- Browsers cannot reach the database: `firestore.rules` denies everything, and the server uses its
  service account.

### 3. DDoS / resource exhaustion (free-tier PythonAnywhere)
- `flask-limiter` applies global limits (2000/day, 300/hour) plus per-route limits; the most
  abuse-prone endpoints (token read APIs, result-draft staging, sign-up) are tightened.
- `MAX_CONTENT_LENGTH` (256 KB default) rejects oversized request bodies before processing; a
  413 handler returns a clean JSON error.
- `/api/result-draft` is staged with the shared token, so the number of **pending drafts is
  capped** (`MAX_PENDING_DRAFTS`) — a client can't flood Firestore.
- No engine/compute endpoints are exposed publicly for heavy runs; tournaments run on the
  players' machines, not the server.

### 4. Tampering with the app or the data path
- The local app holds no secret beyond the shared token and performs no privileged action; all
  writes go through the website, which re-validates. Publishing results is **admin-login-gated**
  (`/admin/publish`); staging a draft is inert until an admin publishes it.
- Admin error responses return generic messages (details are logged server-side), avoiding stack
  /internal-detail leakage.

## Residual risks (accepted) & options

- **Shared access token.** Because every player has it, token endpoints are effectively
  "open to all players." We keep them low-risk: reads expose only strategy code (intended for practice;
  author PII redacted) and writes are either screened (none here) or admin-gated. *Optional
  hardening:* rotate the token for each tournament, or issue per-player tokens if the API is
  ever expanded to sensitive operations.
- **Free-tier capacity.** Per-IP rate limits and the size/draft caps blunt abuse, but a
  determined, distributed group could still saturate a single free worker. *Optional:* upgrade
  the PythonAnywhere plan or front the site with a CDN/WAF.
- **Local code tampering** is out of scope by design — it only affects that player's own machine
  and cannot bypass the server-side gates above.

## Operational checklist before distributing
- Confirm `HUB_API_TOKEN`, Firebase config, and `FLASK_SECRET_KEY` are set in the website `.env`
  (never shipped to players).
- Confirm production runs over **HTTPS** (so `Secure` cookies work).
- The service-account key lives only on the server; it is never in `ipd-app`.
