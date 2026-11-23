from flask import Flask, render_template, request, jsonify, session, redirect, url_for, flash, g, abort
import json
import random
import ast
import re
import secrets
import math
import logging
import os
import sys
import threading
import time
import uuid
from random import randint
from itertools import combinations
from logging_config import setup_logging

# Load environment variables from a .env file BEFORE importing anything that reads
# config at import time. auth_utils -> firebase_config reads FLASK_ENV / Firebase
# credentials, and auth_utils reads LOCAL_MODE, all at module load -- so the .env
# load MUST happen before those imports below or .env is ignored. Also runs before
# the os.environ reads later in this file (FLASK_SECRET_KEY etc.). This lets secrets
# live in a git-ignored .env instead of being hard-coded in the WSGI file.
# No-op if python-dotenv isn't installed or no .env exists.
try:
    from dotenv import load_dotenv
    # Load the .env sitting next to this file by absolute path. On PythonAnywhere
    # the WSGI process runs from a different working directory, so a bare
    # load_dotenv() (which searches CWD) silently finds nothing and leaves
    # FLASK_SECRET_KEY unset -> the app crashes on import. An absolute path makes
    # the load independent of the working directory.
    _env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), '.env')
    load_dotenv(_env_path)
except ImportError:
    pass

from auth_utils import verify_firebase_token, create_or_update_user, get_user_role, login_required, admin_required, is_admin
from audit_utils import log_audit_event, get_request_context
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
# This is the WEBSITE (ipd-hub): it stores/serves strategies and shows results but runs
# NO simulations, so the engine modules are intentionally absent. Their imports are made
# optional; the compute routes that reference them are disabled in HUB_MODE and never run.
try:
    from payoff_models import PairwiseMatrixPayoff, PublicGoodsPayoff, KCooperatorTensorPayoff
    from n_player_simulation import group_tournament, call_strategy
except ImportError:
    PairwiseMatrixPayoff = PublicGoodsPayoff = KCooperatorTensorPayoff = None
    group_tournament = call_strategy = None
from tournament_package import sha256_text, canonical_json, build_tournament_package

# --- SECURITY & LIMITS ---
# Shared instruction cap. Same file as the local app's instruction_limit.py: see it for why the
# tracer is never switched off after each call (Python 3.13+ counter overflow).
from instruction_limit import (InstructionLimitExceeded, EngineTraceError,  # noqa: F401
                               MAX_STRATEGY_INSTRUCTIONS, run_with_limit, release_tracer)

# Per-match wall-clock budget (seconds). A single match that overruns this — e.g. a
# pathological strategy that loops near the instruction cap every round — is ended
# early and scored from the rounds completed so far, so one match can't consume the
# whole request/worker budget on PythonAnywhere free tier. Set 0 to disable.
try:
    MATCH_TIME_BUDGET_SECONDS = float(os.environ.get('MATCH_TIME_BUDGET_SECONDS', '20'))
except (TypeError, ValueError):
    MATCH_TIME_BUDGET_SECONDS = 20.0

# Max accepted size (in bytes) of a single submitted strategy's source code. Bounds
# DoS via huge payloads before any exec/compile. Generous for legitimate strategies.
try:
    MAX_STRATEGY_CODE_BYTES = int(os.environ.get('MAX_STRATEGY_CODE_BYTES', '20000'))
except (TypeError, ValueError):
    MAX_STRATEGY_CODE_BYTES = 20000

# Memory-bomb DoS bounds (item 2). The instruction/time caps (run_with_limit,
# MATCH_TIME_BUDGET_SECONDS) bound *Python-level* work but not a single C-level allocation, so a
# construct like [0]*10**9 or int('9'*10**7) can OOM the single free-tier worker before the time
# budget trips. RLIMIT_AS needs a subprocess we don't have, so is_safe_code rejects these at the
# AST level (statically-detectable cases only; dynamic args stay bounded by the time/line caps).
try:
    MAX_LITERAL_INT_DIGITS = int(os.environ.get('MAX_LITERAL_INT_DIGITS', '100'))
except (TypeError, ValueError):
    MAX_LITERAL_INT_DIGITS = 100
if MAX_LITERAL_INT_DIGITS < 1:
    MAX_LITERAL_INT_DIGITS = 100

try:
    MAX_LITERAL_STR_LEN = int(os.environ.get('MAX_LITERAL_STR_LEN', '10000'))
except (TypeError, ValueError):
    MAX_LITERAL_STR_LEN = 10000
if MAX_LITERAL_STR_LEN < 1:
    MAX_LITERAL_STR_LEN = 10000

try:
    MAX_SEQ_MULTIPLY = int(os.environ.get('MAX_SEQ_MULTIPLY', '1000000'))
except (TypeError, ValueError):
    MAX_SEQ_MULTIPLY = 1000000
if MAX_SEQ_MULTIPLY < 1:
    MAX_SEQ_MULTIPLY = 1000000

# Exponentiation digit ceiling. A bare power like 2**32 or 10**1000 is cheap, valid arithmetic
# (a few bytes / a few hundred bytes) and MUST be allowed — only a digit-EXPLOSION such as
# 10**10**8 (≈10^8 decimal digits ≈ 40 MB) is an allocation bomb. So we bound the result's digit
# count, not its magnitude, and keep the limit generous so it never trips on legitimate math.
try:
    MAX_POW_RESULT_DIGITS = int(os.environ.get('MAX_POW_RESULT_DIGITS', '10000'))
except (TypeError, ValueError):
    MAX_POW_RESULT_DIGITS = 10000
if MAX_POW_RESULT_DIGITS < 1:
    MAX_POW_RESULT_DIGITS = 10000

# Defense-in-depth backstop for the dynamic int('9'*n) / int(huge_str) case (Py3.11+): bound the
# digit count CPython will parse from a string. Additive — the AST checks above are the primary
# guard. Guarded by hasattr so older interpreters are unaffected.
if hasattr(sys, 'set_int_max_str_digits'):
    try:
        sys.set_int_max_str_digits(max(640, MAX_LITERAL_INT_DIGITS))
    except (ValueError, OverflowError):
        pass

# Admin practice ceiling: admins aren't held to the player cap (8) but are still
# bounded so a single run can't overload the server. Applies to both 2-player and
# n-player practice.
try:
    MAX_ADMIN_STRATEGIES = int(os.environ.get('MAX_ADMIN_STRATEGIES', '50'))
except (TypeError, ValueError):
    MAX_ADMIN_STRATEGIES = 50

# Practice mode (1v1 / N-Player / OS-sim) is capped at the same small number for everyone —
# admins included — so a co-located group of players can't overload the single free-tier worker.
try:
    MAX_PRACTICE_STRATEGIES = int(os.environ.get('MAX_PRACTICE_STRATEGIES', '4'))
except (TypeError, ValueError):
    MAX_PRACTICE_STRATEGIES = 4
if MAX_PRACTICE_STRATEGIES < 2:
    MAX_PRACTICE_STRATEGIES = 4

# Max cores an N-player core simulation may model. A 1v1 tournament is inherently a
# 2-core system; an N-player tournament uses N cores, but is capped so a single run
# can't allocate an unbounded number of simulated cores on the free tier.
try:
    MAX_NPLAYER_CORES = int(os.environ.get('MAX_NPLAYER_CORES', '64'))
except (TypeError, ValueError):
    MAX_NPLAYER_CORES = 64

# Max strategy->core combinations evaluated by the 'heterogeneous' assignment. The space is
# C(strategies, num_cores) (each strategy used at most once). Every combination is enumerated and
# displayed; if the count would exceed this ceiling the run is rejected (400) so the user reduces
# strategies/cores — never silently sampled. Bounds worst-case compute under the worker timeout.
try:
    MAX_COMBINATIONS = int(os.environ.get('MAX_COMBINATIONS', '60'))
except (TypeError, ValueError):
    MAX_COMBINATIONS = 60
if MAX_COMBINATIONS < 1:
    MAX_COMBINATIONS = 60


def _heterogeneous_combination_error(num_cores, n_strategies):
    """Return a user-facing error string if a heterogeneous OS-sim run is infeasible, else None.

    Heterogeneous places one distinct strategy per core, so it needs at least ``num_cores``
    strategies; and it enumerates every ``C(n, cores)`` mixture, which must stay within
    ``MAX_COMBINATIONS`` (we reject rather than sample so every displayed run is complete).
    """
    if n_strategies < num_cores:
        return (f"Heterogeneous assignment needs at least num_cores ({num_cores}) strategies; "
                f"you provided {n_strategies}. Add strategies, lower cores, or use homogeneous.")
    total = math.comb(n_strategies, num_cores)
    if total > MAX_COMBINATIONS:
        return (f"Too many heterogeneous combinations ({total}) for {n_strategies} strategies on "
                f"{num_cores} cores; the maximum is {MAX_COMBINATIONS}. Reduce strategies or cores.")
    return None

# Valid CPU scheduler policies for the OS simulation (see schedulers.py).
VALID_SCHEDULERS = ('fcfs', 'round_robin', 'sjf', 'priority', 'mlfq', 'cfs', 'affinity')
VALID_ASSIGNMENT_MODES = ('homogeneous', 'heterogeneous')

# --------------------------

# Configure logging before Flask app initialization
FLASK_ENV = os.environ.get('FLASK_ENV', 'production')
IS_PRODUCTION = FLASK_ENV == 'production'

# Local single-user mode (see .env.example / README "Deployment model"). When on,
# the app runs as one fixed local owner on the player's own machine: no Firebase
# login is required to practice. The auth decorators (auth_utils.py) short-circuit;
# the before_request hook below injects the matching synthetic session user so the
# 55 routes that read session['user'] keep working unchanged.
LOCAL_MODE = os.environ.get('LOCAL_MODE', '').strip().lower() in ('1', 'true', 'yes', 'on')
LOCAL_OWNER = {
    'uid': 'local-owner',
    'email': 'local@localhost',
    'display_name': 'Local Owner',
    'role': 'admin',
}

# Hub (website) mode (see .env.example / README "Deployment model"). When on, this
# instance is the hosted player-facing website: it keeps Firebase login + storage,
# serves strategies over HTTP, and receives uploads -- but it runs NO heavy compute
# (practice / tournament runs happen only in the local app). Login is required only
# to UPLOAD; results/landing are public reads. HUB_MODE and LOCAL_MODE are mutually
# exclusive and both default off (so the test suite models the original hosted app).
HUB_MODE = os.environ.get('HUB_MODE', '').strip().lower() in ('1', 'true', 'yes', 'on')

# Shared access token for the strategy-fetch API (GET /api/strategies). One value used
# on both sides: the website (HUB_MODE) REQUIRES it; the local app SENDS it (hub_client
# reads the same HUB_API_TOKEN). Not per-user login -- a low-sensitivity read token
# distributed with the local app config. Blank disables the endpoint (fails closed).
HUB_API_TOKEN = os.environ.get('HUB_API_TOKEN', '').strip()

app_logger = setup_logging(is_production=IS_PRODUCTION)

app = Flask(__name__)

# Real client IP behind the host's reverse proxy. On PythonAnywhere every request reaches Flask
# from the proxy, so without this request.remote_addr is the PROXY's address: all logged-out users
# then share ONE rate-limit bucket (one spammer could lock everyone out of login) and the
# audit log records the wrong IP. ProxyFix reads the client IP from X-Forwarded-For, trusting only
# the given number of proxy hops. It defaults to 0 off the website (HUB_MODE), so a local or dev
# run can't be fooled by a forged header.
try:
    TRUSTED_PROXY_HOPS = int(os.environ.get('TRUSTED_PROXY_HOPS', '1' if HUB_MODE else '0'))
except (TypeError, ValueError):
    TRUSTED_PROXY_HOPS = 1 if HUB_MODE else 0
if TRUSTED_PROXY_HOPS > 0:
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=TRUSTED_PROXY_HOPS)


def _rate_limit_key():
    """Rate-limit per logged-in user, falling back to client IP for anonymous requests.

    Keying on the IP alone means every player behind one shared network shares a single bucket
    (~50/hour total). Since practice is login-gated, almost every rate-limited request is
    authenticated, so per-user keying gives each player their own budget.
    """
    user = session.get('user')
    if user and user.get('uid'):
        return f"user:{user['uid']}"
    return get_remote_address()


# Initialize Rate Limiter. Per-user keying (above) means the per-user defaults below are generous
# enough for active browsing/editing; the per-route @limiter.limit decorators bound the expensive
# compute endpoints. storage_uri="memory://" is fine for PA's single free worker (per-process,
# resets on reload; would under-enforce across multiple workers).
limiter = Limiter(
    _rate_limit_key,
    app=app,
    default_limits=["2000 per day", "300 per hour"],
    storage_uri="memory://"
)

# --- Short-lived cache for the busiest list endpoints ---------------------------------------
# /api/strategies (every player's local app) and the public results lists read up to a whole
# Firestore collection per call. The free Firestore tier allows ~50k reads/day, so a refresh loop
# or a script could exhaust it and take the site down. Successful JSON listings are reused for
# LIST_CACHE_SECONDS, so a flood costs at most one read of each collection per window. One web
# worker on the free plan, so an in-process dict is enough. Any successful write request clears it
# (see _clear_list_cache_after_write), so new submissions and results show up immediately.
try:
    LIST_CACHE_SECONDS = max(0.0, float(os.environ.get('LIST_CACHE_SECONDS', '30')))
except (TypeError, ValueError):
    LIST_CACHE_SECONDS = 30.0
_LIST_CACHE = {}   # key -> (monotonic time, JSON bytes)


def _cached_json_list(key, require_token=False):
    """Cache a parameterless GET listing's successful JSON response for LIST_CACHE_SECONDS.
    `require_token` re-checks the access token BEFORE serving from cache, so caching can't
    bypass it."""
    from functools import wraps

    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if require_token:
                err = _check_hub_fetch_token()
                if err:
                    return err
            now = time.monotonic()
            hit = _LIST_CACHE.get(key)
            if hit and LIST_CACHE_SECONDS > 0 and now - hit[0] < LIST_CACHE_SECONDS:
                return app.response_class(hit[1], mimetype='application/json')
            resp = app.make_response(view(*args, **kwargs))
            if resp.status_code == 200 and resp.mimetype == 'application/json':
                _LIST_CACHE[key] = (now, resp.get_data())
            return resp
        return wrapper
    return decorator


@app.after_request
def _clear_list_cache_after_write(response):
    """Any successful write (save strategy, admin edits, publish, delete, import, ...) may change a
    cached listing, so drop the cache. Clearing on every successful write, rather than listing the
    write routes, means a new write path can't be forgotten."""
    if request.method not in ('GET', 'HEAD', 'OPTIONS') and response.status_code < 400 and _LIST_CACHE:
        _LIST_CACHE.clear()
    return response


# Copy logger handlers to Flask app logger
for handler in logging.getLogger().handlers:
    app.logger.addHandler(handler)
app.logger.setLevel(logging.getLogger().level)

# Log startup environment
app.logger.info(f"=" * 50)
app.logger.info(f"Starting Flask application")
app.logger.info(f"Environment: {FLASK_ENV}")
app.logger.info(f"Production mode: {IS_PRODUCTION}")
app.logger.info(f"=" * 50)

# --- SECURITY CONFIGURATION ---
# 1. Secret Key. Must be a STABLE value shared across all worker processes:
#    a per-process os.urandom() key means a session cookie signed by one worker
#    is rejected by another, logging users out unpredictably. Require it in
#    production; fall back to a fixed dev key (with a warning) only in dev.
_secret_key = os.environ.get('FLASK_SECRET_KEY')
if not _secret_key:
    if IS_PRODUCTION:
        raise RuntimeError(
            "FLASK_SECRET_KEY environment variable must be set in production. "
            "Generate one with: python -c \"import secrets; print(secrets.token_hex(32))\""
        )
    _secret_key = 'dev-insecure-secret-key-do-not-use-in-production'
    app.logger.warning(
        "FLASK_SECRET_KEY not set; using a fixed insecure dev key. "
        "Set FLASK_SECRET_KEY for any non-local deployment."
    )
app.secret_key = _secret_key

# 2. Cookie Security - Environment-aware
# In production, require HTTPS for cookies. In development, allow HTTP.
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,  # JavaScript cannot access the session cookie (anti-XSS)
    SESSION_COOKIE_SAMESITE='Lax', # Prevents CSRF by not sending cookies on cross-site POSTs
    SESSION_COOKIE_SECURE=IS_PRODUCTION,   # True in production (HTTPS), False in dev (HTTP)
    # Reject oversized request bodies before processing (DoS guard). Generous for JSON
    # submissions/results but well under anything that could exhaust the free-tier worker.
    # Hard backstop sized for result drafts; every other route is held to REQUEST_MAX_BYTES
    # by _reject_oversized_request below.
    MAX_CONTENT_LENGTH=int(os.environ.get('RESULT_DRAFT_MAX_BYTES', str(16 * 1024 * 1024))),
)


REQUEST_MAX_BYTES = int(os.environ.get('MAX_CONTENT_LENGTH', str(256 * 1024)))
RESULT_DRAFT_MIN_APP_VERSION = os.environ.get('RESULT_DRAFT_MIN_APP_VERSION', '1.4.1').strip()
RESULT_DRAFT_MAX_BYTES = int(os.environ.get('RESULT_DRAFT_MAX_BYTES', str(16 * 1024 * 1024)))

# The match fields the published 1v1 page reads (head-to-head grid, error notes).
_MATCH_SUMMARY_KEYS = ('player_a', 'player_b', 'a_points', 'b_points', 'winner', 'void',
                       'error', 'error_player')


def _without_round_logs(value):
    """Copy of `value` without per-round move logs (never shown on published results)."""
    if isinstance(value, dict):
        return {k: _without_round_logs(v) for k, v in value.items() if k != 'rounds_detail'}
    if isinstance(value, list):
        return [_without_round_logs(v) for v in value]
    return value


def _compact_result_package(pkg):
    """Trim a staged result so it fits one Firestore document (1 MiB)."""
    pkg = _without_round_logs(pkg)
    result = pkg.get('result')
    if pkg.get('kind', '1v1') == '1v1' and isinstance(result, dict)             and isinstance(result.get('matches'), list):
        result['matches'] = [{k: m[k] for k in _MATCH_SUMMARY_KEYS if k in m}
                             if isinstance(m, dict) else m for m in result['matches']]
    return pkg


@app.errorhandler(413)
def _too_large(_e):
    return jsonify({'error': 'Request too large.'}), 413


def _server_error(e, where):
    """Log an unexpected error in full but answer non-admins with a generic message: raw exception
    text can reveal internals (Firestore paths, library messages) to whoever crafted the request.
    Admin routes keep their detailed errors (also visible under /admin/api/logs)."""
    app.logger.error(f"{where} failed: {type(e).__name__}: {e}")
    return jsonify({'success': False,
                    'error': 'Something went wrong on the server. Please try again.'}), 500


@app.errorhandler(429)
def _too_many_requests(e):
    """Rate-limited: answer in JSON (the pages' fetch() calls expect JSON and show `error`), with a
    Retry-After hint, instead of Flask's HTML page, which surfaced as a confusing parse error."""
    retry_after = 60
    try:
        window = getattr(getattr(e, 'limit', None), 'limit', None)
        if window is not None:
            retry_after = int(window.get_expiry())
    except Exception:
        pass
    resp = jsonify({'error': 'Too many requests — please wait a minute and try again.',
                    'retry_after': retry_after})
    resp.status_code = 429
    resp.headers['Retry-After'] = str(retry_after)
    return resp


@app.before_request
def _reject_oversized_request():
    """Reject oversized bodies up front (DoS guard) so a route's try/except can't swallow the
    413 into a 500. Uses the declared Content-Length; MAX_CONTENT_LENGTH is the hard backstop."""
    max_len = REQUEST_MAX_BYTES
    if request.path == '/api/result-draft':
        # Apps before 1.4.1 send every move log (38 MB for 65 players). Tell them to update
        # instead of answering with a bare 413; 1.4.1 trims the result to well under 1 MB.
        sent = request.headers.get('X-IPD-App-Version', '')
        if _version_tuple(sent) < _version_tuple(RESULT_DRAFT_MIN_APP_VERSION):
            return jsonify({
                'error': (f'Submitting results needs app version {RESULT_DRAFT_MIN_APP_VERSION} or '
                          f'newer (yours is {sent or "older"}). Download it from {APP_DOWNLOAD_URL}.'),
                'min_version': RESULT_DRAFT_MIN_APP_VERSION, 'update_url': APP_DOWNLOAD_URL,
            }), 426
        # A full class result is several MB with its move logs; it is trimmed before storing.
        max_len = RESULT_DRAFT_MAX_BYTES
    if max_len and request.content_length and request.content_length > max_len:
        abort(413)

if IS_PRODUCTION:
    app.logger.info("SESSION_COOKIE_SECURE enabled (HTTPS required)")
else:
    app.logger.warning("SESSION_COOKIE_SECURE disabled (development mode - HTTP allowed)")

@app.before_request
def _assign_csp_nonce():
    """Mint a fresh per-request nonce so templates can authorize their inline <script> blocks
    without 'unsafe-inline' (item 3). Exposed to Jinja via the context processor below."""
    g.csp_nonce = secrets.token_urlsafe(16)


@app.before_request
def _inject_local_owner():
    """In LOCAL_MODE, log the single local owner in automatically so the existing
    auth-gated UI works with no Firebase login. The auth decorators already
    short-circuit in LOCAL_MODE; this just makes session['user'] present for the
    many routes that read it directly. No-op when LOCAL_MODE is off."""
    if LOCAL_MODE and 'user' not in session:
        session['user'] = dict(LOCAL_OWNER)


# Heavy-compute endpoints (practice + tournament/OS-sim runs). On the hosted website
# (HUB_MODE) these must never execute -- all compute happens in the local app -- so we
# fail them fast with a clear message instead of tying up the single free-tier worker.
COMPUTE_ENDPOINTS = frozenset({
    'play_game', 'run_tournament', 'nplayer_tournament', 'os_simulation',
    'admin_run_tournament', 'admin_run_nplayer_tournament', 'admin_run_os_simulation',
    'admin_run_due_scheduled_tournaments', 'run_official_local',
})


@app.before_request
def _block_compute_in_hub_mode():
    """In HUB_MODE, reject the heavy-compute endpoints with 503 + a 'run locally'
    message. No-op when HUB_MODE is off (the local app and the original hosted app
    keep running compute normally)."""
    if HUB_MODE and request.endpoint in COMPUTE_ENDPOINTS:
        return jsonify({
            'error': 'Simulations run in the local app, not on the website. '
                     'Download and run the local app to practice or run tournaments.'
        }), 503


@app.context_processor
def _inject_csp_nonce():
    """Make {{ csp_nonce }} available in every template."""
    return {'csp_nonce': getattr(g, 'csp_nonce', '')}


@app.context_processor
def _inject_modes():
    """Expose the deployment mode to templates so the navbar can show the right links
    (website vs local app)."""
    return {'HUB_MODE': HUB_MODE, 'LOCAL_MODE': LOCAL_MODE}


@app.teardown_request
def _release_strategy_tracer(exc=None):
    """Switch the instruction-cap tracer off once per request, not once per strategy call."""
    release_tracer()


@app.after_request
def add_security_headers(response):
    """Add security headers to every response"""
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    # CSP: inline <script> blocks are authorized by a per-request nonce (not 'unsafe-inline'), so a
    # reflected/stored payload that injects a <script> without the nonce won't execute. All inline
    # event-handler attributes were migrated to nonce'd delegated listeners so script-src needs no
    # 'unsafe-inline'. style-src keeps 'unsafe-inline' (inline styles only; not a script vector).
    nonce = getattr(g, 'csp_nonce', '')
    script_src = f"script-src 'self' 'nonce-{nonce}' https://www.gstatic.com https://apis.google.com https://cdn.jsdelivr.net; " if nonce \
        else "script-src 'self' https://www.gstatic.com https://apis.google.com https://cdn.jsdelivr.net; "
    csp = (
        "default-src 'self'; "
        + script_src +
        "style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com https://fonts.googleapis.com; "
        "font-src 'self' https://cdnjs.cloudflare.com https://fonts.gstatic.com; "
        "img-src 'self' data:; "
        # Google sign-in opens a popup and talks to Firebase through a hidden frame.
        "frame-src 'self' https://*.firebaseapp.com https://accounts.google.com; "
        "connect-src 'self' https://*.googleapis.com;"
    )
    response.headers['Content-Security-Policy'] = csp
    response.headers['X-Frame-Options'] = 'SAMEORIGIN'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    return response

# ------------------------------

# --- EMAIL DOMAIN BLACKLIST ---
# Domains blocked from signup to prevent spam/abuse
# Can be configured via environment variable: EMAIL_DOMAIN_BLACKLIST=spam.com,throwaway.net
EMAIL_DOMAIN_BLACKLIST = os.environ.get('EMAIL_DOMAIN_BLACKLIST', '').split(',')
EMAIL_DOMAIN_BLACKLIST = [d.strip().lower() for d in EMAIL_DOMAIN_BLACKLIST if d.strip()]

# Optional: limit the sign-up page to these email domains (comma-separated). Empty, the default,
# accepts any address. Logging in is always a separate step that needs a Google account.
SIGNUP_EMAIL_DOMAINS = tuple(d.strip().lower().lstrip('@') for d in
                             os.environ.get('SIGNUP_EMAIL_DOMAINS', '').split(',') if d.strip())

# Add common disposable email domains (extend as needed)
EMAIL_DOMAIN_BLACKLIST.extend([
    'tempmail.com',
    '10minutemail.com',
    'guerrillamail.com',
    'mailinator.com',
    'throwaway.email',
])

# ------------------------------


def sanitize_firestore_key(key):
    """Sanitize Firestore document keys to prevent path traversal"""
    if not key: return None
    # Allow alphanumeric, hyphens, and underscores only
    return "".join(c for c in key if c.isalnum() or c in "-_")


def validate_name(name, field_type="name"):
    """
    Validate user-controlled names (strategy names, tournament names) to prevent XSS.
    
    Args:
        name: The name string to validate
        field_type: Type of field for error messages (default: "name")
    
    Returns:
        Tuple of (is_valid: bool, error_message: str)
    """
    import re
    
    # Check if name is provided
    if not name or not isinstance(name, str):
        return False, f"{field_type.capitalize()} is required"
    
    # Strip whitespace for validation
    name = name.strip()
    
    # Check length (1-100 characters)
    if len(name) < 1:
        return False, f"{field_type.capitalize()} must be at least 1 character long"
    if len(name) > 100:
        return False, f"{field_type.capitalize()} must be 100 characters or less"
    
    # Always block HTML tag delimiters and null bytes.
    # (Even if names are escaped, these are strong signals of XSS attempts.)
    if '<' in name or '>' in name or '\x00' in name:
        return False, f"{field_type.capitalize()} contains invalid characters (HTML tags or null bytes not allowed)"

    # Always block control characters (tabs/newlines) to avoid log/CSV/UI injection.
    if any(ch in name for ch in ['\t', '\n', '\r']):
        return False, f"{field_type.capitalize()} contains invalid characters"

    # Enforce a strict character set for the names players actually choose (strategy/bot
    # names) and the default field_type. These names are rendered in the gallery, the
    # leaderboard and the N-Player groups list, and are served to the local app — which
    # applies the SAME rule — so keep them to letters, digits, spaces, underscore, hyphen and
    # apostrophe (enough for "Hijab's strategy" / "house_bot_3"), with no HTML/quote/ampersand.
    # (Must stay in step with ipd-app's validate_name so a name accepted here never fails there.)
    if field_type in ('name', 'strategy name', 'bot name'):
        if '&' in name or '"' in name:
            return False, f"{field_type.capitalize()} contains invalid characters"
        if not re.match(r"^[a-zA-Z0-9 _\-']+$", name):
            return False, f"{field_type.capitalize()} contains invalid characters"
    
    # Check for suspicious XSS patterns (case-insensitive). Skipped for the strict-charset names
    # above, which can't hold markup anyway; the word list there only rejected honest names like
    # "Postscript Bot" or "Subscriber" (review, Oct 2026).
    if field_type in ('name', 'strategy name', 'bot name'):
        return True, ""
    suspicious_patterns = [
        r'script',
        r'javascript:',
        r'onerror',
        r'onclick',
        r'onload',
        r'<iframe',
        r'<embed',
        r'<object',
    ]
    
    name_lower = name.lower()
    for pattern in suspicious_patterns:
        if re.search(pattern, name_lower):
            return False, f"{field_type.capitalize()} contains suspicious pattern"
    
    return True, ""


# Modules that user strategies are permitted to import. Single source of truth lives in
# core_simulation so the OS-sim sandbox, the 1v1/N-Player sandbox, and the static `is_safe_code`
# checker all agree. Dangerous stdlib modules (os, sys, subprocess, socket, io, pathlib, shutil,
# importlib, ctypes, pickle, threading, multiprocessing, signal, gc, inspect, ast, dis, time, etc.)
# are intentionally absent.
try:
    from core_simulation import ALLOWED_IMPORTS
except ImportError:
    from safety import ALLOWED_IMPORTS  # website has no engine module; use the standalone copy
# Allowed modules handed to strategies as a guarded copy (e.g. `operator`); see safety.py.
from safety import GUARDED_MODULE_FACTORIES

# Capture the real __import__ at module load time so the sandbox wrapper can use it.
_real_import = __import__


# Guarded attribute access for the sandbox. `is_safe_code` blocks `x.__class__` syntactically
# (any ast.Attribute whose name starts with '_'), but the *string* form getattr(x, '__class__')
# is invisible to the AST screen and would walk straight out of the sandbox. These wrappers apply
# the exact same rule at runtime, so strategies get ordinary attribute helpers without the hole.
def _guarded_getattr(obj, name, *default):
    if isinstance(name, str) and name.startswith('_'):
        raise AttributeError(f"Access to internal attribute '{name}' is not allowed")
    return getattr(obj, name, *default)


def _guarded_setattr(obj, name, value):
    if isinstance(name, str) and name.startswith('_'):
        raise AttributeError(f"Setting internal attribute '{name}' is not allowed")
    setattr(obj, name, value)


def _guarded_delattr(obj, name):
    if isinstance(name, str) and name.startswith('_'):
        raise AttributeError(f"Deleting internal attribute '{name}' is not allowed")
    delattr(obj, name)


def _guarded_hasattr(obj, name):
    # Returns False rather than raising -- hasattr's contract is a bool.
    if isinstance(name, str) and name.startswith('_'):
        return False
    return hasattr(obj, name)


def is_safe_code(code):
    """Statically analyze code to ensure it's safe."""
    if not isinstance(code, str):
        return False, "Strategy code must be a string."
    if len(code.encode('utf-8')) > MAX_STRATEGY_CODE_BYTES:
        return False, f"Strategy code exceeds the maximum allowed size ({MAX_STRATEGY_CODE_BYTES} bytes)."
    try:
        tree = ast.parse(code)
    except SyntaxError as e:
        return False, f"Syntax Error: {e}"

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top_level = alias.name.split('.')[0]
                if top_level not in ALLOWED_IMPORTS:
                    return False, f"Import of '{alias.name}' is not allowed."
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ''
            top_level = module.split('.')[0]
            if top_level not in ALLOWED_IMPORTS:
                return False, f"Import from '{module}' is not allowed."
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                if node.func.id in ['exec', 'eval', 'compile', 'open', 'input', 'print']:
                    return False, f"Function '{node.func.id}' is not allowed."
                # Item 2: reject statically-detectable allocation bombs via int()/range() on a
                # huge constant arg, e.g. range(10**12) or int('9'*10**7) (the literal-cap below
                # also catches the inner string). Dynamic args remain bounded by the time/line caps.
                if node.func.id in ('int', 'range') and node.args:
                    bad = _oversized_literal_arg(node.args)
                    if bad:
                        return False, f"'{node.func.id}()' with an oversized literal argument is not allowed ({bad})."
            # Item 1: str.format / field-traversal methods hide dunder names inside *string
            # literals* (e.g. "{0.__class__.__init__.__globals__}".format(obj)) where the
            # syntactic attribute check below cannot see them. Block the method-call forms; the
            # `format` builtin is already absent from safe_builtins. Also closes string.Formatter
            # (`string` is an allowed import) via vformat/get_field/etc.
            if isinstance(node.func, ast.Attribute):
                if node.func.attr in _FORMAT_TRAVERSAL_METHODS:
                    return False, (f"Method '.{node.func.attr}' is not allowed "
                                   f"(string-based attribute traversal).")
        if isinstance(node, ast.Attribute):
            if node.attr.startswith('_'):
                return False, f"Accessing internal attribute '{node.attr}' is not allowed."
        # Item 2: cap literal sizes so a single huge literal can't OOM the worker.
        if isinstance(node, ast.Constant):
            if isinstance(node.value, bool):
                pass  # bool is an int subclass; never oversized
            elif isinstance(node.value, int):
                if len(str(abs(node.value))) > MAX_LITERAL_INT_DIGITS:
                    return False, (f"Integer literal exceeds {MAX_LITERAL_INT_DIGITS} digits "
                                   f"(memory-bomb guard).")
            elif isinstance(node.value, str):
                if len(node.value) > MAX_LITERAL_STR_LEN:
                    return False, (f"String literal exceeds {MAX_LITERAL_STR_LEN} characters "
                                   f"(memory-bomb guard).")
        if isinstance(node, ast.BinOp):
            # Item 2: bound sequence multiplication (`seq * n`, `n * seq`) — a huge factor against a
            # SEQUENCE means a huge list/str allocation (e.g. [0]*10**9, 'a'*10**9). We only flag it
            # when one operand is a sequence *literal*, so ordinary integer scaling like
            # `weight * 2**32` is left alone. Modest powers are folded so [0]*10**9 == [0]*1000000000.
            if isinstance(node.op, ast.Mult):
                if _is_sequence_literal(node.left):
                    factor = _static_int(node.right)
                elif _is_sequence_literal(node.right):
                    factor = _static_int(node.left)
                else:
                    factor = None
                if factor is not None and abs(factor) > MAX_SEQ_MULTIPLY:
                    return False, (f"Sequence multiplication by {factor} exceeds the limit of "
                                   f"{MAX_SEQ_MULTIPLY} (memory-bomb guard).")
            # Item 2: a standalone power (e.g. 2**32, 10**1000) is cheap, valid arithmetic and is
            # allowed; only flag a digit-EXPLOSION such as 10**10**8 that would build a huge int.
            elif isinstance(node.op, ast.Pow):
                digits = _pow_result_digits(node)
                if digits is not None and digits > MAX_POW_RESULT_DIGITS:
                    return False, (f"Exponentiation produces an integer with ~{int(digits)} digits, "
                                   f"exceeding the {MAX_POW_RESULT_DIGITS}-digit limit (memory-bomb guard).")

    return True, None


# Item 1: str/Formatter methods whose format strings can perform attribute/index traversal.
_FORMAT_TRAVERSAL_METHODS = frozenset({
    'format', 'format_map', 'format_field', 'vformat', 'get_field', 'convert_field',
})


def _static_int(node):
    """Return the int value of an int literal or a foldable int Pow (e.g. 10**9), else None.

    Folds a constant `base ** exp` so `[0] * 10**9` is caught the same as `[0] * 1000000000`,
    but caps the exponent first so evaluating the guard can't itself be the memory bomb.
    """
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Pow):
        base = _static_int(node.left)
        exp = _static_int(node.right)
        if base is not None and exp is not None and 0 <= exp <= 64 and abs(base) <= 1024:
            return base ** exp
    return None


def _is_sequence_literal(node):
    """True for literals whose `* n` materialises an n-times-larger sequence (list/tuple/set/str/
    bytes, or a comprehension). Plain names/numbers are excluded so integer scaling isn't flagged."""
    if isinstance(node, (ast.List, ast.Tuple, ast.Set, ast.ListComp, ast.SetComp)):
        return True
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        return True
    return False


def _pow_result_digits(node):
    """Approx number of decimal digits of a statically-evaluable ``base ** exp``, else None.

    Computed via logarithms so the guard itself never materialises a huge integer. Returns None
    when either operand isn't statically known (then the runtime line/time caps apply) or when the
    result is <= 1 (no allocation concern). Only used to flag digit-explosion bombs like 10**10**8.
    """
    base = _static_int(node.left)
    exp = _static_int(node.right)
    if base is None or exp is None:
        return None
    if exp <= 0 or abs(base) <= 1:
        return None
    return exp * math.log10(abs(base)) + 1


def _oversized_literal_arg(args):
    """If any arg is an oversized int/str literal, return a short description, else None."""
    for arg in args:
        val = _static_int(arg)
        if val is not None and abs(val) > MAX_SEQ_MULTIPLY:
            return f"value {val}"
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and len(arg.value) > MAX_LITERAL_STR_LEN:
            return f"{len(arg.value)}-char string"
    return None


def get_safe_globals(context=None, rng=None):
    """Return a dictionary of safe globals for strategy execution."""
    # Create globals_dict first so we can reference it in the globals() function
    globals_dict = {}

    def _safe_import(name, globals=None, locals=None, fromlist=(), level=0):
        top_level = name.split('.')[0]
        if top_level not in ALLOWED_IMPORTS:
            raise ImportError(f"Import of '{name}' is not allowed in strategy code")
        factory = GUARDED_MODULE_FACTORIES.get(top_level)
        if factory is not None:
            return factory()
        return _real_import(name, globals, locals, fromlist, level)

    safe_builtins = {
        'abs': abs, 'all': all, 'any': any, 'bool': bool,
        'complex': complex, 'divmod': divmod, 'enumerate': enumerate,
        'filter': filter, 'float': float, 'int': int, 'len': len,
        'list': list, 'map': map, 'max': max, 'min': min,
        'pow': pow, 'range': range, 'reversed': reversed,
        'round': round, 'set': set, 'sorted': sorted,
        'str': str, 'sum': sum, 'tuple': tuple, 'zip': zip,
        'dict': dict,
        # --- class support ---
        '__build_class__': __build_class__,
        'object': object, 'super': super, 'property': property,
        'staticmethod': staticmethod, 'classmethod': classmethod,
        # --- ordinary builtins strategies routinely assume ---
        'ord': ord, 'chr': chr, 'isinstance': isinstance, 'issubclass': issubclass,
        'type': type, 'frozenset': frozenset, 'bytes': bytes, 'hash': hash,
        'repr': repr, 'iter': iter, 'next': next, 'slice': slice,
        'callable': callable, 'id': id, 'format': format,
        'bin': bin, 'hex': hex, 'oct': oct,
        # --- guarded attribute access (see wrappers above) ---
        'getattr': _guarded_getattr, 'setattr': _guarded_setattr,
        'delattr': _guarded_delattr, 'hasattr': _guarded_hasattr,
        # --- exception classes ---
        'Exception': Exception, 'ArithmeticError': ArithmeticError,
        'ZeroDivisionError': ZeroDivisionError, 'OverflowError': OverflowError,
        'FloatingPointError': FloatingPointError,
        'ValueError': ValueError, 'TypeError': TypeError, 'KeyError': KeyError,
        'IndexError': IndexError, 'LookupError': LookupError,
        'AttributeError': AttributeError, 'NameError': NameError,
        'RuntimeError': RuntimeError, 'RecursionError': RecursionError,
        'StopIteration': StopIteration, 'NotImplementedError': NotImplementedError,
        'AssertionError': AssertionError,
        '__import__': _safe_import,
        'globals': lambda: globals_dict  # Allow strategies to check what's in their globals
    }

    # Use provided RNG instance or module-level random
    random_obj = rng if rng is not None else random

    globals_dict.update({
        '__builtins__': safe_builtins,
        # Required for `class` statements: a class body evaluates `__module__ = __name__`, so
        # without this every class definition dies with "name '__name__' is not defined".
        # An inert placeholder, not a real module name -- nothing can be looked up from it.
        '__name__': 'strategy',
        'random': random_obj,
        'math': math,
        'randint': random_obj.randint if rng else randint
    })

    if context:
        globals_dict.update(context)

    return globals_dict


def extract_strategy_function(code, globals_dict, prefer_n_args=3):
    """
    Extract strategy function from code using AST to find the actual function definition.
    This avoids accidentally picking up builtins like randint.
    
    Args:
        code: The strategy code string
        globals_dict: The globals dictionary after exec()
        prefer_n_args: Preferred number of parameters (3 for 2-player, 4 for N-player)
    
    Returns:
        Callable strategy function or None
    """
    # Try AST approach first
    try:
        tree = ast.parse(code)
        function_names = []
        function_signatures = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                function_names.append(node.name)
                # Count parameters
                function_signatures[node.name] = len(node.args.args)
        
        # If we found function definitions, prefer ones with preferred parameter count.
        # Try the requested arity, then the OTHER supported entry-point arity, then give up
        # and take the first function defined. The middle pass matters: without it, a strategy
        # that defines a helper above its 3-arg entry point has the HELPER selected as the
        # strategy (and then fails with a TypeError on the first round), because the caller
        # asks for prefer_n_args=4. Mirrors extract_strategy_func() in core_simulation.py.
        if function_names:
            for n_args in (prefer_n_args, 4, 3):
                for func_name in function_names:
                    if (function_signatures.get(func_name) == n_args
                            and func_name in globals_dict
                            and callable(globals_dict[func_name])):
                        return globals_dict[func_name]

            # No function with a recognised entry-point arity: take the first one we found
            for func_name in function_names:
                if func_name in globals_dict and callable(globals_dict[func_name]):
                    return globals_dict[func_name]
    except:
        pass
    
    # Fallback: find first callable that's not a known builtin
    known_builtins = {'randint', 'abs', 'all', 'any', 'bool', 'complex', 'divmod', 
                     'enumerate', 'filter', 'float', 'int', 'len', 'list', 'map', 
                     'max', 'min', 'pow', 'range', 'reversed', 'round', 'set', 
                     'sorted', 'str', 'sum', 'tuple', 'zip', 'dict'}
    
    for name, obj in globals_dict.items():
        if callable(obj) and not name.startswith('__') and name not in known_builtins:
            return obj
    
    return None


def game(player_a_code, player_a_name, player_b_code, player_b_name, rounds=200, payoff_matrix=None, mode="standard", fixed_random_rounds=None, discount_factor=0.95, stochastic_prob=0.995, tournament_info=None, seed=None):
    # Default payoff matrix if none provided
    if payoff_matrix is None:
        payoff_matrix = {
            'CC': [3, 3],
            'CD': [0, 5],
            'DC': [5, 0],
            'DD': [1, 1]
        }
    
    # Create RNG instance if seed provided, else None (use module random)
    rng = random.Random(seed) if seed is not None else None
    
    # Constants for modes (now configurable)
    DISCOUNT_FACTOR = float(discount_factor)
    STOCHASTIC_PROB = float(stochastic_prob)
    
    # Check for code safety first
    safe_a, error_a = is_safe_code(player_a_code)
    if not safe_a:
        return {
            'winner': 'Error', 'a_points': 0, 'b_points': 0, 'rounds': 0,
            'player_a': player_a_name, 'player_b': player_b_name, 'rounds_detail': [],
            'error': f"Security Violation in Player A code: {error_a}"
        }

    safe_b, error_b = is_safe_code(player_b_code)
    if not safe_b:
        return {
            'winner': 'Error', 'a_points': 0, 'b_points': 0, 'rounds': 0,
            'player_a': player_a_name, 'player_b': player_b_name, 'rounds_detail': [],
            'error': f"Security Violation in Player B code: {error_b}"
        }

    # Context for strategies (Weights, etc)
    # Strategies can access TOURNAMENT_INFO dict if provided
    # Always provide TOURNAMENT_INFO structure, even if empty
    if tournament_info is None:
        tournament_info = {
            'weights': None,
            'payoff_matrix': payoff_matrix,
            # Reserved keys for future N-player extensions
            'format': '2-player',
            'n_players': 2,
            'payoff_model': 'standard'
        }
    else:
        # If tournament_info was provided but payoff_matrix is None, update it with resolved default
        if tournament_info.get('payoff_matrix') is None:
            tournament_info['payoff_matrix'] = payoff_matrix
    
    exec_context = {'TOURNAMENT_INFO': tournament_info}

    # Execute the strategy codes in isolated scopes to extract function names
    # Security note: globals() access in strategies is best-effort sandboxing.
    # Untrusted code should be reviewed; see is_safe_code() for restrictions.
    player_a_globals = get_safe_globals(exec_context, rng)
    player_b_globals = get_safe_globals(exec_context, rng)
    
    # Execute Player A code
    try:
        exec(player_a_code, player_a_globals)
    except SyntaxError as e:
        error_msg = f"SyntaxError: {e.msg}"
        if e.lineno:
            error_msg += f" (line {e.lineno})"
        app.logger.error(f"Syntax error in Player A code: {error_msg}")
        return {
            'winner': 'Error',
            'a_points': 0,
            'b_points': 0,
            'rounds': 0,
            'player_a': player_a_name,
            'player_b': player_b_name,
            'rounds_detail': [],
            'error': error_msg,
            'error_type': 'SyntaxError',
            'error_player': 'A',
            'terminated_early': True
        }
    except Exception as e:
        error_msg = f"{type(e).__name__}: {str(e)}"
        app.logger.error(f"Error compiling Player A code: {error_msg}")
        return {
            'winner': 'Error',
            'a_points': 0,
            'b_points': 0,
            'rounds': 0,
            'player_a': player_a_name,
            'player_b': player_b_name,
            'rounds_detail': [],
            'error': error_msg,
            'error_type': type(e).__name__,
            'error_player': 'A',
            'terminated_early': True
        }
    
    # Execute Player B code
    try:
        exec(player_b_code, player_b_globals)
    except SyntaxError as e:
        error_msg = f"SyntaxError: {e.msg}"
        if e.lineno:
            error_msg += f" (line {e.lineno})"
        app.logger.error(f"Syntax error in Player B code: {error_msg}")
        return {
            'winner': 'Error',
            'a_points': 0,
            'b_points': 0,
            'rounds': 0,
            'player_a': player_a_name,
            'player_b': player_b_name,
            'rounds_detail': [],
            'error': error_msg,
            'error_type': 'SyntaxError',
            'error_player': 'B',
            'terminated_early': True
        }
    except Exception as e:
        error_msg = f"{type(e).__name__}: {str(e)}"
        app.logger.error(f"Error compiling Player B code: {error_msg}")
        return {
            'winner': 'Error',
            'a_points': 0,
            'b_points': 0,
            'rounds': 0,
            'player_a': player_a_name,
            'player_b': player_b_name,
            'rounds_detail': [],
            'error': error_msg,
            'error_type': type(e).__name__,
            'error_player': 'B',
            'terminated_early': True
        }

    # Extract strategy functions using improved extraction
    player_a_func = extract_strategy_function(player_a_code, player_a_globals, prefer_n_args=4)
    player_b_func = extract_strategy_function(player_b_code, player_b_globals, prefer_n_args=4)
    
    if player_a_func is None or player_b_func is None:
        return { # Return safe error instead of raising
            'winner': 'Error',
            'a_points': 0,
            'b_points': 0,
            'rounds': 0,
            'player_a': player_a_name,
            'player_b': player_b_name,
            'rounds_detail': [],
            'error': "Could not find strategy functions"
        }

    A_total_points = 0
    B_total_points = 0
    A_weighted_points = 0
    B_weighted_points = 0
    total_weight = 0
    
    # Track moves for counts
    a_coops = 0
    b_coops = 0
    a_defects = 0
    b_defects = 0
    
    user_history = []
    enemy_history = []
    rounds_detail = []

    # Determine round limit based on mode
    round_limit = rounds
    if mode == 'random':
        if fixed_random_rounds is not None:
            round_limit = fixed_random_rounds
        else:
            # Use RNG instance if available, else module-level random
            if rng:
                round_limit = rng.randint(100, 300)
            else:
                round_limit = randint(100, 300)
    
    current_round = 0
    # Per-match wall-clock deadline (free-tier safety); None disables it.
    _match_deadline = (
        time.monotonic() + MATCH_TIME_BUDGET_SECONDS
        if MATCH_TIME_BUDGET_SECONDS and MATCH_TIME_BUDGET_SECONDS > 0 else None
    )
    timed_out = False

    while True:
        # Per-match wall-clock budget: end early if the match overruns so one
        # pathological pairing can't consume the whole worker budget (free tier).
        if _match_deadline is not None and time.monotonic() > _match_deadline:
            timed_out = True
            break

        # Check termination conditions
        if mode == 'stochastic':
            if current_round > 0:
                # Use RNG instance if available, else module-level random
                rand_val = rng.random() if rng else random.random()
                if rand_val > STOCHASTIC_PROB:
                    break
            if current_round >= 2000: # Safety cap
                break
        else:
            if current_round >= round_limit:
                break

        # Get moves
        A_guess = None
        B_guess = None
        error_occurred = False
        error_info = {}
        
        # Execute Player A strategy
        try:
            last_moves_a = [enemy_history[-1]] if enemy_history else []
            meta_a = {'round': current_round, 'n_players': 2, 'player_index': 0, 'tournament_info': tournament_info, 'rng': rng}
            A_guess = run_with_limit(call_strategy, player_a_func, last_moves_a, user_history.copy(), [enemy_history.copy()], meta_a, limit=MAX_STRATEGY_INSTRUCTIONS)
        except EngineTraceError:
            raise   # engine fault: never blame the strategy
        except InstructionLimitExceeded as e:
            error_msg = "Strategy exceeded instruction limit (infinite loop detected)"
            app.logger.error(f"Player A: {error_msg}")
            error_occurred = True
            error_info = {
                'error': error_msg,
                'error_type': 'InstructionLimitExceeded',
                'error_player': 'A',
                'terminated_early': True
            }
        except RecursionError as e:
            error_msg = "Strategy exceeded recursion limit (infinite recursion detected)"
            app.logger.error(f"Player A: {error_msg}")
            error_occurred = True
            error_info = {
                'error': error_msg,
                'error_type': 'RecursionError',
                'error_player': 'A',
                'terminated_early': True
            }
        except Exception as e:
            error_msg = f"{type(e).__name__}: {str(e)}"
            app.logger.error(f"Runtime error in Player A strategy: {error_msg}")
            error_occurred = True
            error_info = {
                'error': error_msg,
                'error_type': type(e).__name__,
                'error_player': 'A',
                'terminated_early': True
            }
        
        # Execute Player B strategy if no error yet
        if not error_occurred:
            try:
                last_moves_b = [user_history[-1]] if user_history else []
                meta_b = {'round': current_round, 'n_players': 2, 'player_index': 1, 'tournament_info': tournament_info, 'rng': rng}
                B_guess = run_with_limit(call_strategy, player_b_func, last_moves_b, enemy_history.copy(), [user_history.copy()], meta_b, limit=MAX_STRATEGY_INSTRUCTIONS)
            except EngineTraceError:
                raise   # engine fault: never blame the strategy
            except InstructionLimitExceeded as e:
                error_msg = "Strategy exceeded instruction limit (infinite loop detected)"
                app.logger.error(f"Player B: {error_msg}")
                error_occurred = True
                error_info = {
                    'error': error_msg,
                    'error_type': 'InstructionLimitExceeded',
                    'error_player': 'B',
                    'terminated_early': True
                }
            except RecursionError as e:
                error_msg = "Strategy exceeded recursion limit (infinite recursion detected)"
                app.logger.error(f"Player B: {error_msg}")
                error_occurred = True
                error_info = {
                    'error': error_msg,
                    'error_type': 'RecursionError',
                    'error_player': 'B',
                    'terminated_early': True
                }
            except Exception as e:
                error_msg = f"{type(e).__name__}: {str(e)}"
                app.logger.error(f"Runtime error in Player B strategy: {error_msg}")
                error_occurred = True
                error_info = {
                    'error': error_msg,
                    'error_type': type(e).__name__,
                    'error_player': 'B',
                    'terminated_early': True
                }
        
        # If error occurred, return with partial results
        if error_occurred:
            # Calculate final scores up to this point
            if total_weight > 0:
                A_final_score = A_weighted_points / total_weight
                B_final_score = B_weighted_points / total_weight
            else:
                A_final_score = 0
                B_final_score = 0
            
            result = {
                'winner': 'Error',
                'a_points': A_final_score,
                'b_points': B_final_score,
                'a_total_points': A_total_points,
                'b_total_points': B_total_points,
                'rounds': current_round,
                'player_a': player_a_name,
                'player_b': player_b_name,
                'a_coops': a_coops,
                'b_coops': b_coops,
                'a_defects': a_defects,
                'b_defects': b_defects,
                'rounds_detail': rounds_detail,
                'mode': mode
            }
            result.update(error_info)
            return result
            
        # Validate moves
        if A_guess not in ['C', 'D']: A_guess = 'C'
        if B_guess not in ['C', 'D']: B_guess = 'C'
        
        # Update move counters
        if A_guess == 'C': a_coops += 1
        else: a_defects += 1
        
        if B_guess == 'C': b_coops += 1
        else: b_defects += 1

        # Determine payoffs
        move_combination = A_guess + B_guess
        round_payoffs = payoff_matrix.get(move_combination, [1, 1])
        A_round_points = round_payoffs[0]
        B_round_points = round_payoffs[1]
        
        # Calculate weights for scoring
        if mode == 'discounted':
            weight = DISCOUNT_FACTOR ** current_round
        else:
            weight = 1.0
            
        A_weighted_points += A_round_points * weight
        B_weighted_points += B_round_points * weight
        total_weight += weight
        
        A_total_points += A_round_points
        B_total_points += B_round_points
        
        # Store details (only first 50 to save space if needed, but keeping all for now)
        if current_round < 50: 
            rounds_detail.append({
                'round': current_round + 1,
                'a_move': A_guess,
                'b_move': B_guess,
                'a_round_points': A_round_points,
                'b_round_points': B_round_points
            })

        user_history.append(A_guess)
        enemy_history.append(B_guess)
        current_round += 1

    # Calculate Average Score (Independent of Rounds)
    if total_weight > 0:
        A_final_score = A_weighted_points / total_weight
        B_final_score = B_weighted_points / total_weight
    else:
        A_final_score = 0
        B_final_score = 0

    # Determine winner based on Average Score
    if A_final_score > B_final_score:
        winner = "Player A Wins"
    elif A_final_score < B_final_score:
        winner = "Player B Wins"
    else:
        winner = "Draw"

    result = {
        'winner': winner,
        'a_points': A_final_score, # Return Average Score
        'b_points': B_final_score, # Return Average Score
        'a_total_points': A_total_points, # Return Raw Total Score
        'b_total_points': B_total_points, # Return Raw Total Score
        'rounds': current_round,
        'player_a': player_a_name,
        'player_b': player_b_name,
        'a_coops': a_coops,
        'b_coops': b_coops,
        'a_defects': a_defects,
        'b_defects': b_defects,
        'rounds_detail': rounds_detail,
        'mode': mode
    }

    if timed_out:
        # Surface the cut-off as a terminated match; partial points above still count.
        result['winner'] = 'Error'
        result['timed_out'] = True
        result['terminated_early'] = True
        result['error'] = (
            f"Match exceeded the {MATCH_TIME_BUDGET_SECONDS:.0f}s time budget "
            f"after {current_round} rounds and was ended early."
        )
        result['error_type'] = 'MatchTimeout'
        app.logger.warning(
            f"Match timed out: {player_a_name} vs {player_b_name} "
            f"after {current_round} rounds ({MATCH_TIME_BUDGET_SECONDS:.0f}s budget)"
        )

    return result



@app.route('/')
@login_required
def index():
    # On the hosted website there is no local compute, so the practice page is moot;
    # send visitors to the public results/leaderboard instead.
    if HUB_MODE:
        return redirect(url_for('results'))
    return render_template('index.html')


# --- Submissions on/off switch (admin) -----------------------------------------------------
# Lets an admin temporarily close strategy submissions, e.g. while a round is being judged.
# Stored in Firestore (site_settings/submissions) so it survives reloads and is shared by every
# worker. Missing document or no database = open, so a fresh site accepts submissions.
_SUBMISSIONS_CLOSED_DEFAULT_MSG = 'Submissions are closed for now. Please check back later.'


_SIGNUP_CLOSED_DEFAULT_MSG = 'Sign-ups are closed right now. Please ask the organizer for access.'


def _site_switch(name, default_message):
    """Read an admin on/off switch stored at site_settings/<name>. Returns (is_open, message
    shown while closed). A missing document or no database means open."""
    from firebase_config import db
    if db is None:
        return True, ''
    try:
        snap = db.collection('site_settings').document(name).get()
        data = (snap.to_dict() or {}) if snap.exists else {}
    except Exception as e:
        app.logger.error(f"Could not read the {name} switch: {e}")
        return True, ''
    return bool(data.get('open', True)), (data.get('message') or default_message)


def _set_site_switch(name, default_message, action_prefix):
    """POST handler body shared by the admin switches: {open: bool, message?: str}."""
    from firebase_admin import firestore
    from firebase_config import db
    if db is None:
        return jsonify({'error': 'Storage unavailable.'}), 503
    data = request.get_json(silent=True) or {}
    if not isinstance(data.get('open'), bool):
        return jsonify({'error': 'open must be true or false'}), 400
    message = ' '.join(str(data.get('message') or '').split())[:200]
    user = session.get('user') or {}
    db.collection('site_settings').document(name).set({
        'open': data['open'],
        'message': message,
        'updated_at': firestore.SERVER_TIMESTAMP,
        'updated_by': user.get('email'),
    })
    context = get_request_context(request)
    log_audit_event(action=f"{action_prefix}_{'opened' if data['open'] else 'closed'}",
                    actor_uid=user.get('uid'), actor_email=user.get('email'), actor_role='admin',
                    remote_ip=context['remote_ip'], user_agent=context['user_agent'],
                    success=True, metadata={'message': message})
    return jsonify({'success': True, 'open': data['open'], 'message': message or default_message})


def _submissions_status():
    """Return (is_open, message_shown_when_closed) for strategy submissions."""
    return _site_switch('submissions', _SUBMISSIONS_CLOSED_DEFAULT_MSG)


def _signup_status():
    """Return (is_open, message_shown_when_closed) for the sign-up page."""
    return _site_switch('signup', _SIGNUP_CLOSED_DEFAULT_MSG)


@app.route('/admin/api/submissions', methods=['GET', 'POST'])
@admin_required
@limiter.limit("30 per minute", methods=['POST'])
def admin_submissions_switch():
    """GET: whether submissions are open. POST {open: bool, message?: str}: open or close them."""
    if request.method == 'GET':
        is_open, message = _submissions_status()
        return jsonify({'open': is_open, 'message': message})
    return _set_site_switch('submissions', _SUBMISSIONS_CLOSED_DEFAULT_MSG, 'admin_submissions')


@app.route('/admin/api/signup', methods=['GET', 'POST'])
@admin_required
@limiter.limit("30 per minute", methods=['POST'])
def admin_signup_switch():
    """GET: whether the sign-up page is open. POST {open: bool, message?: str}: open or close it."""
    if request.method == 'GET':
        is_open, message = _signup_status()
        return jsonify({'open': is_open, 'message': message})
    return _set_site_switch('signup', _SIGNUP_CLOSED_DEFAULT_MSG, 'admin_signup')


@app.route('/tournament')
@login_required
def tournament():
    is_open, message = _submissions_status()
    return render_template('tournament.html', submissions_open=is_open, submissions_message=message)


@app.route('/results')
@login_required
def results():
    return render_template('results.html')


# --- Announcements and FAQ ------------------
# Both pages are public so players can read them before signing up. The schedule, round
# settings and FAQ examples come from site_content.py; admins post short updates (stored in the
# `announcements` collection) straight from the Announcements page.

_ANNOUNCEMENT_TITLE_MAX = 120
_ANNOUNCEMENT_BODY_MAX = 4000


def _load_announcements():
    import site_content as sc
    from datetime import timedelta
    from firebase_config import db
    if db is None:
        return []
    posts = []
    try:
        for doc in db.collection('announcements').stream():
            d = doc.to_dict() or {}
            when = d.get('created_at')
            try:
                shown = (when + timedelta(hours=sc.CLASS_UTC_OFFSET_HOURS)).strftime('%a %d %b, %H:%M')
            except Exception:
                shown = ''
            posts.append({'id': doc.id, 'title': str(d.get('title', '')), 'body': str(d.get('body', '')),
                          'pinned': bool(d.get('pinned')), 'when': shown,
                          'sort': when.timestamp() if hasattr(when, 'timestamp') else 0})
    except Exception as e:
        app.logger.error(f"announcements load error: {e}")
        return []
    posts.sort(key=lambda p: (not p['pinned'], -p['sort']))
    return posts[:50]


@app.route('/announcements')
def announcements():
    import site_content as sc
    is_open, message = _submissions_status()
    return render_template('announcements.html', sc=sc, posts=_load_announcements(),
                           current=sc.current_round_key(), submissions_open=is_open,
                           submissions_message=message, can_post=is_admin())


@app.route('/faq')
def faq():
    import site_content as sc
    return render_template('faq.html', sc=sc)


def _announcement_fields():
    data = request.get_json(silent=True) or {}
    title = str(data.get('title') or '').strip()
    body = str(data.get('body') or '').strip()
    if not title or not body:
        return None, (jsonify({'error': 'A title and some text are required.'}), 400)
    if len(title) > _ANNOUNCEMENT_TITLE_MAX or len(body) > _ANNOUNCEMENT_BODY_MAX:
        return None, (jsonify({'error': f'Keep the title under {_ANNOUNCEMENT_TITLE_MAX} characters and '
                                        f'the text under {_ANNOUNCEMENT_BODY_MAX}.'}), 400)
    return {'title': title, 'body': body, 'pinned': bool(data.get('pinned'))}, None


@app.route('/admin/api/announcements', methods=['POST'])
@admin_required
@limiter.limit("30 per minute")
def admin_create_announcement():
    from firebase_admin import firestore
    from firebase_config import db
    if db is None:
        return jsonify({'error': 'Storage unavailable.'}), 503
    fields, err = _announcement_fields()
    if err:
        return err
    fields['created_at'] = firestore.SERVER_TIMESTAMP
    fields['created_by'] = session.get('user', {}).get('uid', 'admin')
    ref = db.collection('announcements').add(fields)
    return jsonify({'success': True, 'id': ref[1].id})


@app.route('/admin/api/announcements/<post_id>', methods=['POST'])
@admin_required
@limiter.limit("30 per minute")
def admin_update_announcement(post_id):
    from firebase_admin import firestore
    from firebase_config import db
    if db is None:
        return jsonify({'error': 'Storage unavailable.'}), 503
    fields, err = _announcement_fields()
    if err:
        return err
    ref = db.collection('announcements').document(sanitize_firestore_key(post_id))
    if not ref.get().exists:
        return jsonify({'error': 'Announcement not found.'}), 404
    fields['updated_at'] = firestore.SERVER_TIMESTAMP
    ref.set(fields, merge=True)
    return jsonify({'success': True})


@app.route('/admin/api/announcements/<post_id>/delete', methods=['POST'])
@admin_required
@limiter.limit("30 per minute")
def admin_delete_announcement(post_id):
    from firebase_config import db
    if db is None:
        return jsonify({'error': 'Storage unavailable.'}), 503
    db.collection('announcements').document(sanitize_firestore_key(post_id)).delete()
    return jsonify({'success': True})


@app.route('/login', methods=['GET', 'POST'])
def login():
    # Just render the login template - passwordless auth happens via JavaScript
    from firebase_config import firebase_client_config
    return render_template('login.html', signup_open=_signup_status()[0],
                           firebase_web_config=firebase_client_config)

@app.route('/signup', methods=['GET'])
def signup():
    """Render signup request page (or a 'closed' notice when an admin has switched it off)."""
    is_open, message = _signup_status()
    return render_template('signup.html', signup_open=is_open, signup_message=message,
                           signup_domains=SIGNUP_EMAIL_DOMAINS)

@app.route('/pending-approval', methods=['GET'])
def pending_approval():
    """Render pending approval confirmation page"""
    return render_template('pending_approval.html')

@app.route('/auth/signup-request', methods=['POST'])
# Per IP. A shared network may have one public IP, so this must allow a group signing up at once;
# the pending-request cap below is what stops a flood.
@limiter.limit(lambda: os.environ.get('SIGNUP_RATE_LIMIT', '30 per hour'))
def signup_request():
    """Submit a signup access request (unauthenticated)"""
    import re
    import uuid
    from firebase_admin import firestore
    from firebase_config import db
    
    try:
        # The form sends null for empty optional fields, so treat None (or any non-string) as ''.
        data = request.get_json(silent=True) or {}

        def _text(key):
            value = data.get(key)
            return value.strip() if isinstance(value, str) else ''

        email = _text('email').lower()
        display_name = _text('display_name')
        reason = _text('reason')
        
        # Validate email presence
        if not email:
            return jsonify({'success': False, 'error': 'Email is required'}), 400
        
        # Validate email format
        email_pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        if not re.match(email_pattern, email):
            return jsonify({'success': False, 'error': 'Invalid email format'}), 400
        
        # Sign-ups can be switched off by an admin.
        is_open, closed_message = _signup_status()
        if not is_open:
            return jsonify({'success': False, 'error': closed_message}), 403

        # If a domain rule is set (SIGNUP_EMAIL_DOMAINS), only those addresses may ask. Compared on the
        # exact domain after the @, so look-alikes such as name@fakeexample.edu are refused.
        if SIGNUP_EMAIL_DOMAINS and email.rsplit('@', 1)[-1] not in SIGNUP_EMAIL_DOMAINS:
            allowed = ' or '.join('@' + d for d in SIGNUP_EMAIL_DOMAINS)
            return jsonify({'success': False,
                            'error': f'Please use an email address ending in {allowed}.'}), 400

        # Check email domain blacklist
        email_domain = email.split('@')[1] if '@' in email else ''
        if email_domain in EMAIL_DOMAIN_BLACKLIST:
            return jsonify({
                'success': False, 
                'error': 'This email domain is not allowed. Please use a different email address.'
            }), 403
        
        # Check for existing pending request
        existing = db.collection('signup_requests')\
            .where('email', '==', email)\
            .where('status', '==', 'pending')\
            .limit(1)\
            .stream()
        
        if list(existing):
            return jsonify({
                'success': False,
                'error': 'A pending access request already exists for this email.'
            }), 409

        # Cap the approval queue. Each fake request can use a fresh email, so the per-email check
        # above doesn't stop a flood that would bury real players' requests. Bounded read.
        try:
            max_pending = max(1, int(os.environ.get('MAX_PENDING_SIGNUPS', '150')))
        except (TypeError, ValueError):
            max_pending = 150
        pending = sum(1 for _ in db.collection('signup_requests')
                      .where('status', '==', 'pending').limit(max_pending).stream())
        if pending >= max_pending:
            return jsonify({
                'success': False,
                'error': 'Too many sign-up requests are waiting for approval right now. '
                         'Please try again later or contact the organizer.'
            }), 429

        # Create signup request document
        request_id = str(uuid.uuid4())
        request_data = {
            'email': email,
            'display_name': display_name if display_name else None,
            'reason': reason if reason else None,
            'status': 'pending',
            'requested_at': firestore.SERVER_TIMESTAMP,
            'request_ip': request.remote_addr,
            'user_agent': request.headers.get('User-Agent', 'Unknown')
        }
        
        db.collection('signup_requests').document(request_id).set(request_data)
        
        app.logger.info(f"Signup request created: {email} (ID: {request_id})")

        # Auto-approve latch: approve straight away (the domain rule above, if set, still applies).
        # If anything goes wrong the request just stays pending for an admin. Logging in still
        # needs a Google account that owns this address.
        auto_approved = False
        if _auto_approve_enabled():
            try:
                _approve_signup(db, request_id, {'email': email, 'display_name': display_name or None},
                                'auto-approve', 'auto-approve')
                auto_approved = True
                auto_context = get_request_context(request)
                log_audit_event(action='signup_request_auto_approved', actor_uid=None, actor_email=email,
                                remote_ip=auto_context['remote_ip'], user_agent=auto_context['user_agent'],
                                success=True, metadata={'request_id': request_id})
            except Exception as auto_error:
                app.logger.error(f"Auto-approve failed for {email}, left pending: {auto_error}")
        
        # Audit log: Signup request created
        context = get_request_context(request)
        log_audit_event(
            action='signup_request_created',
            actor_uid=None,
            actor_email=email,
            actor_role=None,
            target_uid=None,
            target_email=email,
            remote_ip=context['remote_ip'],
            user_agent=context['user_agent'],
            success=True,
            metadata={'request_id': request_id, 'display_name': display_name}
        )
        
        if auto_approved:
            return jsonify({
                'success': True,
                'auto_approved': True,
                'message': 'You are approved! Go to the Login page and press Continue with Google.'
            }), 200
        return jsonify({
            'success': True,
            'message': 'Access request submitted successfully! You will be notified once approved.'
        }), 200
        
    except Exception as e:
        app.logger.exception(f"Signup request error: {e}")
        return jsonify({'success': False, 'error': 'Something went wrong on our side. Please try again in a minute.'}), 500

def _approved_account_for_email(db, email):
    """Find an already-approved account by its verified email address.

    Roles, approvals and strategy ownership are stored under the Firebase account ID. Someone who
    signs in a different way (for example Google instead of an email link) can end up with a new
    Firebase ID for the same address. Matching on the email lets them keep their role and their
    strategies. Returns (uid, snapshot), or None when nobody is approved under that address."""
    email = (email or '').strip().lower()
    if not email:
        return None
    try:
        try:
            from google.cloud.firestore_v1.base_query import FieldFilter
            query = db.collection('users').where(filter=FieldFilter('email', '==', email))
        except ImportError:
            query = db.collection('users').where('email', '==', email)
        for snap in query.limit(1).stream():
            return snap.id, snap
    except Exception as e:
        app.logger.error(f"Could not look up an approved account by email: {e}")
    return None


@app.route('/auth/verify', methods=['POST'])
@limiter.limit("10 per minute")
def verify_token():
    """Verify Firebase token and create session (approved users only)"""
    from firebase_config import db
    
    try:
        data = request.get_json()
        id_token = data.get('idToken')
        
        # Verify token
        decoded_token = verify_firebase_token(id_token)
        if not decoded_token:
            return jsonify({'error': 'Invalid token'}), 401
        
        # Get user info
        uid = decoded_token['uid']
        email = decoded_token.get('email')
        display_name = decoded_token.get('name')
        
        # Check if user is approved (exists in Firestore users collection)
        user_doc = db.collection('users').document(uid).get()
        if not user_doc.exists and email and decoded_token.get('email_verified'):
            # Same person, different sign-in method: the email is verified (by the email link or
            # by Google), so use the account that was already approved for that address.
            match = _approved_account_for_email(db, email)
            if match:
                app.logger.info(f"Signed in as existing account {match[0]} via verified email {email}")
                uid, user_doc = match
        if (not user_doc.exists and email and decoded_token.get('email_verified')
                and _auto_approve_enabled()
                and (not SIGNUP_EMAIL_DOMAINS or email.lower().rsplit('@', 1)[-1] in SIGNUP_EMAIL_DOMAINS)):
            # Auto-approve latch is on: approve a first-time Google sign-in on the spot.
            from firebase_admin import firestore
            db.collection('users').document(uid).set({
                'uid': uid, 'email': email, 'role': 'user',
                'display_name': display_name,
                'approved_at': firestore.SERVER_TIMESTAMP,
                'approved_by_uid': 'auto-approve', 'approved_by_email': 'auto-approve',
                'created_at': firestore.SERVER_TIMESTAMP,
            }, merge=True)
            app.logger.info(f"Auto-approved {email} at first sign-in (UID: {uid})")
            user_doc = db.collection('users').document(uid).get()
        if not user_doc.exists:
            # Audit log: Auth verification blocked (unapproved user)
            context = get_request_context(request)
            log_audit_event(
                action='auth_verify_blocked_unapproved',
                actor_uid=uid,
                actor_email=email,
                actor_role=None,
                target_uid=uid,
                target_email=email,
                remote_ip=context['remote_ip'],
                user_agent=context['user_agent'],
                success=False,
                error='User not approved'
            )
            return jsonify({
                'error': 'This account is not approved yet. Please ask the organizer for access.',
                'requiresSignup': True
            }), 403
        
        # Check if user is disabled
        user_data = user_doc.to_dict()
        if user_data.get('disabled', False):
            # Audit log: Auth verification blocked (disabled user)
            context = get_request_context(request)
            log_audit_event(
                action='auth_verify_blocked_disabled',
                actor_uid=uid,
                actor_email=email,
                actor_role=user_data.get('role'),
                target_uid=uid,
                target_email=email,
                remote_ip=context['remote_ip'],
                user_agent=context['user_agent'],
                success=False,
                error='Account disabled'
            )
            return jsonify({'error': 'Account disabled. Contact administrator.'}), 403
        
        # Check if sessions have been revoked
        sessions_revoked_at = user_data.get('sessions_revoked_at')
        if sessions_revoked_at:
            # Get token issued time from decoded token
            token_issued_at = decoded_token.get('auth_time', 0)
            
            # Convert Firestore timestamp to Unix timestamp for comparison
            import datetime
            if hasattr(sessions_revoked_at, 'timestamp'):
                revoked_timestamp = sessions_revoked_at.timestamp()
            else:
                revoked_timestamp = 0
            
            # If sessions were revoked after this token was issued, reject it
            if revoked_timestamp > token_issued_at:
                # Clear session
                session.clear()
                
                # Audit log: Auth verification blocked (revoked session)
                context = get_request_context(request)
                log_audit_event(
                    action='auth_verify_blocked_revoked',
                    actor_uid=uid,
                    actor_email=email,
                    actor_role=user_data.get('role'),
                    target_uid=uid,
                    target_email=email,
                    remote_ip=context['remote_ip'],
                    user_agent=context['user_agent'],
                    success=False,
                    error='Session revoked'
                )
                return jsonify({'error': 'Session revoked. Please log in again.'}), 403
        
        # Update user's last login timestamp
        create_or_update_user(uid, email, display_name)
        
        # Get role and create session
        role = get_user_role(uid)
        session['user'] = {
            'uid': uid,
            'email': email,
            'display_name': display_name,
            'role': role
        }
        
        # Audit log: Successful auth verification
        context = get_request_context(request)
        log_audit_event(
            action='auth_verify_success',
            actor_uid=uid,
            actor_email=email,
            actor_role=role,
            target_uid=uid,
            target_email=email,
            remote_ip=context['remote_ip'],
            user_agent=context['user_agent'],
            success=True
        )
        
        return jsonify({'success': True, 'redirect': url_for('tournament')})
        
    except Exception as e:
        return _server_error(e, 'verify_token')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('index'))

@app.route('/dashboard')
@login_required
def dashboard():
    user = session['user']
    return render_template('dashboard.html', user=user)

@app.route('/admin')
@admin_required  
def admin_panel():
    is_open, message = _submissions_status()
    signup_open, signup_message = _signup_status()
    return render_template('admin.html', submissions_open=is_open, submissions_message=message,
                           signup_open=signup_open, signup_message=signup_message,
                           auto_approve=_auto_approve_enabled())

@app.route('/admin/update-role', methods=['POST'])
@admin_required
def update_user_role():
    """Update user role (admin only) - form-based for backward compatibility"""
    uid = sanitize_firestore_key(request.form.get('uid'))
    new_role = request.form.get('role')
    
    if uid and new_role in ['user', 'admin']:
        from firebase_config import db
        db.collection('users').document(uid).update({'role': new_role})
        flash('Role updated successfully!', 'success')
    
    return redirect(url_for('admin_panel'))

@app.route('/admin/api/update-role', methods=['POST'])
@admin_required
def admin_api_update_role():
    """Update user role (admin only) - JSON endpoint"""
    try:
        data = request.get_json()
        uid = sanitize_firestore_key(data.get('uid'))
        new_role = data.get('role')
        
        if not uid:
            return jsonify({'error': 'User ID is required'}), 400
        
        if new_role not in ['user', 'admin']:
            return jsonify({'error': 'Invalid role. Must be "user" or "admin"'}), 400
        
        from firebase_config import db
        
        # Get target user email for audit log
        target_user_doc = db.collection('users').document(uid).get()
        target_email = target_user_doc.to_dict().get('email') if target_user_doc.exists else None
        
        db.collection('users').document(uid).update({'role': new_role})
        
        # Audit log: Role updated
        context = get_request_context(request)
        log_audit_event(
            action='user_role_updated',
            actor_uid=session['user']['uid'],
            actor_email=session['user']['email'],
            actor_role=session['user'].get('role', 'admin'),
            target_uid=uid,
            target_email=target_email,
            remote_ip=context['remote_ip'],
            user_agent=context['user_agent'],
            success=True,
            metadata={'old_role': target_user_doc.to_dict().get('role') if target_user_doc.exists else None, 'new_role': new_role}
        )
        
        return jsonify({
            'success': True,
            'message': f'Role updated to {new_role}'
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Note: The create_admin route has been removed for security. 
# Admins should be created via the Admin Panel or directly in Firestore.

@app.route('/save-strategy', methods=['POST'])
@admin_required
def save_strategy():
    """Save a practice strategy to the shared gallery (admin-curated)."""
    try:
        from firebase_admin import firestore
        from firebase_config import db

        data = request.get_json()
        strategy_name = data.get('name')
        strategy_code = data.get('code')
        user_id = session.get('user', {}).get('uid')

        if not strategy_name or not strategy_code:
            return jsonify({'error': 'Name and code are required'}), 400

        # Bound payload size before storing
        if len(str(strategy_code).encode('utf-8')) > MAX_STRATEGY_CODE_BYTES:
            return jsonify({'error': f'Strategy code exceeds the maximum allowed size ({MAX_STRATEGY_CODE_BYTES} bytes).'}), 400

        # Validate strategy name to prevent XSS
        is_valid, error_message = validate_name(strategy_name, field_type="strategy name")
        if not is_valid:
            return jsonify({'error': error_message}), 400

        # Screen practice code on save (defense in depth) — it's also screened where it runs,
        # but rejecting illegal code at creation keeps the gallery clean.
        safe, screen_error = is_safe_code(strategy_code)
        if not safe:
            return jsonify({'error': f'Strategy rejected by code screening: {screen_error}'}), 400

        # Save to practice_strategies collection
        strategy_data = {
            'name': strategy_name,
            'code': strategy_code,
            'user_id': user_id,
            'created_at': firestore.SERVER_TIMESTAMP,
            'type': 'practice'
        }
        
        doc_ref = db.collection('practice_strategies').add(strategy_data)

        return jsonify({
            'success': True,
            'message': f'Strategy "{strategy_name}" saved to gallery!',
            'id': doc_ref[1].id
        })

    except Exception as e:
        app.logger.error(f"save_strategy error: {e}")
        return jsonify({'error': 'Failed to save strategy.'}), 500

@app.route('/load-strategies', methods=['GET'])
@login_required
def load_strategies():
    """Load practice strategies from Firestore"""
    try:
        from firebase_admin import firestore
        from firebase_config import db
        
        strategies = []
        strategies_ref = db.collection('practice_strategies')
        
        # Get all practice strategies, ordered by creation time
        docs = strategies_ref.order_by('created_at', direction=firestore.Query.DESCENDING).limit(50).stream()
        
        for doc in docs:
            strategy_data = doc.to_dict()
            strategy_data['id'] = doc.id
            # Redact user_id for privacy
            strategy_data.pop('user_id', None)
            strategies.append(strategy_data)
        
        return jsonify({'strategies': strategies})
        
    except Exception as e:
        return _server_error(e, 'load_strategies')

@app.route('/check-auth', methods=['GET'])
def check_auth():
    """Check if user is logged in"""
    return jsonify({'logged_in': 'user' in session})


@app.route('/save-tournament-strategy', methods=['POST'])
@limiter.limit("5 per minute; 30 per hour")
@login_required
def save_tournament_strategy():
    """Save user's tournament strategy to Firestore"""
    # Submissions can be switched off by an admin (e.g. while a round is judged).
    is_open, closed_message = _submissions_status()
    if not is_open and not is_admin():
        return jsonify({'error': closed_message, 'submissions_closed': True}), 403
    try:
        from firebase_admin import firestore
        from firebase_config import db
        
        data = request.get_json()
        strategy_name = data.get('name')
        strategy_code = data.get('code')
        user_id = session.get('user', {}).get('uid')
        
        if not strategy_name or not strategy_code:
            return jsonify({'error': 'Name and code are required'}), 400

        # Bound payload size before storing
        if len(str(strategy_code).encode('utf-8')) > MAX_STRATEGY_CODE_BYTES:
            return jsonify({'error': f'Strategy code exceeds the maximum allowed size ({MAX_STRATEGY_CODE_BYTES} bytes).'}), 400

        # Validate strategy name to prevent XSS
        is_valid, error_message = validate_name(strategy_name, field_type="strategy name")
        if not is_valid:
            return jsonify({'error': error_message}), 400

        # Re-screen the code server-side (the normal flow screens + smoke-tests it in the local
        # app first, but the handoff is craftable, so the website must enforce the AST gate too).
        safe, screen_error = is_safe_code(strategy_code)
        if not safe:
            return jsonify({'error': f'Strategy rejected by code screening: {screen_error}'}), 400

        # Strategy names must be unique across all submissions/bots. Authors are admin-only, so a
        # duplicate name would make two strategies indistinguishable to players. Reject a name
        # already taken by anyone else (case-insensitive); the user may keep their own name.
        wanted = strategy_name.strip().lower()
        for doc in db.collection('tournament_strategies').stream():
            d = doc.to_dict() or {}
            if doc.id != user_id and (d.get('name') or '').strip().lower() == wanted:
                return jsonify({'error': f'The name "{strategy_name}" is already taken. '
                                         'Please choose a unique strategy name.'}), 409

        # Save to tournament_strategies collection with user_id as document ID
        # This ensures only one strategy per user
        strategy_data = {
            'name': strategy_name,
            'code': strategy_code,
            'user_id': user_id,
            'user_email': session.get('user', {}).get('email'),
            'user_display_name': session.get('user', {}).get('display_name'),
            'created_at': firestore.SERVER_TIMESTAMP,
            'updated_at': firestore.SERVER_TIMESTAMP,
            'type': 'tournament',
            'screened': True,
        }
        
        # Use user_id as document ID to ensure one strategy per user
        db.collection('tournament_strategies').document(user_id).set(strategy_data, merge=True)
        
        return jsonify({
            'success': True, 
            'message': f'Tournament strategy "{strategy_name}" saved successfully!'
        })
        
    except Exception as e:
        return _server_error(e, 'save_tournament_strategy')


@app.route('/load-tournament-strategy', methods=['GET'])
@login_required
def load_tournament_strategy():
    """Load user's tournament strategy from Firestore"""
    try:
        from firebase_admin import firestore
        from firebase_config import db
        
        user_id = session.get('user', {}).get('uid')
        
        # Get user's tournament strategy using user_id as document ID
        doc = db.collection('tournament_strategies').document(user_id).get()
        
        if doc.exists:
            strategy_data = doc.to_dict()
            return jsonify({
                'success': True,
                'strategy': strategy_data
            })
        else:
            return jsonify({
                'success': True,
                'strategy': None
            })
        
    except Exception as e:
        return _server_error(e, 'load_tournament_strategy')


# --- Website strategy-fetch API (consumed by local apps) -----------------------
# The hosted website (HUB_MODE) serves all submitted strategies to local apps over
# HTTP so players can pull and practice against them WITHOUT any Firebase access on
# their machine. Gated by a shared access token (not per-user login). Only id/name/code
# (plus type/flag status) are exposed. Emails/uids AND author names are left out: every
# player holds the access token, so anything sent here is visible to every player
# (player privacy report). Admins still see who wrote what on the website.

def _check_hub_fetch_token():
    """Return None if the request carries the correct access token, else an error
    (response, status) tuple. When HUB_API_TOKEN is unset the strategy API is disabled
    and reads as 404 (fail closed); a missing/wrong token is 401."""
    if not HUB_API_TOKEN:
        return jsonify({'error': 'Not found.'}), 404
    header = request.headers.get('Authorization', '')
    token = header[7:].strip() if header.startswith('Bearer ') else ''
    if token != HUB_API_TOKEN:
        return jsonify({'error': 'Unauthorized.'}), 401
    return _check_app_version()


# --- Minimum app version -------------------------------------------------------------------
# Every request from the local app carries X-IPD-App-Version. Older apps (before 1.3 there was no
# header at all) are refused with 426 and told where to download the new one, so nobody runs a
# tournament with an engine that ranks or disqualifies differently from everyone else.
MIN_APP_VERSION = os.environ.get('MIN_APP_VERSION', '1.4.0').strip()
APP_DOWNLOAD_URL = os.environ.get('APP_DOWNLOAD_URL',
                                  'https://github.com/COMPUTATION-NOT-FOUND/ipd-app/releases/latest').strip()


def _version_tuple(text):
    parts = []
    for piece in str(text or '').strip().lstrip('vV').split('.')[:3]:
        digits = ''.join(ch for ch in piece if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts + [0] * (3 - len(parts)))


def _check_app_version():
    if not MIN_APP_VERSION:
        return None
    sent = request.headers.get('X-IPD-App-Version', '')
    if sent and _version_tuple(sent) >= _version_tuple(MIN_APP_VERSION):
        return None
    shown = sent or 'an old version'
    return jsonify({
        'error': (f'Your app ({shown}) is too old for the tournament website. Download version '
                  f'{MIN_APP_VERSION} or newer from {APP_DOWNLOAD_URL} and use that instead.'),
        'min_version': MIN_APP_VERSION, 'update_url': APP_DOWNLOAD_URL,
    }), 426


# A player's submission is stored under their account id (uid). The token-gated API is seen by
# every player, so it hands out an opaque id instead (a keyed hash of the uid); bots keep their
# own ids (already a hash of the code). _strategy_doc_for_public_id maps it back.
def _public_strategy_id(doc_id, data):
    import hashlib
    import hmac
    if (data or {}).get('type') == 'bot' or str(doc_id).startswith('bot_'):
        return doc_id
    secret = app.secret_key or 'ipd'
    key = secret.encode('utf-8') if isinstance(secret, str) else secret
    return 'p_' + hmac.new(key, str(doc_id).encode('utf-8'), hashlib.sha256).hexdigest()[:24]


def _strategy_doc_for_public_id(db, public_id):
    """The tournament_strategies document behind a public id (or a raw doc id), else None."""
    public_id = str(public_id or '')
    if not public_id.startswith('p_'):
        snap = db.collection('tournament_strategies').document(sanitize_firestore_key(public_id)).get()
        return snap if snap.exists else None
    for doc in db.collection('tournament_strategies').stream():
        if _public_strategy_id(doc.id, doc.to_dict() or {}) == public_id:
            return doc
    return None


def _iso_utc(value):
    """A Firestore timestamp as 'YYYY-MM-DDTHH:MM:SSZ' (sorts by time as a string), else None."""
    from datetime import timezone
    try:
        return value.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    except Exception:
        return None


@app.route('/api/strategies', methods=['GET'])
@limiter.limit("60 per minute")
@_cached_json_list('strategies', require_token=True)
def api_strategies():
    """Serve all submitted strategies to local apps as [{id, name, code, type, flagged, ...}].
    Token-gated; no PII (email/uid/author name). This is what hub_client.list_strategies()
    in the local app calls."""
    err = _check_hub_fetch_token()
    if err:
        return err
    from firebase_config import db
    if db is None:
        return jsonify({'strategies': []})
    try:
        out = []
        for doc in db.collection('tournament_strategies').stream():
            d = doc.to_dict() or {}
            code = d.get('code')
            if not code:
                continue
            out.append({
                'id': _public_strategy_id(doc.id, d),
                'name': d.get('name', 'strategy'),
                'code': code,
                # When the current version was submitted: the "earliest submission" tie-break.
                'submitted_at': _iso_utc(d.get('updated_at') or d.get('created_at')),
                # 'bot' vs 'tournament' (player). Local checklists let only bots be
                # replicated within a tournament, so the type must round-trip.
                'type': d.get('type', 'tournament'),
                # Isolated-screening verdict (set when an admin flags a hanging/broken strategy);
                # local apps surface a warning on these before importing/running them.
                'flagged': bool(d.get('flagged', False)),
                'flag_reason': d.get('flag_reason', ''),
            })
        return jsonify({'strategies': out})
    except Exception as e:
        app.logger.error(f"api_strategies error: {e}")
        return jsonify({'error': 'Failed to list strategies'}), 500


@app.route('/api/practice-strategies', methods=['GET'])
@limiter.limit("60 per minute")
@_cached_json_list('practice', require_token=True)
def api_practice_strategies():
    """Serve organizer-provided PRACTICE strategies (the `practice_strategies` collection,
    managed by admins) to local apps as [{id, name, code}]. Token-gated. These are
    separate from player submissions and are meant for players to practice against."""
    err = _check_hub_fetch_token()
    if err:
        return err
    from firebase_config import db
    if db is None:
        return jsonify({'strategies': []})
    try:
        out = []
        for doc in db.collection('practice_strategies').stream():
            d = doc.to_dict() or {}
            code = d.get('code')
            if not code:
                continue
            out.append({
                'id': doc.id,
                'name': d.get('name', 'strategy'),
                'code': code,
            })
        return jsonify({'strategies': out})
    except Exception as e:
        app.logger.error(f"api_practice_strategies error: {e}")
        return jsonify({'error': 'Failed to list practice strategies'}), 500


@app.route('/api/strategies/<strategy_id>', methods=['GET'])
@limiter.limit("60 per minute")
def api_strategy_detail(strategy_id):
    """Serve one submitted strategy's record {id, name, code}. Token-gated; no PII
    (email/uid/author name). Called by hub_client.get_strategy(id) in the local app."""
    err = _check_hub_fetch_token()
    if err:
        return err
    from firebase_config import db
    if db is None:
        return jsonify({'error': 'Not found.'}), 404
    try:
        doc = _strategy_doc_for_public_id(db, strategy_id)
        if doc is None:
            return jsonify({'error': 'Not found.'}), 404
        d = doc.to_dict() or {}
        return jsonify({
            'id': _public_strategy_id(doc.id, d),
            'name': d.get('name', 'strategy'),
            'code': d.get('code', ''),
        })
    except Exception as e:
        app.logger.error(f"api_strategy_detail error: {e}")
        return jsonify({'error': 'Failed to fetch strategy'}), 500


# --- Strategy snapshots --------------------------------------------------------------------
# Players keep overwriting their submission, so an admin freezes every strategy at the end of a
# round (a snapshot). The local app can then run the official tournament on that snapshot instead
# of the live list. Each strategy is its own document under strategy_snapshots/<id>/strategies,
# so a big class never hits Firestore's 1 MB document limit. Author names are kept for marking but
# only admins ever see them; the token API serves the same fields as /api/strategies.

def _snapshot_meta(doc):
    d = doc.to_dict() or {}
    return {'id': doc.id, 'label': str(d.get('label', '')), 'count': int(d.get('count', 0) or 0),
            'created_at': _iso_utc(d.get('created_at'))}


def _list_snapshots(db):
    metas = [_snapshot_meta(doc) for doc in db.collection('strategy_snapshots').stream()]
    metas.sort(key=lambda m: m['created_at'] or '', reverse=True)
    return metas


@app.route('/admin/api/snapshots', methods=['GET', 'POST'])
@admin_required
@limiter.limit("20 per minute", methods=['POST'])
def admin_snapshots():
    """GET: every snapshot (newest first). POST {label}: freeze every submitted strategy now."""
    from firebase_admin import firestore
    from firebase_config import db
    if db is None:
        return jsonify({'error': 'Storage unavailable.'}), 503
    if request.method == 'GET':
        return jsonify({'snapshots': _list_snapshots(db)})
    from datetime import datetime, timezone
    data = request.get_json(silent=True) or {}
    label = str(data.get('label') or '').strip()[:80] or \
        'Snapshot ' + datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
    rows = []
    for doc in db.collection('tournament_strategies').stream():
        d = doc.to_dict() or {}
        if not d.get('code'):
            continue
        rows.append({
            'id': _public_strategy_id(doc.id, d),
            'name': d.get('name', 'strategy'),
            'code': d['code'],
            'type': d.get('type', 'tournament'),
            'submitted_at': _iso_utc(d.get('updated_at') or d.get('created_at')),
            'flagged': bool(d.get('flagged', False)),
            'flag_reason': d.get('flag_reason', ''),
            # Admin-only (never served over the access token): who to credit.
            'author': d.get('user_display_name', ''),
            'author_email': d.get('user_email', ''),
        })
    ref = db.collection('strategy_snapshots').document()
    ref.set({'label': label, 'count': len(rows), 'created_at': firestore.SERVER_TIMESTAMP,
             'created_by': session.get('user', {}).get('uid', 'admin')})
    for start in range(0, len(rows), 400):          # Firestore batches hold up to 500 writes
        batch = db.batch()
        for row in rows[start:start + 400]:
            batch.set(ref.collection('strategies').document(sanitize_firestore_key(row['id'])), row)
        batch.commit()
    return jsonify({'success': True, 'id': ref.id, 'label': label, 'count': len(rows)})


@app.route('/admin/api/snapshots/<snapshot_id>', methods=['GET'])
@admin_required
def admin_snapshot_detail(snapshot_id):
    """One snapshot with every strategy, authors included (admins only; used for marking)."""
    from firebase_config import db
    if db is None:
        return jsonify({'error': 'Storage unavailable.'}), 503
    ref = db.collection('strategy_snapshots').document(sanitize_firestore_key(snapshot_id))
    snap = ref.get()
    if not snap.exists:
        return jsonify({'error': 'Snapshot not found.'}), 404
    rows = sorted((d.to_dict() or {} for d in ref.collection('strategies').stream()),
                  key=lambda r: str(r.get('name', '')).lower())
    return jsonify({'snapshot': _snapshot_meta(snap), 'strategies': rows})


@app.route('/admin/api/snapshots/<snapshot_id>/delete', methods=['POST'])
@admin_required
@limiter.limit("20 per minute")
def admin_delete_snapshot(snapshot_id):
    from firebase_config import db
    if db is None:
        return jsonify({'error': 'Storage unavailable.'}), 503
    ref = db.collection('strategy_snapshots').document(sanitize_firestore_key(snapshot_id))
    for d in ref.collection('strategies').stream():
        d.reference.delete()
    ref.delete()
    return jsonify({'success': True})


@app.route('/api/snapshots', methods=['GET'])
@limiter.limit("60 per minute")
def api_snapshots():
    """Token-gated list of snapshots for the local app's gallery picker."""
    err = _check_hub_fetch_token()
    if err:
        return err
    from firebase_config import db
    if db is None:
        return jsonify({'snapshots': []})
    return jsonify({'snapshots': _list_snapshots(db)})


@app.route('/api/snapshots/<snapshot_id>/strategies', methods=['GET'])
@limiter.limit("60 per minute")
def api_snapshot_strategies(snapshot_id):
    """The strategies frozen in one snapshot, in the same shape as /api/strategies (no authors)."""
    err = _check_hub_fetch_token()
    if err:
        return err
    from firebase_config import db
    if db is None:
        return jsonify({'error': 'Not found.'}), 404
    ref = db.collection('strategy_snapshots').document(sanitize_firestore_key(snapshot_id))
    snap = ref.get()
    if not snap.exists:
        return jsonify({'error': 'Snapshot not found.'}), 404
    public = ('id', 'name', 'code', 'type', 'submitted_at', 'flagged', 'flag_reason')
    rows = [{k: (d.to_dict() or {}).get(k) for k in public} for d in ref.collection('strategies').stream()]
    return jsonify({'snapshot': _snapshot_meta(snap), 'strategies': rows})


# --- Admin results round-trip (local run -> downloadable file -> website upload) ---
# Compute is local-only, so an admin runs the official tournament in their LOCAL app
# (`/admin/run-official`), which fetches the submitted strategies from the website and
# returns the result as a downloadable JSON. They then UPLOAD that file on the website
# (`/admin/upload-results`), which stores it so it shows on the public results page.

DEFAULT_WEIGHTS = {'win_rate': 0.34, 'cooperation': 0.33, 'points': 0.33}


@app.route('/admin/run-official', methods=['POST'])
@admin_required
@limiter.limit("5 per minute")
def run_official_local():
    """LOCAL admin action: fetch all submitted strategies from the website, run the
    official round-robin tournament locally, and return the result as a downloadable
    JSON for upload on the website. In COMPUTE_ENDPOINTS, so it's blocked in HUB_MODE."""
    from flask import make_response
    import hub_client
    try:
        fetched = hub_client.list_strategies()
    except hub_client.HubError as e:
        return jsonify({'error': str(e)}), 502

    strategies = [{'name': s['name'], 'code': s['code'], 'user_id': s.get('id') or s['name']}
                  for s in (fetched or []) if s.get('code')]
    if len(strategies) < 2:
        return jsonify({'error': 'Need at least 2 submitted strategies to run a tournament.'}), 400

    data = request.get_json(silent=True) or {}
    name = (data.get('name') or 'Official Tournament').strip()
    rounds = int(data.get('rounds', 200))
    seed = data.get('seed')
    weights = data.get('weights') or DEFAULT_WEIGHTS
    modes = data.get('modes') or ['standard']

    result = round_robin_tournament(strategies, rounds=rounds, modes=modes, weights=weights, seed=seed)
    weighted_leaderboard, winner = determine_weighted_results(result['leaderboard'], weights)

    from datetime import datetime, timezone
    tournament_data = {
        'name': name,
        'winner': winner,
        'participant_count': len(strategies),
        'total_matches': result['total_matches'],
        'rounds': rounds,
        'weights': weights,
        'modes': modes,
        'leaderboard': weighted_leaderboard,
        'participants': strategies,
        'run_date': datetime.now(timezone.utc).isoformat(),
        'seed_info': {'seed': seed} if seed is not None else None,
    }
    resp = make_response(json.dumps(tournament_data, indent=2))
    resp.headers['Content-Type'] = 'application/json'
    resp.headers['Content-Disposition'] = 'attachment; filename=tournament_result.json'
    return resp


# (The old /admin/upload-results file-upload page was removed — results are now published
# from the local app via the staged-draft flow below: Submit results -> /api/result-draft
# -> /admin/publish. No manual file upload needed.)


# --- Admin result publishing (local run -> staged draft -> prefilled publish) ---
# The local app runs the official tournament and STAGES the result here (class-token
# gated, like /api/strategies); the admin then opens /admin/publish?draft=<id>, which
# is login+admin gated, reviews it prefilled, and publishes (now or scheduled), with any
# local-only players registered as bots. Staging is harmless without login.

# Which results collection each practice mode publishes into (the public display reads these).
_RESULT_COLLECTION_BY_KIND = {
    '1v1': 'tournament_results',
    'nplayer': 'nplayer_tournament_results',
    'os': 'os_simulation_results',
}


@app.route('/api/result-draft', methods=['POST'])
@limiter.limit("5 per minute")
def api_result_draft():
    """Stage a locally-run tournament result for admin publishing; returns a draft id."""
    err = _check_hub_fetch_token()
    if err:
        return err
    from firebase_admin import firestore
    from firebase_config import db
    from firestore_utils import to_firestore_safe, encode_core_sim_traces
    if db is None:
        return jsonify({'error': 'Storage unavailable.'}), 503
    pkg = _compact_result_package(request.get_json(silent=True) or {})
    # New shape: {kind, name, result, participants, local_bots}. Accept the legacy flat
    # shape (name + leaderboard at top level) too for back-compat.
    has_result = isinstance(pkg.get('result'), dict) or pkg.get('leaderboard') is not None
    if not pkg.get('name') or not has_result:
        return jsonify({'error': 'Invalid result package (need name + result).'}), 400
    # The access token is shared with every player, so anyone could stage drafts. Cap the
    # number of unpublished drafts so a misbehaving client can't flood Firestore (admins
    # publish/consume them). Counted with a bounded read.
    MAX_PENDING_DRAFTS = int(os.environ.get('MAX_PENDING_DRAFTS', '100'))
    MAX_PENDING_DRAFTS_PER_IP = int(os.environ.get('MAX_PENDING_DRAFTS_PER_IP', '10'))
    drafts = db.collection('result_drafts')
    # Abandoned drafts expire after 48 h (deleted in small batches here), so a past flood can't
    # hold the cap forever and block the organizer from staging real results.
    from datetime import datetime, timedelta, timezone
    cutoff = datetime.now(timezone.utc) - timedelta(hours=48)
    for stale in drafts.where('created_at', '<', cutoff).limit(50).stream():
        stale.reference.delete()
    # Per-sender cap: one player can't fill the shared queue on their own.
    source_ip = request.remote_addr or 'unknown'
    mine = sum(1 for _ in drafts.where('source_ip', '==', source_ip).limit(MAX_PENDING_DRAFTS_PER_IP).stream())
    if mine >= MAX_PENDING_DRAFTS_PER_IP:
        return jsonify({'error': 'You have too many unpublished result drafts. Ask an admin to '
                                 'publish or clear them, or wait 48 hours for them to expire.'}), 429
    pending = sum(1 for _ in drafts.limit(MAX_PENDING_DRAFTS + 1).stream())
    if pending > MAX_PENDING_DRAFTS:
        return jsonify({'error': 'Too many pending result drafts; ask an admin to publish or clear them.'}), 429
    # OS-sim Gantt traces are arrays-of-arrays — Firestore can't nest those, so encode them
    # before the draft is stored (the encoded shape rides through to the results collection;
    # the public OS display decodes it). Do this once, here, not again at publish.
    if pkg.get('kind') == 'os':
        res = pkg.get('result')
        if isinstance(res, dict) and res.get('core_simulation_config') is not None:
            res['core_simulation_config'] = encode_core_sim_traces(res.get('core_simulation_config'))
    doc = to_firestore_safe(pkg)
    doc['created_at'] = firestore.SERVER_TIMESTAMP
    doc['source_ip'] = source_ip
    ref = drafts.add(doc)
    return jsonify({'draft_id': ref[1].id})


@app.route('/admin/publish', methods=['GET'])
@admin_required
def publish_page():
    """Prefilled publish page for a staged draft: leaderboard preview, the local bots to
    register, and post-now vs schedule."""
    from firebase_config import db
    draft_id = request.args.get('draft', '')
    draft = None
    if db is not None and draft_id:
        snap = db.collection('result_drafts').document(draft_id).get()
        if snap.exists:
            draft = snap.to_dict()
    preview, ranking, disqualified, kind = [], None, [], '1v1'
    if draft:
        from ranking import preview_rows, normalize_ranking, mode_for_kind
        kind = draft.get('kind') or '1v1'
        res = draft.get('result') if isinstance(draft.get('result'), dict) else draft
        preview = preview_rows(res, kind)
        # Start from the ranking chosen in the app, else the itinerary default.
        ranking = normalize_ranking(res.get('ranking'), mode_for_kind(kind))
        disqualified = _disqualified_list(res)
    source = _gallery_source_of(draft) if draft else {'source': 'live'}
    return render_template('publish.html', draft=draft, draft_id=draft_id, kind=kind,
                           preview=preview, ranking=ranking, disqualified=disqualified, source=source)


def _gallery_source_of(pkg):
    """Which list the run used: live submissions, or a snapshot frozen for judging (JSON-safe)."""
    gs = pkg.get('gallery_source') if isinstance(pkg, dict) else None
    if isinstance(gs, dict) and gs.get('source') == 'snapshot':
        return {'source': 'snapshot', 'snapshot_id': str(gs.get('snapshot_id') or '')[:64],
                'label': str(gs.get('label') or '')[:80], 'created_at': str(gs.get('created_at') or '')[:40]}
    return {'source': 'live'}


def _disqualified_list(res):
    """Every disqualified strategy in a result as [{name, reason, stage}] (JSON-safe)."""
    seen, out = set(), []
    lists = [res.get('disqualified'), res.get('runtime_errors'),
             (res.get('core_simulation_results') or {}).get('errors'),
             (res.get('core_simulation_heterogeneous') or {}).get('errors')]
    for lst in lists:
        for d in lst or []:
            if isinstance(d, dict) and d.get('name') and d['name'] not in seen:
                seen.add(d['name'])
                out.append({'name': str(d['name']), 'reason': str(d.get('reason') or d.get('error') or ''),
                            'stage': str(d.get('stage') or '')})
    return out


@app.route('/admin/publish', methods=['POST'])
@admin_required
@limiter.limit("10 per minute")
def publish_result():
    """Finalize a staged draft: register local players as bots (screened), store the
    result (now or scheduled via reveal_at), and delete the draft."""
    import hashlib
    from firebase_admin import firestore
    from firebase_config import db
    from firestore_utils import to_firestore_safe
    if db is None:
        return jsonify({'error': 'Storage unavailable.'}), 503
    data = request.get_json(silent=True) or {}
    draft_id = data.get('draft_id')
    if not draft_id:
        return jsonify({'error': 'draft_id required.'}), 400
    dref = db.collection('result_drafts').document(draft_id)
    snap = dref.get()
    if not snap.exists:
        return jsonify({'error': 'Draft not found (it may have expired).'}), 404
    pkg = snap.to_dict()

    # Register each local-only player as a bot (screened before storing). Bots are deduped
    # by CODE: the doc id is derived from a hash of the code, so re-publishing the same bot
    # never creates a second doc (idempotent). Only bots are allowed to repeat across
    # tournaments; players/practice are unique.
    for bot in (pkg.get('local_bots') or []):
        name = (bot.get('name') or '').strip()
        code = bot.get('code') or ''
        if not name or not code:
            continue
        ok, _err = is_safe_code(code)
        if not ok:
            continue
        valid, _ = validate_name(name, field_type="bot name")
        if not valid:
            continue
        bot_id = "bot_" + hashlib.sha256(code.encode('utf-8')).hexdigest()[:16]
        bot_ref = db.collection('tournament_strategies').document(bot_id)
        fields = {
            'name': name, 'code': code, 'user_id': bot_id,
            'user_email': 'bot@system.local', 'user_display_name': f"[BOT] {name}",
            'updated_at': firestore.SERVER_TIMESTAMP, 'type': 'bot',
        }
        # Only stamp created_at the first time this code is seen (keeps the original date).
        if not bot_ref.get().exists:
            fields['created_at'] = firestore.SERVER_TIMESTAMP
        bot_ref.set(fields, merge=True)

    # Apply isolated-screening flags: when an admin ran the official tournament locally with
    # "Run isolated", strategies that hung or crashed are reported here. Mark the matching
    # gallery docs as flagged so players see a warning on them. Only flags that carry a
    # website_id (so we know exactly which doc) are applied; local-only players can't be matched.
    flagged_count = 0
    for flag in (pkg.get('flags') or []):
        if not isinstance(flag, dict):
            continue
        sid = flag.get('website_id')
        if not sid:
            continue
        reason = str(flag.get('reason') or 'flagged')
        detail = str(flag.get('detail') or '')
        flag_fields = {
            'flagged': True,
            'flag_reason': reason,
            'flag_detail': detail,
            'flagged_at': firestore.SERVER_TIMESTAMP,
        }
        # A strategy id lives in tournament_strategies (players/bots, possibly as the opaque
        # public id); a practice id in practice_strategies. Update whichever document exists.
        doc = _strategy_doc_for_public_id(db, sid)
        if doc is not None:
            db.collection('tournament_strategies').document(doc.id).set(flag_fields, merge=True)
            flagged_count += 1
            continue
        ref = db.collection('practice_strategies').document(sanitize_firestore_key(str(sid)))
        if ref.get().exists:
            ref.set(flag_fields, merge=True)
            flagged_count += 1

    # Store the result to the collection for its kind, in the shape the public display reads.
    collection = _RESULT_COLLECTION_BY_KIND.get(pkg.get('kind') or '1v1')
    if not collection:
        return jsonify({'error': f"Unknown result kind: {pkg.get('kind')}"}), 400

    # New shape nests the run output under 'result'; legacy shape had it at top level.
    result = pkg.get('result') if isinstance(pkg.get('result'), dict) else {
        k: pkg.get(k) for k in ('winner', 'leaderboard', 'rounds', 'modes', 'seed_info',
                                'total_matches', 'participant_count') if k in pkg}
    doc = dict(result)
    doc['name'] = pkg.get('name') or doc.get('name') or 'Tournament'
    if pkg.get('participants'):
        doc['participants'] = pkg['participants']
    # Rank by what the admin chose on the publish page (else the app's choice, else the
    # itinerary default) and take the winner from that order. Disqualified strategies are
    # already out of the leaderboard; keep their list so the results page can show it.
    from ranking import apply_ranking_to_result
    kind = pkg.get('kind') or '1v1'
    chosen = data.get('ranking') if isinstance(data.get('ranking'), dict) else doc.get('ranking')
    apply_ranking_to_result(doc, kind, chosen)
    doc['disqualified'] = _disqualified_list(doc)
    doc['gallery_source'] = _gallery_source_of(pkg)

    # NOTE: OS-sim traces were already encoded when the draft was staged (api_result_draft),
    # so they are Firestore-safe here — do not re-encode.
    safe = to_firestore_safe(doc)
    # The public lists order by different fields per kind (1v1 by run_date; N-Player and
    # OS-sim by created_at). Firestore excludes docs missing the ordered field, so stamp BOTH
    # — otherwise published N-Player/OS-sim results never show up.
    safe['run_date'] = firestore.SERVER_TIMESTAMP
    safe['created_at'] = firestore.SERVER_TIMESTAMP
    safe['published_at'] = firestore.SERVER_TIMESTAMP
    safe['run_by'] = session.get('user', {}).get('uid', 'admin')
    safe['source'] = 'local_official'
    safe['kind'] = pkg.get('kind') or '1v1'
    reveal_raw = (data.get('reveal_at') or '').strip()
    if reveal_raw:
        try:
            safe['reveal_at'] = _parse_iso_datetime_utc(reveal_raw)
        except Exception:
            return jsonify({'error': 'Invalid schedule datetime.'}), 400
    ref = db.collection(collection).add(safe)
    dref.delete()
    return jsonify({'success': True, 'tournament_id': ref[1].id,
                    'scheduled': bool(reveal_raw), 'flagged': flagged_count})


# --- Strategy Hub client routes (used by the LOCAL app) ------------------------
# In the local app these let a player browse the website's strategy API and import a
# peer's strategy. The hard rule: any code coming FROM the website is untrusted and is
# run through is_safe_code() locally before it is ever handed back to be executed --
# the local sandbox is the real gate, not the website's server-side screen.

@app.route('/hub', methods=['GET'])
@login_required
def hub():
    """Browse / publish / import shared strategies."""
    import hub_client
    return render_template('hub.html', hub_enabled=hub_client.hub_enabled())


@app.route('/hub/list', methods=['GET'])
@login_required
@limiter.limit("30 per minute")
def hub_list():
    """Proxy the Hub gallery listing to the page."""
    import hub_client
    try:
        strategies = hub_client.list_strategies()
    except hub_client.HubError as e:
        return jsonify({'error': str(e)}), 502
    if not is_admin():
        # Other players' code stays hidden from players (bots keep theirs).
        strategies = [({k: v for k, v in s.items() if k != 'code'} | {'hidden': True})
                      if isinstance(s, dict) and s.get('type', 'tournament') != 'bot' else s
                      for s in strategies]
    return jsonify({'strategies': strategies})


@app.route('/hub/import/<strategy_id>', methods=['POST'])
@login_required
@limiter.limit("30 per minute")
def hub_import(strategy_id):
    """Fetch a strategy from the Hub and return its code ONLY after the local AST
    screen passes. Untrusted input -> is_safe_code() is the gate before the code is
    delivered to the practice/tournament UI to run."""
    import hub_client
    try:
        record = hub_client.get_strategy(strategy_id)
    except hub_client.HubError as e:
        return jsonify({'error': str(e)}), 502

    code = (record or {}).get('code', '')
    name = (record or {}).get('name', 'imported_strategy')
    if not code:
        return jsonify({'error': 'Hub returned no code for that strategy.'}), 502
    if not is_admin() and not str(strategy_id).startswith('bot_'):
        # A other player's code is never handed to another player.
        return jsonify({'success': True, 'name': name, 'id': strategy_id, 'hidden': True})

    # Bound size, then run the same hardened AST screen used for local submissions.
    if len(str(code).encode('utf-8')) > MAX_STRATEGY_CODE_BYTES:
        return jsonify({'error': f'Strategy exceeds the maximum allowed size ({MAX_STRATEGY_CODE_BYTES} bytes).'}), 400
    safe, error = is_safe_code(code)
    if not safe:
        return jsonify({'error': f'Imported strategy rejected by local sandbox: {error}'}), 400

    return jsonify({'success': True, 'name': name, 'code': code})


# Note: there is no local "publish" route. Strategy submission happens on the website
# (log in there and submit) -- the local app is fetch + practice only, with no upload
# path and no credentials. Admins upload tournament results on the website too.


def round_robin_tournament(strategies, rounds=200, payoff_matrix=None, modes=None, discount_factor=0.95, stochastic_prob=0.995, weights=None, seed=None):
    """
    Run a round robin tournament with multiple strategies and game modes
    """
    if modes is None:
        modes = ['standard']
    
    # Create RNG instance if seed provided
    rng = random.Random(seed) if seed is not None else None
    
    # Context to pass to strategies
    # Ensure consistent structure with reserved keys for future N-player extensions
    tournament_info = {
        'weights': weights,
        'payoff_matrix': payoff_matrix,
        # Reserved keys for future N-player extensions
        'format': '2-player',
        'n_players': 2,
        'payoff_model': 'standard'
    }

    # --- Step 1: Pre-validation and Filtering ---
    valid_strategies = []
    disqualified_strategies = []

    app.logger.info("Validating strategies before tournament...")
    
    for strategy in strategies:
        safe, error = is_safe_code(strategy['code'])
        if safe:
            valid_strategies.append(strategy)
        else:
            app.logger.warning(f"DISQUALIFIED strategy '{strategy['name']}' ({strategy.get('player_name', 'Unknown')}). Reason: {error}")
            disqualified_strategies.append({
                'name': strategy['name'],
                'error': error
            })
    
    # Update the strategies list to only include valid ones
    strategies = valid_strategies
    
    # Sort strategies for stable ordering (by name, then user_id if present)
    strategies = sorted(strategies, key=lambda s: (s['name'], s.get('user_id', '')))
    
    if len(strategies) < 2:
        error_msg = f"Not enough valid strategies to run tournament. {len(disqualified_strategies)} were disqualified."
        app.logger.error(error_msg)
        return {
            'leaderboard': [],
            'matches': [],
            'total_matches': 0,
            'error': error_msg,
            'disqualified': disqualified_strategies
        }

    results = []
    leaderboard = {strategy['name']: {
        'total_points': 0,
        'total_raw_points': 0, 
        'wins': 0, 
        'draws': 0, 
        'losses': 0,
        'cooperates': 0,
        'defects': 0,
        'total_moves': 0,
        'mode_points': {mode: 0 for mode in modes},
        'mode_raw_points': {mode: 0 for mode in modes},
        'mode_stats': {mode: {'cooperates': 0, 'defects': 0, 'total_moves': 0} for mode in modes}
    } for strategy in strategies}
    
    # Generate random round count for 'random' mode if applicable
    # Use RNG instance if available
    if rng:
        fixed_random_rounds = rng.randint(100, 300)
    else:
        fixed_random_rounds = randint(100, 300)
    
    # Generate all possible pairs
    strategy_pairs = list(combinations(strategies, 2))
    
    app.logger.info(f"=== Round Robin Tournament: {len(strategies)} strategies, {len(strategy_pairs)} matches ===")
    app.logger.info(f"Modes: {modes}")
    
    for i, (strategy_a, strategy_b) in enumerate(strategy_pairs):
        app.logger.info(f"Match {i+1}/{len(strategy_pairs)}: {strategy_a['name']} vs {strategy_b['name']}")
        
        # Run games for all selected modes and average the results
        pair_a_points = 0
        pair_b_points = 0
        pair_mode_results = []
        
        for mode_idx, mode in enumerate(modes):
            # Generate deterministic sub-seed for this match if main seed provided
            match_seed = None
            if seed is not None:
                # Combine tournament seed with match index and mode index
                match_seed = seed + i * 1000 + mode_idx
            
            match_result = game(
                strategy_a['code'],
                strategy_a['name'],
                strategy_b['code'],
                strategy_b['name'],
                rounds,
                payoff_matrix,
                mode=mode,
                fixed_random_rounds=fixed_random_rounds,
                discount_factor=discount_factor,
                stochastic_prob=stochastic_prob,
                tournament_info=tournament_info,
                seed=match_seed
            )
            
            pair_a_points += match_result['a_points']
            pair_b_points += match_result['b_points']
            pair_mode_results.append(match_result)
            
            # Track points per mode
            leaderboard[strategy_a['name']]['mode_points'][mode] += match_result['a_points']
            leaderboard[strategy_b['name']]['mode_points'][mode] += match_result['b_points']

            # Track raw points per mode
            leaderboard[strategy_a['name']]['mode_raw_points'][mode] += match_result['a_total_points']
            leaderboard[strategy_b['name']]['mode_raw_points'][mode] += match_result['b_total_points']
            
            # Track total raw points
            leaderboard[strategy_a['name']]['total_raw_points'] += match_result['a_total_points']
            leaderboard[strategy_b['name']]['total_raw_points'] += match_result['b_total_points']
            
            # Count cooperates and defects directly from match results (accurate totals)
            # Update for Player A
            leaderboard[strategy_a['name']]['cooperates'] += match_result['a_coops']
            leaderboard[strategy_a['name']]['mode_stats'][mode]['cooperates'] += match_result['a_coops']
            
            leaderboard[strategy_a['name']]['defects'] += match_result['a_defects']
            leaderboard[strategy_a['name']]['mode_stats'][mode]['defects'] += match_result['a_defects']
            
            leaderboard[strategy_a['name']]['total_moves'] += match_result['rounds']
            leaderboard[strategy_a['name']]['mode_stats'][mode]['total_moves'] += match_result['rounds']
            
            # Update for Player B
            leaderboard[strategy_b['name']]['cooperates'] += match_result['b_coops']
            leaderboard[strategy_b['name']]['mode_stats'][mode]['cooperates'] += match_result['b_coops']
            
            leaderboard[strategy_b['name']]['defects'] += match_result['b_defects']
            leaderboard[strategy_b['name']]['mode_stats'][mode]['defects'] += match_result['b_defects']
            
            leaderboard[strategy_b['name']]['total_moves'] += match_result['rounds']
            leaderboard[strategy_b['name']]['mode_stats'][mode]['total_moves'] += match_result['rounds']

        # Calculate average score for the pair across all modes
        avg_a_points = pair_a_points / len(modes)
        avg_b_points = pair_b_points / len(modes)
        
        # Update leaderboard points
        leaderboard[strategy_a['name']]['total_points'] += avg_a_points
        leaderboard[strategy_b['name']]['total_points'] += avg_b_points
        
        # Determine winner for the pair based on average score
        if avg_a_points > avg_b_points:
            leaderboard[strategy_a['name']]['wins'] += 1
            leaderboard[strategy_b['name']]['losses'] += 1
        elif avg_a_points < avg_b_points:
            leaderboard[strategy_b['name']]['wins'] += 1
            leaderboard[strategy_a['name']]['losses'] += 1
        else:
            leaderboard[strategy_a['name']]['draws'] += 1
            leaderboard[strategy_b['name']]['draws'] += 1
        
        # Store result (using the last mode's details or a summary)
        match_result = {
            'player_a': strategy_a['name'],
            'player_b': strategy_b['name'],
            'a_points': avg_a_points,
            'b_points': avg_b_points,
            'winner': "A" if avg_a_points > avg_b_points else "B" if avg_b_points > avg_a_points else "Draw",
            'mode_results': pair_mode_results
        }
        
        # Propagate error information if present in any mode result
        for mode_result in pair_mode_results:
            if 'error' in mode_result:
                match_result['error'] = mode_result['error']
                match_result['error_type'] = mode_result.get('error_type', 'Exception')
                match_result['error_player'] = mode_result.get('error_player', 'Unknown')
                match_result['terminated_early'] = mode_result.get('terminated_early', True)
                break
        
        results.append(match_result)
    
    # Calculate percentages and prepare leaderboard
    # Max average point per round is max payoff (e.g. 5)
    if payoff_matrix:
        max_round_points = max([points[0] for points in payoff_matrix.values()])
    else:
        max_round_points = 5
        
    # Max possible points is simply max_round_points * (number of matches played per strategy)
    # Since we sum averages, the max score per match is max_round_points.
    matches_per_strategy = len(strategies) - 1
    max_possible_points = max_round_points * matches_per_strategy
    
    # Add calculated percentages to leaderboard
    enhanced_leaderboard = []
    matches_per_strategy = len(strategies) - 1
    
    for name, stats in leaderboard.items():
        # Raw percentage (historical truth)
        cooperation_percentage = (stats['cooperates'] / stats['total_moves'] * 100) if stats['total_moves'] > 0 else 0
        
        # Points percentage (fraction of theoretical max)
        # New Formula: (Avg Points Per Round / Max Possible Points Per Round) * 100
        # Avg Points Per Round = total_raw_points / total_moves
        if stats['total_moves'] > 0 and max_round_points > 0:
            avg_points_per_round = stats['total_raw_points'] / stats['total_moves']
            points_percentage = (avg_points_per_round / max_round_points) * 100
        else:
            points_percentage = 0
        
        # Calculate average mode points (points per match in that mode)
        avg_mode_points = {m: (pts / matches_per_strategy if matches_per_strategy > 0 else 0.0) for m, pts in stats['mode_points'].items()}
        
        # Calculate per-mode stats with percentages AND normalization
        enriched_mode_stats = {}
        normalized_coops = 0
        normalized_defects = 0
        normalized_total_moves = 0
        target_mode_volume = matches_per_strategy * rounds # The standard volume if every game was fixed rounds
        
        for mode, mode_data in stats['mode_stats'].items():
            mode_total_moves = mode_data['total_moves']
            
            if mode_total_moves > 0:
                mode_coop_pct = (mode_data['cooperates'] / mode_total_moves * 100)
                
                # Normalization: Project what counts would be if this mode ran for 'rounds' length
                # Formula: (Actual Coops / Actual Moves) * (Matches * Standard Rounds)
                coop_ratio = mode_data['cooperates'] / mode_total_moves
                defect_ratio = mode_data['defects'] / mode_total_moves
                
                mode_norm_coops = coop_ratio * target_mode_volume
                mode_norm_defects = defect_ratio * target_mode_volume
                
                normalized_coops += mode_norm_coops
                normalized_defects += mode_norm_defects
                normalized_total_moves += target_mode_volume
            else:
                mode_coop_pct = 0
                mode_norm_coops = 0
                mode_norm_defects = 0
                
            enriched_mode_stats[mode] = {
                'cooperates': mode_data['cooperates'],
                'defects': mode_data['defects'],
                'norm_cooperates': int(round(mode_norm_coops)),
                'norm_defects': int(round(mode_norm_defects)),
                'total_moves': mode_total_moves,
                'cooperation_percentage': mode_coop_pct
            }

        # Calculate Normalized Cooperation Percentage
        norm_coop_percentage = (normalized_coops / normalized_total_moves * 100) if normalized_total_moves > 0 else 0

        enhanced_entry = {
            'name': name,
            'total_points': stats['total_points'],
            'total_raw_points': stats['total_raw_points'],
            'mode_points': avg_mode_points,
            'mode_raw_points': stats['mode_raw_points'],
            'mode_stats': enriched_mode_stats,
            'wins': stats['wins'],
            'draws': stats['draws'],
            'losses': stats['losses'],
            'cooperates': stats['cooperates'],
            'defects': stats['defects'],
            'total_moves': stats['total_moves'],
            'normalized_cooperates': int(round(normalized_coops)),
            'normalized_defects': int(round(normalized_defects)),
            'cooperation_percentage': cooperation_percentage,         # Actual historical %
            'norm_cooperation_percentage': norm_coop_percentage,      # Normalized % for scoring
            'points_percentage': points_percentage,
            'weighted_score': stats['total_points']  # Default to points for initial sort
        }
        enhanced_leaderboard.append(enhanced_entry)
    
    # Sort leaderboard by total points (descending)
    sorted_leaderboard = sorted(
        enhanced_leaderboard,
        key=lambda x: x['total_points'],
        reverse=True
    )
    
    return {
        'leaderboard': sorted_leaderboard,
        'matches': results,
        'total_matches': len(strategy_pairs)
    }


@app.route('/play', methods=['POST'])
@login_required
@limiter.limit("20 per minute")
def play_game():
    data = request.json
    # Basic play route uses standard mode by default
    result = game(
        data['player_a_code'],
        data['player_a_name'],
        data['player_b_code'],
        data['player_b_name'],
        int(data.get('rounds', 200)),
        data.get('payoff_matrix', None),
        mode='standard'
    )
    return jsonify(result)


@app.route('/tournament', methods=['POST'])
@login_required
@limiter.limit("10 per minute")
def run_tournament():
    # Helper for running via simple POST (if used externally)
    data = request.json

    # Practice mode caps — same small ceiling for everyone (admins included) so a co-located
    # class can't overload the single free-tier worker.
    MAX_PRACTICE_ROUNDS = int(os.getenv('MAX_PRACTICE_ROUNDS', '250'))
    strategy_cap = MAX_PRACTICE_STRATEGIES

    strategies = data.get('strategies', [])
    rounds = int(data.get('rounds', 200))
    payoff_matrix = data.get('payoff_matrix', None)

    # Validate strategies list
    if not isinstance(strategies, list):
        return jsonify({'error': 'Strategies must be a list'}), 400

    if len(strategies) < 2:
        return jsonify({'error': 'At least 2 strategies required for tournament'}), 400

    if len(strategies) > strategy_cap:
        return jsonify({'error': f'Practice mode limited to {strategy_cap} strategies.'}), 400
    
    # Validate rounds
    if rounds < 1:
        return jsonify({'error': 'Rounds must be at least 1'}), 400
    
    if rounds > MAX_PRACTICE_ROUNDS:
        return jsonify({'error': f'Practice mode limited to {MAX_PRACTICE_ROUNDS} rounds per match. Contact admin for larger tournaments.'}), 400
    
    # Validate strategy names
    for strategy in strategies:
        strategy_name = strategy.get('name', '')
        is_valid, error_message = validate_name(strategy_name, field_type="strategy name")
        if not is_valid:
            return jsonify({'error': f'Invalid strategy name: {error_message}'}), 400

    # Game modes (1v1 supports the same modes as N-player). Accept a `modes` list and
    # optional discount/stochastic params, validated the same way as /nplayer/tournament.
    allowed_modes = {'standard', 'discounted', 'stochastic', 'random'}
    modes = data.get('modes', None)
    if modes is None:
        modes = ['standard']
    else:
        if not isinstance(modes, list) or any(not isinstance(m, str) for m in modes):
            return jsonify({'error': 'modes must be a list of strings'}), 400
        if len(modes) == 0:
            return jsonify({'error': 'modes must not be empty'}), 400
        if len(set(modes)) != len(modes):
            return jsonify({'error': 'modes must not contain duplicates'}), 400
        if any(m not in allowed_modes for m in modes):
            return jsonify({'error': f"Invalid modes. Allowed: {sorted(allowed_modes)}"}), 400

    try:
        raw_discount_factor = data.get('discount_factor', None)
        raw_stochastic_prob = data.get('stochastic_prob', None)
        discount_factor = 0.95 if raw_discount_factor is None else float(raw_discount_factor)
        stochastic_prob = 0.995 if raw_stochastic_prob is None else float(raw_stochastic_prob)
    except (TypeError, ValueError):
        return jsonify({'error': 'discount_factor and stochastic_prob must be numbers'}), 400
    if not (0.0 < discount_factor <= 1.0):
        return jsonify({'error': 'discount_factor must be in (0, 1]'}), 400
    if not (0.0 < stochastic_prob <= 1.0):
        return jsonify({'error': 'stochastic_prob must be in (0, 1]'}), 400

    # Optional seed for reproducible practice runs.
    raw_seed = data.get('seed', None)
    try:
        seed = int(raw_seed) if raw_seed not in (None, '') else None
    except (TypeError, ValueError):
        return jsonify({'error': 'seed must be an integer'}), 400

    try:
        tournament_result = round_robin_tournament(
            strategies, rounds, payoff_matrix, modes=modes,
            discount_factor=discount_factor, stochastic_prob=stochastic_prob,
            seed=seed,
        )
        return jsonify(tournament_result)
    except Exception as e:
        return _server_error(e, 'run_tournament')


@app.route('/nplayer/tournament', methods=['POST'])
@login_required
@limiter.limit("10 per minute")
def nplayer_tournament():
    """
    Run N-player tournament with configurable payoff model.
    
    Request JSON:
    {
        "strategies": [{"name": "A", "code": "..."}],
        "rounds": 200,
        "seed": 42,
        "group_size": 5,  # optional, defaults to all
        "payoff_model": {
            "type": "public_goods",  # or "pairwise_matrix"
            "b": 0.4,
            "c": 1.0,
            "nonlinear": {"type": "linear"}
        },
        "weights": {
            "cooperation": 0.3,
            "win_rate": 0.4,
            "points": 0.3
        }
    }
    
    Response: Same structure as existing /tournament endpoint
    """
    # CRITICAL Issue #1: Guard against invalid/missing JSON body
    if request.json is None:
        return jsonify({'error': 'Invalid or missing JSON body'}), 400
    
    data = request.json
    
    # MINOR Issue #6: Env var caps with error handling
    # Player default is 8 players; admins get a higher ceiling (server enforces below).
    try:
        MAX_NPLAYER_STRATEGIES = int(os.getenv('MAX_NPLAYER_STRATEGIES', '8'))
        MAX_NPLAYER_ROUNDS = int(os.getenv('MAX_NPLAYER_ROUNDS', '1000'))
    except (ValueError, TypeError):
        # Fall back to defaults if env vars are invalid
        MAX_NPLAYER_STRATEGIES = 8
        MAX_NPLAYER_ROUNDS = 1000

    user_is_admin = is_admin()
    
    strategies = data.get('strategies', [])
    rounds = int(data.get('rounds', 200))
    seed = data.get('seed', None)
    group_size = data.get('group_size', None)
    payoff_model_config = data.get('payoff_model', None)
    weights = data.get('weights', None)
    mode = data.get('mode', 'standard')
    modes = data.get('modes', None)

    # Optional mode parameters for N-player
    try:
        raw_discount_factor = data.get('discount_factor', None)
        raw_stochastic_prob = data.get('stochastic_prob', None)
        # Treat explicit null as missing (use defaults)
        discount_factor = 0.95 if raw_discount_factor is None else float(raw_discount_factor)
        stochastic_prob = 0.995 if raw_stochastic_prob is None else float(raw_stochastic_prob)
    except (TypeError, ValueError):
        return jsonify({'error': 'discount_factor and stochastic_prob must be numbers'}), 400

    if not (0.0 < discount_factor <= 1.0):
        return jsonify({'error': 'discount_factor must be in (0, 1]'}), 400
    if not (0.0 < stochastic_prob <= 1.0):
        return jsonify({'error': 'stochastic_prob must be in (0, 1]'}), 400

    allowed_modes = {'standard', 'discounted', 'stochastic', 'random'}
    if modes is not None:
        if not isinstance(modes, list) or any(not isinstance(m, str) for m in modes):
            return jsonify({'error': 'modes must be a list of strings'}), 400
        if len(modes) == 0:
            return jsonify({'error': 'modes must not be empty'}), 400
        if len(set(modes)) != len(modes):
            return jsonify({'error': 'modes must not contain duplicates'}), 400
        if any(m not in allowed_modes for m in modes):
            return jsonify({'error': f"Invalid modes. Allowed: {sorted(allowed_modes)}"}), 400
    else:
        if not isinstance(mode, str):
            return jsonify({'error': 'mode must be a string'}), 400
        if mode not in allowed_modes:
            return jsonify({'error': f"Invalid mode. Allowed: {sorted(allowed_modes)}"}), 400
    
    # CRITICAL Issue #2: Validate group_size
    if group_size is not None:
        # Check if it's an integer
        if not isinstance(group_size, int):
            return jsonify({'error': 'group_size must be an integer or null'}), 400
        # Check if it's positive
        if group_size < 1:
            return jsonify({'error': 'group_size must be at least 1'}), 400
    
    # Validate strategies list
    if not isinstance(strategies, list):
        return jsonify({'error': 'Strategies must be a list'}), 400
    
    if len(strategies) < 1:
        return jsonify({'error': 'At least 1 strategy required for N-player tournament'}), 400

    # Practice mode: same small cap for everyone (admins included).
    nplayer_cap = MAX_PRACTICE_STRATEGIES
    if len(strategies) > nplayer_cap:
        return jsonify({'error': f'Practice mode limited to {nplayer_cap} strategies.'}), 400

    # A group can't be larger than the number of strategies available to fill it.
    if group_size is not None and group_size > len(strategies):
        return jsonify({'error': f'group_size ({group_size}) cannot exceed the number of strategies ({len(strategies)}).'}), 400

    # Validate rounds
    if rounds < 1:
        return jsonify({'error': 'Rounds must be at least 1'}), 400
    
    if rounds > MAX_NPLAYER_ROUNDS:
        return jsonify({'error': f'N-player mode limited to {MAX_NPLAYER_ROUNDS} rounds per match.'}), 400
    
    # Validate strategy names
    for strategy in strategies:
        strategy_name = strategy.get('name', '')
        is_valid, error_message = validate_name(strategy_name, field_type="strategy name")
        if not is_valid:
            return jsonify({'error': f'Invalid strategy name: {error_message}'}), 400
    
    # Parse and validate strategy code
    compiled_strategies = []
    for strategy in strategies:
        code = strategy.get('code', '')
        name = strategy.get('name', 'Unknown')
        
        # Validate code safety
        safe, error = is_safe_code(code)
        if not safe:
            return jsonify({'error': f'Strategy "{name}" failed safety check: {error}'}), 400
        
        # Compile strategy function
        try:
            # Create RNG for determinism if seed provided
            rng = random.Random(seed) if seed is not None else None
            
            # MAJOR Issue #3: Inject TOURNAMENT_INFO context for N-player strategies
            tournament_info = {
                'weights': weights,
                'payoff_model': payoff_model_config.get('type') if payoff_model_config else 'pairwise_matrix',
                'format': 'n-player',
                'n_players': len(strategies),
                'group_size': group_size,
                'mode': mode,
                'modes': modes if modes is not None else [mode],
                'discount_factor': discount_factor,
                'stochastic_prob': stochastic_prob,
            }
            exec_context = {'TOURNAMENT_INFO': tournament_info}
            
            globals_dict = get_safe_globals(exec_context, rng)
            
            # MAJOR Issue #5: Module-level exec() for strategy definition
            # Note: exec() here defines functions at module scope; actual strategy
            # execution is limited by run_with_limit() in game logic. Static code
            # analysis via is_safe_code() prevents obvious infinite loops.
            exec(code, globals_dict)
            
            # MAJOR Issue #4: Prefer 4-arg functions for N-player strategies
            strategy_func = extract_strategy_function(code, globals_dict, prefer_n_args=4)
            
            if not callable(strategy_func):
                return jsonify({'error': f'Strategy "{name}" does not define a callable function'}), 400
            
            compiled_strategies.append({
                'name': name,
                'code': code,
                'func': strategy_func
            })
        except Exception as e:
            return jsonify({'error': f'Failed to compile strategy "{name}": {str(e)}'}), 400
    
    # Parse payoff model
    try:
        payoff_model = parse_payoff_model(payoff_model_config)
    except Exception as e:
        return jsonify({'error': f'Invalid payoff model configuration: {str(e)}'}), 400
    
    # Check if persistence is requested (admin-only feature)
    persist = data.get('persist', False)
    # Reuse the role determined above. If persist requested but user is not admin,
    # ignore the persist flag (don't error).
    should_persist = bool(persist) and user_is_admin
    
    # Run tournament
    try:
        result = group_tournament(
            strategies=compiled_strategies,
            rounds=rounds,
            group_size=group_size,
            seed=seed,
            payoff_model=payoff_model,
            weights=weights,
            mode=mode,
            modes=modes,
            discount_factor=discount_factor,
            stochastic_prob=stochastic_prob,
        )
        
        # If admin requested persistence, save to Firestore
        if should_persist:
            from firebase_admin import firestore
            from firebase_config import db
            from firestore_utils import to_firestore_safe
            from tournament_package import sha256_text
            import uuid
            from datetime import datetime, timezone
            
            # Generate tournament ID
            tournament_id = str(uuid.uuid4())
            
            # Build seed_info for reproducibility
            seed_info = None
            if seed is not None:
                seed_info = {
                    'tournament_seed': seed,
                    'derived_seeds': {}
                }
                # Add derived seeds if multiple groups were run
                tournament_info = result.get('tournament_info', {})
                n_groups = tournament_info.get('n_groups', 1)
                for i in range(n_groups):
                    seed_info['derived_seeds'][f'group_{i}'] = seed + i * 10000 if seed is not None else None
            
            # Build participants list with code hashes
            participants = []
            for strat in compiled_strategies:
                code = strat['code']
                code_sha256 = sha256_text(code)
                
                participants.append({
                    'name': strat['name'],
                    'code': code,
                    'code_sha256': code_sha256,
                    'user_id': session['user']['uid'],  # Admin who ran it
                    'player_email': session['user'].get('email', ''),
                    'player_name': session['user'].get('displayName', '')
                })
            
            # Build tournament document
            tournament_doc = {
                'name': f"N-Player Tournament {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')}",
                'format': 'n-player',
                'created_at': firestore.SERVER_TIMESTAMP,
                'rounds': rounds,
                'group_size': group_size,
                'seed': seed,
                'seed_info': seed_info,
                'payoff_model': payoff_model_config,
                'weights': weights,
                'participants': participants,
                'results': result.get('leaderboard', []),
                'leaderboard': result.get('leaderboard', []),
                'matches': result.get('matches', []),
                'tournament_info': result.get('tournament_info', {}),
                'winner': result['leaderboard'][0]['name'] if result.get('leaderboard') else '',
                'participant_count': len(compiled_strategies),
                'total_matches': result.get('tournament_info', {}).get('n_groups', 1),
                'run_by': session['user']['uid'],
                'run_by_email': session['user'].get('email', ''),
                'package_inputs_hash': sha256_text(json.dumps({
                    'strategies': [s['name'] for s in compiled_strategies],
                    'rounds': rounds,
                    'group_size': group_size,
                    'seed': seed,
                    'payoff_model': payoff_model_config,
                    'weights': weights,
                    'mode': mode,
                    'modes': modes,
                    'discount_factor': discount_factor,
                    'stochastic_prob': stochastic_prob,
                }, sort_keys=True))
            }
            
            # Save to Firestore
            db.collection('nplayer_tournament_results').document(tournament_id).set(to_firestore_safe(tournament_doc))
            
            # Add tournament_id to response
            result['tournament_id'] = tournament_id
            app.logger.info(f"N-player tournament persisted with ID: {tournament_id}")
        
        return jsonify(result)
    except Exception as e:
        app.logger.error(f"N-player tournament error: {str(e)}")
        return _server_error(e, 'nplayer_tournament')


def parse_payoff_model(config):
    """
    Parse payoff model configuration and return PayoffModel instance.
    
    Args:
        config: Dict with payoff model config or None
    
    Returns:
        PayoffModel instance
    """
    if config is None:
        # Default to pairwise with standard PD matrix
        return PairwiseMatrixPayoff(
            payoff_matrix={'CC': [3, 3], 'CD': [0, 5], 'DC': [5, 0], 'DD': [1, 1]},
            aggregate='sum'
        )
    
    model_type = config.get('type', 'pairwise_matrix')
    
    if model_type == 'public_goods':
        b = config.get('b', 0.4)
        c = config.get('c', 1.0)
        nonlinear = config.get('nonlinear', None)
        # Allow shorthand: nonlinear can be provided as a string (e.g. 'linear'/'power')
        # Normalize to the dict shape expected by PublicGoodsPayoff.
        if isinstance(nonlinear, str):
            nonlinear = {'type': nonlinear}
        # Backward/compat wiring: allow top-level alpha to feed into nonlinear config
        # when using a power benefit function.
        if isinstance(nonlinear, dict):
            if nonlinear.get('type') == 'power' and 'alpha' not in nonlinear and 'alpha' in config:
                nonlinear['alpha'] = config.get('alpha')
        return PublicGoodsPayoff(b=b, c=c, nonlinear=nonlinear)
    
    elif model_type == 'pairwise_matrix':
        payoff_matrix = config.get('payoff_matrix', None)
        if payoff_matrix is None:
            # Use default PD matrix
            payoff_matrix = {'CC': [3, 3], 'CD': [0, 5], 'DC': [5, 0], 'DD': [1, 1]}
        aggregate = config.get('aggregate', 'sum')
        return PairwiseMatrixPayoff(payoff_matrix=payoff_matrix, aggregate=aggregate)

    elif model_type == 'kcoop_tensor':
        u_C = config.get('u_C', None)
        u_D = config.get('u_D', None)
        if u_C is None or u_D is None:
            raise ValueError("kcoop_tensor payoff model requires both 'u_C' and 'u_D' arrays")
        return KCooperatorTensorPayoff(u_C=u_C, u_D=u_D)

    else:
        raise ValueError(f"Unknown payoff model type: {model_type}")


# Admin API Routes
# ... (Admin routes) ...



# Admin API Routes

@app.route('/admin/users', methods=['GET'])
@admin_required
def admin_get_users():
    """Get essential user data for admin management"""
    try:
        from firebase_config import db
        users = []
        users_ref = db.collection('users')
        for doc in users_ref.stream():
            data = doc.to_dict()
            # Only send necessary fields to the admin panel
            users.append({
                'uid': doc.id,
                'email': data.get('email'),
                # Saved from the Google account at sign-in; missing until the first login.
                'display_name': data.get('display_name') or '',
                'role': data.get('role', 'user'),
                'disabled': data.get('disabled', False)
            })
        
        return jsonify({'success': True, 'users': users})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


# Email format used for both signup and admin bulk-add (kept in sync with the signup route).
_ADMIN_EMAIL_PATTERN = re.compile(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$')


def _parse_admin_emails(data):
    """Collect emails from an admin add-user payload.

    Accepts ``emails`` (a list) and/or ``email`` (a single string that may itself be comma/
    newline/whitespace separated — e.g. pasted from a CSV). Returns a de-duplicated, order-preserving
    list (case-insensitive dedupe, original casing kept).
    """
    raw = []
    val = data.get('emails')
    if isinstance(val, list):
        raw.extend(val)
    elif isinstance(val, str):
        raw.append(val)
    if data.get('email'):
        raw.append(data.get('email'))

    tokens = []
    for item in raw:
        if not isinstance(item, str):
            continue
        # Split on commas, semicolons, and any whitespace (newlines from a CSV paste/upload).
        tokens.extend(re.split(r'[\s,;]+', item))

    seen = set()
    out = []
    for tok in tokens:
        email = tok.strip()
        # Require an '@' so CSV header cells ("email") and stray tokens are ignored, not reported
        # as failures. Full format validation happens per-address in the route.
        if not email or '@' not in email:
            continue
        key = email.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(email)
    return out


@app.route('/admin/add-user', methods=['POST'])
@admin_required
def admin_add_user():
    """Add one or many users.

    Backwards compatible with the single-email payload ({email, role}); also accepts a list via
    {emails: [...], role} or a comma/newline-separated string (from a pasted/uploaded CSV). Each
    email is processed independently and a per-email result is returned so one bad address doesn't
    abort the batch.
    """
    try:
        from firebase_admin import auth, firestore
        from firebase_config import db

        data = request.get_json() or {}
        role = data.get('role', 'user')

        if role not in ['user', 'admin']:
            return jsonify({'error': 'Invalid role'}), 400

        emails = _parse_admin_emails(data)
        if not emails:
            return jsonify({'error': 'At least one email is required'}), 400

        MAX_BULK_USERS = 200
        if len(emails) > MAX_BULK_USERS:
            return jsonify({'error': f'Too many emails ({len(emails)}); the maximum per request is {MAX_BULK_USERS}.'}), 400

        created, existed, failed = [], [], []
        for email in emails:
            if not _ADMIN_EMAIL_PATTERN.match(email):
                failed.append({'email': email, 'error': 'Invalid email format'})
                continue

            # Create in Firebase Auth, or look up if the account already exists.
            try:
                user_record = auth.create_user(email=email)
                uid = user_record.uid
                was_new = True
            except Exception as auth_error:
                try:
                    user_record = auth.get_user_by_email(email)
                    uid = user_record.uid
                    was_new = False
                except Exception:
                    failed.append({'email': email, 'error': f'Cannot create or find user: {auth_error}'})
                    continue

            try:
                db.collection('users').document(uid).set({
                    'uid': uid,
                    'email': email,
                    'role': role,
                    'created_at': firestore.SERVER_TIMESTAMP,
                }, merge=True)
            except Exception as db_error:
                failed.append({'email': email, 'error': f'Firestore write failed: {db_error}'})
                continue

            (created if was_new else existed).append(email)

        parts = []
        if created:
            parts.append(f'{len(created)} created')
        if existed:
            parts.append(f'{len(existed)} already existed (role set to {role})')
        if failed:
            parts.append(f'{len(failed)} failed')
        message = '; '.join(parts) if parts else 'No users processed'

        return jsonify({
            'success': len(failed) == 0,
            'message': message,
            'role': role,
            'created': created,
            'existed': existed,
            'failed': failed,
        })

    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/admin/delete-user', methods=['POST'])
@admin_required
def admin_delete_user():
    """Delete a user"""
    try:
        from firebase_admin import auth
        from firebase_config import db
        
        data = request.get_json()
        uid = sanitize_firestore_key(data.get('uid'))
        
        if not uid:
            return jsonify({'error': 'User ID is required'}), 400
        
        # Delete from Firebase Auth
        try:
            auth.delete_user(uid)
        except Exception as auth_error:
            app.logger.warning(f"Could not delete from Auth: {auth_error}")
        
        # Delete from Firestore
        db.collection('users').document(uid).delete()
        
        # Delete user's strategies
        try:
            # Delete practice strategies
            practice_strategies = db.collection('practice_strategies').where('user_id', '==', uid).stream()
            for doc in practice_strategies:
                doc.reference.delete()
            
            # Delete tournament strategy
            db.collection('tournament_strategies').document(uid).delete()
        except Exception as strategy_error:
            app.logger.warning(f"Could not delete strategies: {strategy_error}")
        
        return jsonify({'success': True, 'message': 'User deleted successfully'})
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/admin/api/users/<uid>/suspend', methods=['POST'])
@admin_required
def admin_suspend_user(uid):
    """Suspend a user account (admin only)"""
    from firebase_admin import auth
    from firebase_config import db
    
    # Get actor (admin making the request)
    actor_uid = session['user']['uid']
    actor_email = session['user']['email']
    actor_role = session['user'].get('role', 'admin')
    target_email = ''
    
    try:
        # Prevent self-suspension
        if uid == actor_uid:
            return jsonify({
                'success': False,
                'error': 'Cannot suspend yourself'
            }), 403
        
        # Get target user from Firestore
        user_doc = db.collection('users').document(uid).get()
        if not user_doc.exists:
            return jsonify({
                'success': False,
                'error': 'User not found'
            }), 404
        
        user_data = user_doc.to_dict()
        target_email = user_data.get('email', '')
        target_role = user_data.get('role', 'user')
        
        # Prevent suspending admin accounts
        if target_role == 'admin':
            return jsonify({
                'success': False,
                'error': 'Cannot suspend admin accounts'
            }), 403
        
        # Step 1: Update Firebase Auth - disable user
        try:
            auth.update_user(uid, disabled=True)
        except Exception as firebase_error:
            # Firebase failed - log and return error
            context = get_request_context(request)
            log_audit_event(
                action='user_suspended',
                actor_uid=actor_uid,
                actor_email=actor_email,
                actor_role=actor_role,
                target_uid=uid,
                target_email=target_email,
                remote_ip=context['remote_ip'],
                user_agent=context['user_agent'],
                success=False,
                error=f'Firebase Auth failed: {str(firebase_error)}'
            )
            app.logger.error(f"Error suspending user (Firebase): {str(firebase_error)}")
            return jsonify({'success': False, 'error': str(firebase_error)}), 500
        
        # Step 2: Update Firestore - set disabled flag
        try:
            db.collection('users').document(uid).update({'disabled': True})
        except Exception as firestore_error:
            # Firestore failed - ROLLBACK Firebase Auth
            try:
                auth.update_user(uid, disabled=False)  # Revert to original state
                app.logger.warning(f"Rolled back Firebase Auth after Firestore failure for user {uid}")
            except Exception as rollback_error:
                # Rollback also failed - critical error
                context = get_request_context(request)
                log_audit_event(
                    action='user_suspended',
                    actor_uid=actor_uid,
                    actor_email=actor_email,
                    actor_role=actor_role,
                    target_uid=uid,
                    target_email=target_email,
                    remote_ip=context['remote_ip'],
                    user_agent=context['user_agent'],
                    success=False,
                    error=f'Firestore failed, rollback failed: {str(rollback_error)}'
                )
                app.logger.error(f"CRITICAL: Rollback failed for user {uid}: {str(rollback_error)}")
                return jsonify({'success': False, 'error': 'Critical error during rollback'}), 500
            
            # Rollback successful - log failure
            context = get_request_context(request)
            log_audit_event(
                action='user_suspended',
                actor_uid=actor_uid,
                actor_email=actor_email,
                actor_role=actor_role,
                target_uid=uid,
                target_email=target_email,
                remote_ip=context['remote_ip'],
                user_agent=context['user_agent'],
                success=False,
                error=f'Firestore failed, rolled back: {str(firestore_error)}'
            )
            app.logger.error(f"Error suspending user (Firestore): {str(firestore_error)}")
            return jsonify({'success': False, 'error': str(firestore_error)}), 500
        
        # Both succeeded - log success
        context = get_request_context(request)
        log_audit_event(
            action='user_suspended',
            actor_uid=actor_uid,
            actor_email=actor_email,
            actor_role=actor_role,
            target_uid=uid,
            target_email=target_email,
            remote_ip=context['remote_ip'],
            user_agent=context['user_agent'],
            success=True
        )
        
        app.logger.info(f"Admin {actor_email} suspended user {target_email} (UID: {uid})")
        
        return jsonify({
            'success': True,
            'message': 'User suspended successfully'
        })
        
    except Exception as e:
        # Unexpected error
        context = get_request_context(request)
        log_audit_event(
            action='user_suspended',
            actor_uid=actor_uid,
            actor_email=actor_email,
            actor_role=actor_role,
            target_uid=uid,
            target_email=target_email,
            remote_ip=context['remote_ip'],
            user_agent=context['user_agent'],
            success=False,
            error=str(e)
        )
        app.logger.error(f"Error suspending user: {str(e)}")
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/admin/api/users/<uid>/unsuspend', methods=['POST'])
@admin_required
def admin_unsuspend_user(uid):
    """Unsuspend a user account (admin only)"""
    from firebase_admin import auth
    from firebase_config import db
    
    # Get actor (admin making the request)
    actor_uid = session['user']['uid']
    actor_email = session['user']['email']
    actor_role = session['user'].get('role', 'admin')
    target_email = ''
    
    try:
        # Get target user from Firestore
        user_doc = db.collection('users').document(uid).get()
        if not user_doc.exists:
            return jsonify({
                'success': False,
                'error': 'User not found'
            }), 404
        
        user_data = user_doc.to_dict()
        target_email = user_data.get('email', '')
        
        # Step 1: Update Firebase Auth - enable user
        try:
            auth.update_user(uid, disabled=False)
        except Exception as firebase_error:
            # Firebase failed - log and return error
            context = get_request_context(request)
            log_audit_event(
                action='user_unsuspended',
                actor_uid=actor_uid,
                actor_email=actor_email,
                actor_role=actor_role,
                target_uid=uid,
                target_email=target_email,
                remote_ip=context['remote_ip'],
                user_agent=context['user_agent'],
                success=False,
                error=f'Firebase Auth failed: {str(firebase_error)}'
            )
            app.logger.error(f"Error unsuspending user (Firebase): {str(firebase_error)}")
            return jsonify({'success': False, 'error': str(firebase_error)}), 500
        
        # Step 2: Update Firestore - clear disabled flag
        try:
            db.collection('users').document(uid).update({'disabled': False})
        except Exception as firestore_error:
            # Firestore failed - ROLLBACK Firebase Auth
            try:
                auth.update_user(uid, disabled=True)  # Revert to disabled state
                app.logger.warning(f"Rolled back Firebase Auth after Firestore failure for user {uid}")
            except Exception as rollback_error:
                # Rollback also failed - critical error
                context = get_request_context(request)
                log_audit_event(
                    action='user_unsuspended',
                    actor_uid=actor_uid,
                    actor_email=actor_email,
                    actor_role=actor_role,
                    target_uid=uid,
                    target_email=target_email,
                    remote_ip=context['remote_ip'],
                    user_agent=context['user_agent'],
                    success=False,
                    error=f'Firestore failed, rollback failed: {str(rollback_error)}'
                )
                app.logger.error(f"CRITICAL: Rollback failed for user {uid}: {str(rollback_error)}")
                return jsonify({'success': False, 'error': 'Critical error during rollback'}), 500
            
            # Rollback successful - log failure
            context = get_request_context(request)
            log_audit_event(
                action='user_unsuspended',
                actor_uid=actor_uid,
                actor_email=actor_email,
                actor_role=actor_role,
                target_uid=uid,
                target_email=target_email,
                remote_ip=context['remote_ip'],
                user_agent=context['user_agent'],
                success=False,
                error=f'Firestore failed, rolled back: {str(firestore_error)}'
            )
            app.logger.error(f"Error unsuspending user (Firestore): {str(firestore_error)}")
            return jsonify({'success': False, 'error': str(firestore_error)}), 500
        
        # Both succeeded - log success
        context = get_request_context(request)
        log_audit_event(
            action='user_unsuspended',
            actor_uid=actor_uid,
            actor_email=actor_email,
            actor_role=actor_role,
            target_uid=uid,
            target_email=target_email,
            remote_ip=context['remote_ip'],
            user_agent=context['user_agent'],
            success=True
        )
        
        app.logger.info(f"Admin {actor_email} unsuspended user {target_email} (UID: {uid})")
        
        return jsonify({
            'success': True,
            'message': 'User unsuspended successfully'
        })
        
    except Exception as e:
        # Unexpected error
        context = get_request_context(request)
        log_audit_event(
            action='user_unsuspended',
            actor_uid=actor_uid,
            actor_email=actor_email,
            actor_role=actor_role,
            target_uid=uid,
            target_email=target_email,
            remote_ip=context['remote_ip'],
            user_agent=context['user_agent'],
            success=False,
            error=str(e)
        )
        app.logger.error(f"Error unsuspending user: {str(e)}")
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/admin/api/users/<uid>/revoke-sessions', methods=['POST'])
@admin_required
def admin_revoke_user_sessions(uid):
    """Revoke all active sessions for a user (admin only)"""
    from firebase_admin import auth
    from firebase_config import db
    from google.cloud import firestore
    
    # Get actor (admin making the request)
    actor_uid = session['user']['uid']
    actor_email = session['user']['email']
    actor_role = session['user'].get('role', 'admin')
    target_email = ''
    
    try:
        # Prevent revoking own sessions
        if uid == actor_uid:
            return jsonify({
                'success': False,
                'error': 'Cannot revoke your own sessions'
            }), 403
        
        # Get target user from Firestore
        user_doc = db.collection('users').document(uid).get()
        if not user_doc.exists:
            return jsonify({
                'success': False,
                'error': 'User not found'
            }), 404
        
        user_data = user_doc.to_dict()
        target_email = user_data.get('email', '')
        target_role = user_data.get('role', 'user')
        
        # Prevent revoking admin sessions
        if target_role == 'admin':
            return jsonify({
                'success': False,
                'error': 'Cannot revoke admin sessions'
            }), 403
        
        # Step 1: Update Firestore FIRST (can be rolled back)
        # Store revocation timestamp in Firestore
        try:
            db.collection('users').document(uid).update({
                'sessions_revoked_at': firestore.SERVER_TIMESTAMP
            })
        except Exception as firestore_error:
            # Firestore failed - log and return error
            context = get_request_context(request)
            log_audit_event(
                action='sessions_revoked',
                actor_uid=actor_uid,
                actor_email=actor_email,
                actor_role=actor_role,
                target_uid=uid,
                target_email=target_email,
                remote_ip=context['remote_ip'],
                user_agent=context['user_agent'],
                success=False,
                error=f'Firestore failed: {str(firestore_error)}'
            )
            app.logger.error(f"Error revoking sessions (Firestore): {str(firestore_error)}")
            return jsonify({'success': False, 'error': str(firestore_error)}), 500
        
        # Step 2: Revoke Firebase refresh tokens (irreversible)
        try:
            auth.revoke_refresh_tokens(uid)
        except Exception as firebase_error:
            # Firebase failed - ROLLBACK Firestore by removing timestamp
            try:
                db.collection('users').document(uid).update({
                    'sessions_revoked_at': firestore.DELETE_FIELD
                })
                app.logger.warning(f"Rolled back Firestore after Firebase failure for user {uid}")
            except Exception as rollback_error:
                # Rollback failed - log but continue with error response
                app.logger.error(f"Rollback failed for user {uid}: {str(rollback_error)}")
            
            # Log failure
            context = get_request_context(request)
            log_audit_event(
                action='sessions_revoked',
                actor_uid=actor_uid,
                actor_email=actor_email,
                actor_role=actor_role,
                target_uid=uid,
                target_email=target_email,
                remote_ip=context['remote_ip'],
                user_agent=context['user_agent'],
                success=False,
                error=f'Firebase failed: {str(firebase_error)}'
            )
            app.logger.error(f"Error revoking sessions (Firebase): {str(firebase_error)}")
            return jsonify({'success': False, 'error': str(firebase_error)}), 500
        
        # Both succeeded - log success
        context = get_request_context(request)
        log_audit_event(
            action='sessions_revoked',
            actor_uid=actor_uid,
            actor_email=actor_email,
            actor_role=actor_role,
            target_uid=uid,
            target_email=target_email,
            remote_ip=context['remote_ip'],
            user_agent=context['user_agent'],
            success=True
        )
        
        app.logger.info(f"Admin {actor_email} revoked all sessions for user {target_email} (UID: {uid})")
        
        return jsonify({
            'success': True,
            'message': 'All sessions revoked successfully'
        })
        
    except Exception as e:
        # Unexpected error
        context = get_request_context(request)
        log_audit_event(
            action='sessions_revoked',
            actor_uid=actor_uid,
            actor_email=actor_email,
            actor_role=actor_role,
            target_uid=uid,
            target_email=target_email,
            remote_ip=context['remote_ip'],
            user_agent=context['user_agent'],
            success=False,
            error=str(e)
        )
        app.logger.error(f"Error revoking user sessions: {str(e)}")
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/admin/api/signup-requests', methods=['GET'])
@admin_required
def admin_get_signup_requests():
    """Get pending signup requests (admin only)"""
    try:
        from firebase_config import db
        
        # Query for pending requests, sorted client-side to avoid requiring a composite index
        requests_ref = db.collection('signup_requests')\
            .where('status', '==', 'pending')\
            .limit(100)
        
        requests = []
        for doc in requests_ref.stream():
            data = doc.to_dict()
            data['id'] = doc.id
            # Convert Firestore timestamp to ISO string for JSON serialization
            if 'requested_at' in data and data['requested_at'] is not None:
                requested_at = data['requested_at']
                if hasattr(requested_at, 'isoformat'):
                    data['requested_at'] = requested_at.isoformat()
                elif isinstance(requested_at, (int, float)):
                    data['requested_at'] = requested_at
            requests.append(data)

        # Sort by requested_at descending (newest first)
        requests.sort(key=lambda r: r.get('requested_at', ''), reverse=True)

        return jsonify({'success': True, 'requests': requests})
        
    except Exception as e:
        app.logger.error(f"Error fetching signup requests: {str(e)}")
        return jsonify({'success': False, 'error': str(e)}), 500


def _approve_signup(db, request_id, request_data, approved_by_uid, approved_by_email):
    """Approve a sign-up request: make sure a Firebase user and an approved users/<uid> record exist
    for the address, then mark the request approved. Used by the Approve button and by auto-approve.
    Returns the uid. An account that already exists keeps its role and its disabled flag, so
    asking for access can never demote an admin or switch a disabled account back on."""
    from firebase_admin import auth, firestore
    email = request_data.get('email')
    display_name = request_data.get('display_name')
    if not email:
        raise ValueError('Request has no email')

    try:
        uid = auth.get_user_by_email(email).uid
        app.logger.info(f"Firebase Auth user already exists for {email}, using UID: {uid}")
    except Exception:
        try:
            uid = auth.create_user(email=email).uid
            app.logger.info(f"Created Firebase Auth user for {email}, UID: {uid}")
        except Exception as auth_error:
            raise RuntimeError(f'Failed to create Firebase Auth user: {auth_error}')

    if db.collection('users').document(uid).get().exists:
        user_data = {'uid': uid, 'email': email}
    else:
        user_data = {
            'uid': uid,
            'email': email,
            'role': 'user',
            'approved_at': firestore.SERVER_TIMESTAMP,
            'approved_by_uid': approved_by_uid,
            'approved_by_email': approved_by_email,
            'created_at': firestore.SERVER_TIMESTAMP,
        }
        if display_name:
            user_data['display_name'] = display_name
    db.collection('users').document(uid).set(user_data, merge=True)

    db.collection('signup_requests').document(request_id).update({
        'status': 'approved',
        'approved_at': firestore.SERVER_TIMESTAMP,
        'approved_by_uid': approved_by_uid,
        'approved_by_email': approved_by_email,
        'linked_uid': uid,
    })
    return uid


def _auto_approve_enabled():
    """True while the admin's auto-approve latch is on. Off by default, and off if unreadable."""
    from firebase_config import db
    if db is None:
        return False
    try:
        snap = db.collection('site_settings').document('signup_auto_approve').get()
        return bool((snap.to_dict() or {}).get('enabled', False)) if snap.exists else False
    except Exception as e:
        app.logger.error(f"Could not read the auto-approve switch: {e}")
        return False


@app.route('/admin/api/signup-auto-approve', methods=['GET', 'POST'])
@admin_required
@limiter.limit("30 per minute", methods=['POST'])
def admin_signup_auto_approve():
    """GET: is auto-approve on. POST {enabled: bool}: switch it on or off."""
    from firebase_admin import firestore
    from firebase_config import db
    if request.method == 'GET':
        return jsonify({'enabled': _auto_approve_enabled()})
    if db is None:
        return jsonify({'error': 'Storage unavailable.'}), 503
    data = request.get_json(silent=True) or {}
    if not isinstance(data.get('enabled'), bool):
        return jsonify({'error': 'enabled must be true or false'}), 400
    user = session.get('user') or {}
    db.collection('site_settings').document('signup_auto_approve').set({
        'enabled': data['enabled'],
        'updated_at': firestore.SERVER_TIMESTAMP,
        'updated_by': user.get('email'),
    })
    context = get_request_context(request)
    log_audit_event(action=f"admin_signup_auto_approve_{'on' if data['enabled'] else 'off'}",
                    actor_uid=user.get('uid'), actor_email=user.get('email'), actor_role='admin',
                    remote_ip=context['remote_ip'], user_agent=context['user_agent'], success=True)
    return jsonify({'success': True, 'enabled': data['enabled']})


@app.route('/admin/api/signup-requests/<request_id>/approve', methods=['POST'])
@admin_required
def admin_approve_signup_request(request_id):
    """Approve a signup request and create the user (admin only)"""
    try:
        from firebase_admin import auth, firestore
        from firebase_config import db
        
        request_id = sanitize_firestore_key(request_id)
        if not request_id:
            return jsonify({'success': False, 'error': 'Invalid request ID'}), 400
        
        # Get the signup request
        request_doc = db.collection('signup_requests').document(request_id).get()
        
        if not request_doc.exists:
            return jsonify({'success': False, 'error': 'Signup request not found'}), 404
        
        request_data = request_doc.to_dict()
        
        # Check if request is pending
        if request_data.get('status') != 'pending':
            return jsonify({
                'success': False, 
                'error': f'Request is not pending (current status: {request_data.get("status")})'
            }), 400
        
        email = request_data.get('email')
        display_name = request_data.get('display_name')
        
        if not email:
            return jsonify({'success': False, 'error': 'Request has no email'}), 400
        
        uid = _approve_signup(db, request_id, request_data,
                              session['user']['uid'], session['user']['email'])
        
        app.logger.info(f"Approved signup request {request_id} for {email} (UID: {uid})")
        
        # Audit log: Signup request approved
        context = get_request_context(request)
        log_audit_event(
            action='signup_request_approved',
            actor_uid=session['user']['uid'],
            actor_email=session['user']['email'],
            actor_role=session['user'].get('role', 'admin'),
            target_uid=uid,
            target_email=email,
            remote_ip=context['remote_ip'],
            user_agent=context['user_agent'],
            success=True,
            metadata={'request_id': request_id, 'display_name': display_name}
        )
        
        return jsonify({
            'success': True,
            'message': f'User {email} approved and added successfully',
            'uid': uid
        })
        
    except Exception as e:
        app.logger.error(f"Error approving signup request: {str(e)}")
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/admin/api/signup-requests/<request_id>/reject', methods=['POST'])
@admin_required
def admin_reject_signup_request(request_id):
    """Reject a signup request (admin only)"""
    try:
        from firebase_admin import firestore
        from firebase_config import db
        
        request_id = sanitize_firestore_key(request_id)
        if not request_id:
            return jsonify({'success': False, 'error': 'Invalid request ID'}), 400
        
        # Get the signup request
        request_doc = db.collection('signup_requests').document(request_id).get()
        
        if not request_doc.exists:
            return jsonify({'success': False, 'error': 'Signup request not found'}), 404
        
        request_data = request_doc.to_dict()
        
        # Check if request is pending
        if request_data.get('status') != 'pending':
            return jsonify({
                'success': False, 
                'error': f'Request is not pending (current status: {request_data.get("status")})'
            }), 400
        
        # Get optional rejection reason
        data = request.get_json() or {}
        reason = data.get('reason', '').strip()
        
        # Update signup request status
        update_data = {
            'status': 'rejected',
            'rejected_at': firestore.SERVER_TIMESTAMP,
            'rejected_by_uid': session['user']['uid'],
            'rejected_by_email': session['user']['email']
        }
        
        if reason:
            update_data['rejection_reason'] = reason
        
        db.collection('signup_requests').document(request_id).update(update_data)
        
        email = request_data.get('email', 'Unknown')
        app.logger.info(f"Rejected signup request {request_id} for {email}")
        
        # Audit log: Signup request rejected
        context = get_request_context(request)
        log_audit_event(
            action='signup_request_rejected',
            actor_uid=session['user']['uid'],
            actor_email=session['user']['email'],
            actor_role=session['user'].get('role', 'admin'),
            target_uid=None,
            target_email=email,
            remote_ip=context['remote_ip'],
            user_agent=context['user_agent'],
            success=True,
            metadata={'request_id': request_id, 'rejection_reason': reason if reason else None}
        )
        
        return jsonify({
            'success': True,
            'message': f'Signup request for {email} rejected'
        })
        
    except Exception as e:
        app.logger.error(f"Error rejecting signup request: {str(e)}")
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/admin/user-strategies/<uid>', methods=['GET'])
@admin_required
def admin_get_user_strategies(uid):
    """Get all strategies for a specific user"""
    try:
        uid = sanitize_firestore_key(uid)
        from firebase_config import db
        
        # Get practice strategies
        practice_strategies = []
        practice_ref = db.collection('practice_strategies').where('user_id', '==', uid)
        for doc in practice_ref.stream():
            strategy_data = doc.to_dict()
            strategy_data['id'] = doc.id
            practice_strategies.append(strategy_data)
        
        # Get tournament strategy
        tournament_strategy = None
        tournament_doc = db.collection('tournament_strategies').document(uid).get()
        if tournament_doc.exists:
            tournament_strategy = tournament_doc.to_dict()
        
        return jsonify({
            'success': True,
            'practice_strategies': practice_strategies,
            'tournament_strategy': tournament_strategy
        })
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/admin/practice-strategies', methods=['GET'])
@admin_required
def admin_get_practice_strategies():
    """Get all practice strategies"""
    try:
        from firebase_admin import firestore
        from firebase_config import db
        
        strategies = []
        strategies_ref = db.collection('practice_strategies')
        
        # Get all practice strategies, ordered by creation time
        docs = strategies_ref.order_by('created_at', direction=firestore.Query.DESCENDING).stream()
        
        for doc in docs:
            strategy_data = doc.to_dict()
            strategy_data['id'] = doc.id
            strategies.append(strategy_data)
        
        return jsonify({'success': True, 'strategies': strategies})
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500


def _csv_safe(value):
    """A CSV cell that can't run as a formula when opened in Excel or Sheets (a name such as
    '=HYPERLINK(...)' would otherwise be evaluated)."""
    text = '' if value is None else str(value)
    return "'" + text if text[:1] in ('=', '+', '-', '@', '\t', '\r') else text


def _when(ts):
    """Firestore timestamp (or anything date-like) as ISO text, '' when missing."""
    if ts is None:
        return ''
    return ts.isoformat() if hasattr(ts, 'isoformat') else str(ts)


@app.route('/admin/api/strategies/export', methods=['GET'])
@admin_required
@limiter.limit("5 per minute")
def admin_export_all_strategies():
    """Download every strategy for safekeeping: a ZIP with one .py file per strategy, in
    players/, bots/ and practice/, plus strategies.csv listing who submitted what and when."""
    import csv
    import io
    import zipfile
    from datetime import datetime, timezone
    from flask import Response
    from firebase_config import db
    if db is None:
        return jsonify({'error': 'Storage unavailable.'}), 503
    try:
        rows = []
        for doc in db.collection('tournament_strategies').stream():
            d = doc.to_dict() or {}
            rows.append(('bots' if d.get('type') == 'bot' else 'players', doc.id, d))
        for doc in db.collection('practice_strategies').stream():
            rows.append(('practice', doc.id, doc.to_dict() or {}))
    except Exception as e:
        app.logger.error(f"Strategy export failed: {e}")
        return jsonify({'error': f'Could not read the strategies: {e}'}), 500

    archive, listing = io.BytesIO(), io.StringIO()
    writer = csv.writer(listing)
    writer.writerow(['folder', 'file', 'name', 'author', 'email', 'id', 'submitted', 'updated'])
    used = set()
    with zipfile.ZipFile(archive, 'w', zipfile.ZIP_DEFLATED) as zf:
        for folder, doc_id, d in sorted(rows, key=lambda r: (r[0], str(r[2].get('name') or '').lower())):
            name = ' '.join(str(d.get('name') or 'strategy').split())
            stem = re.sub(r'[^A-Za-z0-9_-]+', '_', name).strip('_') or 'strategy'
            path, n = f'{folder}/{stem}.py', 2
            while path in used:
                path, n = f'{folder}/{stem}_{n}.py', n + 1
            used.add(path)
            author = ' '.join(str(d.get('user_display_name') or '').split())
            submitted, updated = _when(d.get('created_at')), _when(d.get('updated_at'))
            header = (f"# Strategy: {name}\n# Author: {author or 'unknown'}\n"
                      f"# Submitted: {submitted or 'unknown'}\n# Id: {doc_id}\n\n")
            zf.writestr(path, header + str(d.get('code') or '') + '\n')
            writer.writerow([_csv_safe(v) for v in (folder, path, name, author, d.get('user_email'),
                                                     doc_id, submitted, updated)])
        zf.writestr('strategies.csv', listing.getvalue())

    user = session.get('user') or {}
    context = get_request_context(request)
    log_audit_event(action='admin_export_strategies', actor_uid=user.get('uid'),
                    actor_email=user.get('email'), actor_role='admin',
                    remote_ip=context['remote_ip'], user_agent=context['user_agent'],
                    success=True, metadata={'count': len(rows)})
    stamp = datetime.now(timezone.utc).strftime('%Y-%m-%d')
    return Response(archive.getvalue(), mimetype='application/zip', headers={
        'Content-Disposition': f'attachment; filename="ipd-strategies-{stamp}.zip"'})


@app.route('/admin/tournament-strategies', methods=['GET'])
@admin_required
def admin_get_tournament_strategies():
    """Get all tournament strategies"""
    try:
        from firebase_admin import firestore
        from firebase_config import db
        
        strategies = []
        strategies_ref = db.collection('tournament_strategies')
        
        # Get all tournament strategies
        docs = strategies_ref.stream()
        
        for doc in docs:
            strategy_data = doc.to_dict()
            strategy_data['user_id'] = doc.id  # Document ID is the user ID
            strategies.append(strategy_data)
        
        return jsonify({'success': True, 'strategies': strategies})
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/admin/practice-strategy/<strategy_id>', methods=['GET'])
@admin_required
def admin_get_practice_strategy(strategy_id):
    """Get a specific practice strategy"""
    try:
        strategy_id = sanitize_firestore_key(strategy_id)
        from firebase_config import db
        
        doc = db.collection('practice_strategies').document(strategy_id).get()
        
        if not doc.exists:
            return jsonify({'error': 'Strategy not found'}), 404
        
        strategy_data = doc.to_dict()
        return jsonify({'success': True, 'strategy': strategy_data})
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/admin/tournament-strategy/<user_id>', methods=['GET'])
@admin_required
def admin_get_tournament_strategy(user_id):
    """Get a specific tournament strategy"""
    try:
        user_id = sanitize_firestore_key(user_id)
        from firebase_config import db
        
        doc = db.collection('tournament_strategies').document(user_id).get()
        
        if not doc.exists:
            return jsonify({'error': 'Strategy not found'}), 404
        
        strategy_data = doc.to_dict()
        return jsonify({'success': True, 'strategy': strategy_data})
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/admin/update-practice-strategy', methods=['POST'])
@admin_required
def admin_update_practice_strategy():
    """Update a practice strategy"""
    try:
        from firebase_admin import firestore
        from firebase_config import db
        
        data = request.get_json()
        strategy_id = sanitize_firestore_key(data.get('strategy_id'))
        name = data.get('name')
        code = data.get('code')
        
        if not all([strategy_id, name, code]):
            return jsonify({'error': 'Strategy ID, name, and code are required'}), 400
        
        # Validate strategy name to prevent XSS
        is_valid, error_message = validate_name(name, field_type="strategy name")
        if not is_valid:
            return jsonify({'error': error_message}), 400

        # Screen the edited code (defense in depth).
        safe, screen_error = is_safe_code(code)
        if not safe:
            return jsonify({'error': f'Strategy rejected by code screening: {screen_error}'}), 400

        # Update the strategy
        strategy_ref = db.collection('practice_strategies').document(strategy_id)
        strategy_ref.update({
            'name': name,
            'code': code,
            'updated_at': firestore.SERVER_TIMESTAMP
        })

        return jsonify({'success': True, 'message': 'Strategy updated successfully'})

    except Exception as e:
        app.logger.error(f"admin_update_practice_strategy error: {e}")
        return jsonify({'error': 'Failed to update strategy.'}), 500


@app.route('/admin/update-tournament-strategy', methods=['POST'])
@admin_required
def admin_update_tournament_strategy():
    """Update a tournament strategy"""
    try:
        from firebase_admin import firestore
        from firebase_config import db
        
        data = request.get_json()
        strategy_id = sanitize_firestore_key(data.get('strategy_id'))  # This is actually the user_id
        name = data.get('name')
        code = data.get('code')
        
        if not all([strategy_id, name, code]):
            return jsonify({'error': 'Strategy ID, name, and code are required'}), 400
        
        # Validate strategy name to prevent XSS
        is_valid, error_message = validate_name(name, field_type="strategy name")
        if not is_valid:
            return jsonify({'error': error_message}), 400

        # Screen the edited code (defense in depth).
        safe, screen_error = is_safe_code(code)
        if not safe:
            return jsonify({'error': f'Strategy rejected by code screening: {screen_error}'}), 400

        # Update the strategy
        strategy_ref = db.collection('tournament_strategies').document(strategy_id)
        strategy_ref.update({
            'name': name,
            'code': code,
            'updated_at': firestore.SERVER_TIMESTAMP
        })

        return jsonify({'success': True, 'message': 'Strategy updated successfully'})

    except Exception as e:
        app.logger.error(f"admin_update_tournament_strategy error: {e}")
        return jsonify({'error': 'Failed to update strategy.'}), 500


@app.route('/admin/delete-practice-strategy', methods=['POST'])
@admin_required
def admin_delete_practice_strategy():
    """Delete a practice strategy"""
    try:
        from firebase_config import db
        
        data = request.get_json()
        strategy_id = sanitize_firestore_key(data.get('strategy_id'))
        
        if not strategy_id:
            return jsonify({'error': 'Strategy ID is required'}), 400
        
        # Delete the strategy
        db.collection('practice_strategies').document(strategy_id).delete()
        
        return jsonify({'success': True, 'message': 'Strategy deleted successfully'})
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/admin/delete-tournament-strategy', methods=['POST'])
@admin_required
def admin_delete_tournament_strategy():
    """Delete a tournament strategy"""
    try:
        from firebase_config import db
        
        data = request.get_json()
        strategy_id = sanitize_firestore_key(data.get('strategy_id'))  # This is actually the user_id
        
        if not strategy_id:
            return jsonify({'error': 'Strategy ID is required'}), 400
        
        # Delete the strategy
        db.collection('tournament_strategies').document(strategy_id).delete()
        
        return jsonify({'success': True, 'message': 'Strategy deleted successfully'})
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/admin/reset-tournament', methods=['POST'])
@admin_required
def admin_reset_tournament():
    """Reset tournament by deleting all tournament strategies"""
    try:
        from firebase_config import db
        
        deleted_count = 0
        
        # Get all tournament strategies
        tournament_strategies = db.collection('tournament_strategies').stream()
        
        # Delete each tournament strategy
        for doc in tournament_strategies:
            doc.reference.delete()
            deleted_count += 1
        
        return jsonify({
            'success': True, 
            'message': f'Tournament reset successfully. {deleted_count} strategies deleted.',
            'deleted_count': deleted_count
        })
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/admin/add-bot-strategy', methods=['POST'])
@admin_required
def admin_add_bot_strategy():
    """Add an artificial bot strategy to the tournament"""
    try:
        import hashlib
        from firebase_admin import firestore
        from firebase_config import db

        data = request.get_json()
        name = data.get('name')
        code = data.get('code')

        if not name or not code:
            return jsonify({'error': 'Name and code are required'}), 400

        # Validate bot name to prevent XSS
        is_valid, error_message = validate_name(name, field_type="bot name")
        if not is_valid:
            return jsonify({'error': error_message}), 400

        # Screen the bot code with the same AST gate used for submissions (defense in depth).
        safe, screen_error = is_safe_code(code)
        if not safe:
            return jsonify({'error': f'Bot rejected by code screening: {screen_error}'}), 400

        # Dedupe by code: deterministic id so the same bot code is never duplicated.
        bot_id = "bot_" + hashlib.sha256(code.encode('utf-8')).hexdigest()[:16]
        bot_ref = db.collection('tournament_strategies').document(bot_id)
        fields = {
            'name': name,
            'code': code,
            'user_id': bot_id,
            'user_email': 'bot@system.local',
            'user_display_name': f"[BOT] {name}",
            'updated_at': firestore.SERVER_TIMESTAMP,
            'type': 'bot',
        }
        if not bot_ref.get().exists:
            fields['created_at'] = firestore.SERVER_TIMESTAMP
        bot_ref.set(fields, merge=True)

        return jsonify({'success': True, 'message': f'Bot "{name}" added successfully'})

    except Exception as e:
        app.logger.error(f"admin_add_bot_strategy error: {e}")
        return jsonify({'error': 'Failed to add bot.'}), 500


# ---------------------------------------------------------------------------
# Asynchronous tournament jobs
#
# A full tournament (200 rounds, many participants) can run for minutes --
# far longer than PythonAnywhere's ~5 min
# web-request limit. Running it inside the request handler caused the request
# to be killed and replaced with an HTML error page, which the frontend then
# failed to parse as JSON ("Unexpected token '<'"), leaving the progress bar
# stuck. Instead we validate input synchronously, enqueue a job, run the heavy
# compute on a daemon worker thread, and let the UI poll
# /admin/tournament-job/<id> for status.
# ---------------------------------------------------------------------------

# Jobs left 'queued'/'running' with no heartbeat past this many seconds are
# treated as dead (worker recycled) and marked failed by the scheduler poll.
TOURNAMENT_JOB_TIMEOUT_SECONDS = int(os.getenv('TOURNAMENT_JOB_TIMEOUT_SECONDS', '1800'))


def _create_tournament_job(job_type, name, created_by):
    """Create a queued tournament job document and return its id."""
    from firebase_admin import firestore
    from firebase_config import db
    job_id = str(uuid.uuid4())
    db.collection('tournament_jobs').document(job_id).set({
        'type': job_type,
        'name': name,
        'status': 'queued',
        'tournament_id': None,
        'winner': None,
        'error': None,
        'created_by': created_by,
        'created_at': firestore.SERVER_TIMESTAMP,
        'updated_at': firestore.SERVER_TIMESTAMP,
    })
    return job_id


def _update_tournament_job(job_id, **fields):
    """Patch a tournament job document, refreshing its heartbeat timestamp."""
    from firebase_admin import firestore
    from firebase_config import db
    fields['updated_at'] = firestore.SERVER_TIMESTAMP
    try:
        db.collection('tournament_jobs').document(job_id).update(fields)
    except Exception as e:
        app.logger.error(f"Failed to update tournament job {job_id}: {e}")


def _active_tournament_job_exists():
    """True if a tournament job is currently queued or running.

    Free-tier PythonAnywhere has a single worker and a tight CPU budget, so we
    only allow one tournament at a time. A query failure is treated as
    'no active job' so a transient error never blocks running a tournament.
    """
    from firebase_config import db
    try:
        for status in ('queued', 'running'):
            for _ in db.collection('tournament_jobs').where('status', '==', status).limit(1).stream():
                return True
    except Exception as e:
        app.logger.error(f"Tournament job concurrency check failed: {e}")
    return False


def _run_tournament_job(job_id, job_type, config):
    """Daemon-thread worker: run the heavy tournament compute and record status."""
    try:
        _update_tournament_job(job_id, status='running')
        if job_type == 'nplayer':
            result = _run_nplayer_tournament_core(config)
        else:
            result = _run_2player_tournament_core(config)
        _update_tournament_job(
            job_id, status='completed',
            tournament_id=result['tournament_id'], winner=result['winner'],
        )
        app.logger.info(f"Tournament job {job_id} ({job_type}) completed -> {result['tournament_id']}")
    except Exception as e:
        # Log through the logger (raiseExceptions=False) rather than writing the
        # traceback straight to stderr, which can itself raise OSError if the worker's
        # stdout/stderr pipe was closed during a free-tier worker recycle.
        app.logger.exception(f"Tournament job {job_id} ({job_type}) failed: {e}")
        _update_tournament_job(job_id, status='failed', error=str(e))


def _start_tournament_job(job_type, name, created_by, config):
    """Create a job and dispatch it to a background daemon thread. Returns job id."""
    job_id = _create_tournament_job(job_type, name, created_by)
    thread = threading.Thread(
        target=_run_tournament_job,
        args=(job_id, job_type, config),
        daemon=True,
        name=f'tournament-job-{job_id}',
    )
    thread.start()
    return job_id


def _run_core_simulation(strategies, *, num_cores, scheduler, core_assignment_mode,
                         core_sim_seed):
    """Run the OS simulation on exactly the supplied strategies, returning result/config blocks.

    No screening / top-K selection: the user's submitted strategies *are* the pool.
    Homogeneous benchmarks each strategy on all N cores; heterogeneous enumerates every
    `combinations(strategies, num_cores)` mixture (each strategy at most once) and ranks by
    throughput.
    """
    from core_simulation import run_full_simulation, run_heterogeneous_simulation

    core_simulation_results = None
    core_simulation_heterogeneous = None
    pool = [{'name': s['name'], 'code': s['code']} for s in strategies]
    try:
        if core_assignment_mode == 'heterogeneous':
            core_simulation_heterogeneous = run_heterogeneous_simulation(
                pool, num_cores=num_cores, seed=core_sim_seed, scheduler=scheduler,
                max_combinations=MAX_COMBINATIONS)
        else:
            core_simulation_results = run_full_simulation(
                pool, num_cores=num_cores, seed=core_sim_seed, scheduler=scheduler)
    except Exception as sim_error:
        app.logger.error(f"Core Simulation Error: {sim_error}")
        core_simulation_results = {'error': str(sim_error)}

    # Bounded per-core traces for the Gantt visual: one timeline per (layout × workload) so the
    # results-page "Workload dataset" dropdown can switch the timeline between datasets (not just
    # Mixed). Each layout = a submitted strategy (homogeneous) or a ranked mixture (heterogeneous).
    # Capped on layouts and tick length to keep the persisted document small.
    from core_simulation import WORKLOAD_PROFILES
    TRACE_LAYOUT_CAP = 6          # layouts traced (× 4 workloads each)
    TRACE_MAX_TICKS = 160         # per-trace tick cap (4× traces, so a touch shorter)
    traces = []
    try:
        from core_simulation import build_core_trace, extract_strategy_func
        code_by_name = {s['name']: s['code'] for s in pool}

        def _layout_traces(layout, label):
            """One trace per workload profile for a given core layout."""
            named_funcs = [(n, extract_strategy_func(code_by_name.get(n, ''), seed=core_sim_seed))
                           for n in layout]
            if not named_funcs or not all(f for _, f in named_funcs):
                return []
            out = []
            for wl in WORKLOAD_PROFILES:
                tr = build_core_trace(named_funcs, num_cores=num_cores, seed=core_sim_seed,
                                      scheduler=scheduler, workload=wl, max_ticks=TRACE_MAX_TICKS)
                if tr is not None:
                    tr['label'] = label          # which strategy / mixture
                    tr['workload'] = wl           # which dataset (drives the dropdown)
                    out.append(tr)
            return out

        if core_assignment_mode == 'heterogeneous' and core_simulation_heterogeneous \
                and core_simulation_heterogeneous.get('results'):
            for combo in core_simulation_heterogeneous['results'][:TRACE_LAYOUT_CAP]:
                layout = [d['strategy_name'] for d in combo['assignment_details']]
                traces.extend(_layout_traces(layout, ' + '.join(layout)))
        else:
            for s in pool[:TRACE_LAYOUT_CAP]:
                traces.extend(_layout_traces([s['name']] * num_cores, s['name']))
    except Exception as trace_error:
        app.logger.error(f"Core trace error: {trace_error}")

    core_simulation_config = {
        'simulate_cores': True,
        'num_cores': num_cores,
        'scheduler': scheduler,
        'core_assignment_mode': core_assignment_mode,
        'selected_strategies': [s['name'] for s in pool],
    }
    if traces:
        core_simulation_config['traces'] = traces
        core_simulation_config['trace'] = traces[0]  # back-compat single-trace field

    return {
        'core_simulation_results': core_simulation_results,
        'core_simulation_heterogeneous': core_simulation_heterogeneous,
        'core_simulation_config': core_simulation_config,
    }


def run_standalone_core_simulation(strategies, *, num_cores, scheduler,
                                   core_assignment_mode, seed):
    """Run the OS core simulation on its own (no tournament needed).

    Runs on exactly the supplied strategies — no screening, no top-K. Returns the three
    `core_simulation_*` blocks (the shape the results renderer expects).
    """
    return _run_core_simulation(
        strategies, num_cores=num_cores, scheduler=scheduler,
        core_assignment_mode=core_assignment_mode, core_sim_seed=seed)


@app.route('/os-simulation', methods=['POST'])
@login_required
@limiter.limit("10 per minute")
def os_simulation():
    """Standalone OS core simulation: select strategies + cores/scheduler/top-K and run.

    Independent of the tournament flows. Returns core_simulation_results,
    core_simulation_heterogeneous and core_simulation_config.
    """
    data = request.json or {}

    # Practice is capped the same for everyone (admins included) to keep runs cheap.
    strategy_cap = MAX_PRACTICE_STRATEGIES

    strategies = data.get('strategies', [])
    if not isinstance(strategies, list):
        return jsonify({'error': 'Strategies must be a list'}), 400
    if len(strategies) < 2:
        return jsonify({'error': 'At least 2 strategies required for OS simulation'}), 400
    if len(strategies) > strategy_cap:
        return jsonify({'error': f'Practice mode limited to {strategy_cap} strategies.'}), 400

    # Validate names + code safety; normalise to {name, code}.
    clean = []
    for strategy in strategies:
        name = strategy.get('name', '') if isinstance(strategy, dict) else ''
        code = strategy.get('code', '') if isinstance(strategy, dict) else ''
        is_valid, error_message = validate_name(name, field_type="strategy name")
        if not is_valid:
            return jsonify({'error': f'Invalid strategy name: {error_message}'}), 400
        safe, err = is_safe_code(code)
        if not safe:
            return jsonify({'error': f'Strategy "{name}" failed safety check: {err}'}), 400
        clean.append({'name': name, 'code': code})

    # Core-sim parameters.
    try:
        num_cores = int(data.get('num_cores', 2))
    except (TypeError, ValueError):
        return jsonify({'error': 'num_cores must be an integer'}), 400
    if not (2 <= num_cores <= 8):
        return jsonify({'error': 'num_cores must be between 2 and 8'}), 400

    scheduler = data.get('scheduler', 'round_robin')
    if scheduler not in VALID_SCHEDULERS:
        return jsonify({'error': f"scheduler must be one of {list(VALID_SCHEDULERS)}"}), 400

    core_assignment_mode = data.get('core_assignment_mode', 'homogeneous')
    if core_assignment_mode not in VALID_ASSIGNMENT_MODES:
        return jsonify({'error': f"core_assignment_mode must be one of {list(VALID_ASSIGNMENT_MODES)}"}), 400
    if core_assignment_mode == 'heterogeneous':
        het_error = _heterogeneous_combination_error(num_cores, len(clean))
        if het_error:
            return jsonify({'error': het_error}), 400

    raw_seed = data.get('seed', None)
    try:
        seed = int(raw_seed) if raw_seed not in (None, '') else None
    except (TypeError, ValueError):
        return jsonify({'error': 'seed must be an integer'}), 400

    try:
        result = run_standalone_core_simulation(
            clean, num_cores=num_cores, scheduler=scheduler,
            core_assignment_mode=core_assignment_mode, seed=seed)
        return jsonify(result)
    except Exception as e:
        app.logger.error(f"Standalone OS simulation error: {e}")
        return _server_error(e, 'os_simulation')


@app.route('/admin/run-os-simulation', methods=['POST'])
@limiter.limit("10 per minute")
@admin_required
def admin_run_os_simulation():
    """Admin standalone OS simulation: resolve selected participants, run the core sim and
    (optionally) persist the result so it appears on the Results page OS Simulation tab.
    """
    from firebase_admin import firestore
    from firebase_config import db

    data = request.get_json() or {}
    name = (data.get('name') or '').strip()
    is_valid, error_message = validate_name(name, field_type="simulation name")
    if not is_valid:
        return jsonify({'error': error_message}), 400

    selected_ids = data.get('selected_ids', [])
    if not isinstance(selected_ids, list) or len(selected_ids) < 2:
        return jsonify({'error': 'Select at least 2 participants'}), 400

    # Core-sim parameters (same bounds as the public /os-simulation route).
    try:
        num_cores = int(data.get('num_cores', 2))
    except (TypeError, ValueError):
        return jsonify({'error': 'num_cores must be an integer'}), 400
    if not (2 <= num_cores <= 8):
        return jsonify({'error': 'num_cores must be between 2 and 8'}), 400

    scheduler = data.get('scheduler', 'round_robin')
    if scheduler not in VALID_SCHEDULERS:
        return jsonify({'error': f"scheduler must be one of {list(VALID_SCHEDULERS)}"}), 400
    core_assignment_mode = data.get('core_assignment_mode', 'homogeneous')
    if core_assignment_mode not in VALID_ASSIGNMENT_MODES:
        return jsonify({'error': f"core_assignment_mode must be one of {list(VALID_ASSIGNMENT_MODES)}"}), 400

    raw_seed = data.get('seed', None)
    try:
        seed = int(raw_seed) if raw_seed not in (None, '') else None
    except (TypeError, ValueError):
        return jsonify({'error': 'seed must be an integer'}), 400

    # Resolve selected participants to {name, code} (mirrors admin_run_tournament).
    try:
        strategies = []
        for doc in db.collection('tournament_strategies').stream():
            if selected_ids and doc.id not in selected_ids:
                continue
            sd = doc.to_dict()
            strategies.append({'name': sd.get('name', 'Unnamed'), 'code': sd.get('code', 'return "C"')})
    except Exception as e:
        app.logger.error(f"OS simulation participant load error: {e}")
        return jsonify({'error': 'Failed to load participants'}), 500

    if len(strategies) < 2:
        return jsonify({'error': 'At least 2 valid participants are required'}), 400

    if core_assignment_mode == 'heterogeneous':
        het_error = _heterogeneous_combination_error(num_cores, len(strategies))
        if het_error:
            return jsonify({'error': het_error}), 400

    try:
        result = run_standalone_core_simulation(
            strategies, num_cores=num_cores, scheduler=scheduler,
            core_assignment_mode=core_assignment_mode, seed=seed)
    except Exception as e:
        app.logger.error(f"Admin OS simulation error: {e}")
        return jsonify({'error': str(e)}), 500

    # Persist so it shows up on the Results page (admin-initiated runs only).
    if data.get('save'):
        try:
            from firestore_utils import encode_core_sim_traces, to_firestore_safe
            sim_id = str(uuid.uuid4())
            sim_doc = {
                'name': name,
                'format': 'os-simulation',
                'created_at': firestore.SERVER_TIMESTAMP,
                'num_cores': num_cores,
                'scheduler': scheduler,
                'core_assignment_mode': core_assignment_mode,
                'seed': seed,
                'participants': [s['name'] for s in strategies],
                'core_simulation_results': result.get('core_simulation_results'),
                'core_simulation_heterogeneous': result.get('core_simulation_heterogeneous'),
                # Encode trace ticks (list-of-lists) into a Firestore-safe shape — Firestore
                # rejects arrays-of-arrays, which previously made this write fail silently.
                'core_simulation_config': encode_core_sim_traces(result.get('core_simulation_config')),
                'run_by': session.get('user', {}).get('uid'),
                'run_by_email': session.get('user', {}).get('email', ''),
            }
            db.collection('os_simulation_results').document(sim_id).set(to_firestore_safe(sim_doc))
            result['saved_id'] = sim_id
            app.logger.info(f"OS simulation persisted with ID: {sim_id}")
        except Exception as e:
            app.logger.error(f"OS simulation persist error: {e}")
            # Still return the computed result, but tell the client the save failed.
            result['save_error'] = str(e)

    return jsonify(result)


@app.route('/admin/schedule-os-simulation', methods=['POST'])
@admin_required
def admin_schedule_os_simulation():
    """Schedule a standalone OS simulation (run-now / reveal-later, admin only)."""
    try:
        from firebase_admin import firestore
        from firebase_config import db

        data = request.get_json(silent=True) or {}
        name = (data.get('name') or '').strip()
        is_valid, error_message = validate_name(name, field_type='simulation name')
        if not is_valid:
            return jsonify({'success': False, 'error': error_message}), 400

        scheduled_for_raw = data.get('scheduled_for')
        if not scheduled_for_raw:
            return jsonify({'success': False, 'error': 'scheduled_for is required'}), 400
        try:
            scheduled_for_dt = _parse_iso_datetime_utc(scheduled_for_raw)
        except Exception:
            return jsonify({'success': False, 'error': 'scheduled_for must be an ISO datetime string'}), 400

        selected_ids = data.get('selected_ids', [])
        if not isinstance(selected_ids, list) or len(selected_ids) < 2:
            return jsonify({'success': False, 'error': 'selected_ids must be a list with at least 2 elements'}), 400

        try:
            num_cores = int(data.get('num_cores', 2))
        except (TypeError, ValueError):
            return jsonify({'success': False, 'error': 'num_cores must be an integer'}), 400
        if not (2 <= num_cores <= 8):
            return jsonify({'success': False, 'error': 'num_cores must be between 2 and 8'}), 400
        scheduler = data.get('scheduler', 'round_robin')
        if scheduler not in VALID_SCHEDULERS:
            return jsonify({'success': False, 'error': f"scheduler must be one of {list(VALID_SCHEDULERS)}"}), 400
        core_assignment_mode = data.get('core_assignment_mode', 'homogeneous')
        if core_assignment_mode not in VALID_ASSIGNMENT_MODES:
            return jsonify({'success': False, 'error': f"core_assignment_mode must be one of {list(VALID_ASSIGNMENT_MODES)}"}), 400
        if core_assignment_mode == 'heterogeneous':
            het_error = _heterogeneous_combination_error(num_cores, len(selected_ids))
            if het_error:
                return jsonify({'success': False, 'error': het_error}), 400

        sim_config = {
            'selected_ids': selected_ids,
            'num_cores': num_cores,
            'scheduler': scheduler,
            'core_assignment_mode': core_assignment_mode,
            'seed': data.get('seed'),
        }
        schedule_doc = {
            'name': name,
            'scheduled_for': scheduled_for_dt,
            'status': 'scheduled',
            'created_at': firestore.SERVER_TIMESTAMP,
            'tournament_config': sim_config,
        }
        doc_ref = db.collection('os_simulation_schedule').document()
        doc_ref.set(schedule_doc)

        # Run now, reveal at scheduled_for.
        _dispatch_scheduled_tournament(
            'os_simulation_schedule', doc_ref.id, name, sim_config, scheduled_for_dt)

        return jsonify({'success': True, 'schedule_id': doc_ref.id})
    except Exception as e:
        app.logger.error(f"Admin schedule OS simulation error: {str(e)}")
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/admin/cancel-os-simulation/<schedule_id>', methods=['POST'])
@admin_required
def admin_cancel_os_simulation(schedule_id):
    """Cancel a scheduled OS simulation entry (admin only)."""
    try:
        from firebase_admin import firestore
        from firebase_config import db
        from google.api_core.exceptions import NotFound

        schedule_id = sanitize_firestore_key(schedule_id)
        if not schedule_id:
            return jsonify({'success': False, 'error': 'Invalid schedule ID'}), 400
        db.collection('os_simulation_schedule').document(schedule_id).update({
            'status': 'canceled',
            'canceled_at': firestore.SERVER_TIMESTAMP,
        })
        return jsonify({'success': True, 'schedule_id': schedule_id, 'status': 'canceled'})
    except NotFound:
        return jsonify({'success': False, 'error': 'Schedule not found'}), 404
    except Exception as e:
        app.logger.error(f"Admin cancel OS simulation error for {schedule_id}: {str(e)}")
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/api/os-simulation/schedule', methods=['GET'])
@limiter.limit("60 per minute")
def api_get_os_simulation_schedule():
    """Public list of upcoming scheduled OS simulations."""
    try:
        from firebase_admin import firestore
        from firebase_config import db
        from datetime import datetime, timezone

        now = datetime.now(timezone.utc)
        schedules = []
        ref = db.collection('os_simulation_schedule').order_by('scheduled_for', direction=firestore.Query.ASCENDING)
        for doc in ref.stream():
            item = doc.to_dict() or {}
            scheduled_for = item.get('scheduled_for')
            if item.get('status') == 'canceled':
                continue
            if not scheduled_for or scheduled_for <= now:
                continue
            cfg = item.get('tournament_config') if isinstance(item.get('tournament_config'), dict) else {}
            schedules.append({
                'id': doc.id,
                'name': item.get('name'),
                'scheduled_for': scheduled_for.isoformat() if hasattr(scheduled_for, 'isoformat') else scheduled_for,
                'num_cores': cfg.get('num_cores'),
                'scheduler': cfg.get('scheduler'),
                'core_assignment_mode': cfg.get('core_assignment_mode'),
            })
        return jsonify({'success': True, 'schedules': schedules})
    except Exception as e:
        return _server_error(e, 'api_get_os_simulation_schedule')


def _run_2player_tournament_core(config):
    """Run a 2-player round-robin tournament off-request. Returns (tournament_id, winner).

    Raises on failure; the worker records it as a failed job. This is the heavy
    compute extracted from /admin/run-tournament so it can run outside the
    request cycle.
    """
    from firebase_admin import firestore
    from firebase_config import db

    tournament_name = config['tournament_name']
    rounds = config['rounds']
    weights = config['weights']
    payoff_matrix = config['payoff_matrix']
    modes = config['modes']
    selected_ids = config['selected_ids']
    seed = config['seed']
    tournament_seed = config['tournament_seed']
    discount_factor = config['discount_factor']
    stochastic_prob = config['stochastic_prob']
    strategies = config['strategies']
    run_by = config['created_by']

    # Run the tournament on the fixed/user ranking weights (no grid search).
    tournament_result = round_robin_tournament(
        strategies, rounds, payoff_matrix, modes=modes,
        discount_factor=discount_factor, stochastic_prob=stochastic_prob,
        weights=weights, seed=tournament_seed
    )

    weighted_leaderboard, winner = determine_weighted_results(tournament_result['leaderboard'], weights)

    # Store tournament results
    tournament_data = {
        'name': tournament_name,
        'winner': winner,
        'participant_count': len(strategies),
        'total_matches': tournament_result['total_matches'],
        'rounds': rounds,
        'weights': weights,
        'payoff_matrix': payoff_matrix,
        'modes': modes,
        'selected_ids': selected_ids,
        'discount_factor': discount_factor,
        'stochastic_prob': stochastic_prob,
        'leaderboard': weighted_leaderboard,
        'participants': strategies,
        'run_date': firestore.SERVER_TIMESTAMP,
        'run_by': run_by,
        'seed_info': {
            'seed': seed,
            'tournament_seed': tournament_seed,
        } if seed is not None else None
    }

    sorted_strategies = sorted(strategies, key=lambda s: (s.get('user_id', ''), s['name']))
    package_inputs = {
        'tournament_config': {
            'seed': seed,
            'rounds': rounds,
            'modes': modes,
            'payoff_matrix': payoff_matrix,
            'weights': weights,
            'discount_factor': discount_factor,
            'stochastic_prob': stochastic_prob
        },
        'participant_code_hashes': [
            (s.get('user_id', ''), s['name'], sha256_text(s['code']))
            for s in sorted_strategies
        ]
    }
    tournament_data['package_inputs_hash'] = sha256_text(canonical_json(package_inputs))

    doc_ref = db.collection('tournament_results').add(tournament_data)
    app.logger.info(f"2-player tournament persisted with ID: {doc_ref[1].id}")
    return {
        'tournament_id': doc_ref[1].id,
        'winner': winner,
        'participant_count': len(strategies),
        'total_matches': tournament_result['total_matches'],
        'seed': seed,
    }


def _run_nplayer_tournament_core(config):
    """Run an N-player tournament off-request. Returns (tournament_id, winner).

    Raises on failure; the worker records it as a failed job. This is the heavy
    compute extracted from /admin/run-nplayer-tournament.
    """
    from firebase_admin import firestore
    from firebase_config import db
    from firestore_utils import to_firestore_safe

    tournament_name = config['tournament_name']
    rounds = config['rounds']
    seed = config['seed']
    group_size = config['group_size']
    weights = config['weights']
    payoff_model_config = config['payoff_model_config']
    mode = config['mode']
    modes = config['modes']
    discount_factor = config['discount_factor']
    stochastic_prob = config['stochastic_prob']
    strategies = config['strategies']
    run_by = config['created_by']
    run_by_email = config['created_by_email']

    payoff_model = parse_payoff_model(payoff_model_config)

    def _compile_strategies(weights_for_context, modes_for_context):
        compiled = []
        for strat in strategies:
            code = strat.get('code', '')
            name = strat.get('name', 'Unknown')
            safe, error = is_safe_code(code)
            if not safe:
                raise ValueError(f'Strategy "{name}" failed safety check: {error}')
            rng = random.Random(seed) if seed is not None else None
            tournament_info = {
                'weights': weights_for_context,
                'payoff_model': payoff_model_config.get('type') if payoff_model_config else 'pairwise_matrix',
                'format': 'n-player',
                'n_players': len(strategies),
                'group_size': group_size,
                'mode': (modes_for_context[0] if modes_for_context else mode),
                'modes': (modes_for_context if modes_for_context else [mode]),
                'discount_factor': discount_factor,
                'stochastic_prob': stochastic_prob,
            }
            exec_context = {'TOURNAMENT_INFO': tournament_info}
            globals_dict = get_safe_globals(exec_context, rng)
            exec(code, globals_dict)
            strategy_func = extract_strategy_function(code, globals_dict, prefer_n_args=4)
            if not callable(strategy_func):
                raise ValueError(f'Strategy "{name}" does not define a callable function')
            compiled.append({'name': name, 'code': code, 'func': strategy_func})
        return compiled

    context_modes = modes if modes is not None else [mode]

    # Run the main tournament on the fixed/user ranking weights (no grid search).
    compiled_strategies = _compile_strategies(weights, context_modes)
    result = group_tournament(
        strategies=compiled_strategies,
        rounds=rounds,
        group_size=group_size,
        seed=seed,
        payoff_model=payoff_model,
        weights=weights,
        mode=mode,
        modes=modes,
        discount_factor=discount_factor,
        stochastic_prob=stochastic_prob,
    )

    weighted_leaderboard, weighted_winner = determine_weighted_results(result.get('leaderboard', []), weights)

    # Build seed_info for reproducibility
    seed_info = None
    if seed is not None:
        seed_info = {
            'tournament_seed': seed,
            'derived_seeds': {}
        }
        tournament_info = result.get('tournament_info', {})
        n_groups = tournament_info.get('n_groups', 1)
        for i in range(n_groups):
            seed_info['derived_seeds'][f'group_{i}'] = seed + i * 10000 if seed is not None else None

    # Build participants list with code hashes
    participants = []
    for strat in strategies:
        code = strat['code']
        code_sha256 = sha256_text(code)
        participants.append({
            'name': strat['name'],
            'code': code,
            'code_sha256': code_sha256,
            'user_id': strat['user_id'],
            'player_email': strat['player_email'],
            'player_name': strat['player_name']
        })

    tournament_id = str(uuid.uuid4())
    tournament_doc = {
        'name': tournament_name,
        'format': 'n-player',
        'created_at': firestore.SERVER_TIMESTAMP,
        'rounds': rounds,
        'group_size': group_size,
        'seed': seed,
        'seed_info': seed_info,
        'payoff_model': payoff_model_config,
        'weights': weights,
        'mode': result.get('tournament_info', {}).get('mode', mode),
        'modes': result.get('tournament_info', {}).get('modes', modes if modes is not None else [mode]),
        'discount_factor': discount_factor,
        'stochastic_prob': stochastic_prob,
        'participants': participants,
        'results': weighted_leaderboard,
        'leaderboard': weighted_leaderboard,
        'matches': result.get('matches', []),
        'tournament_info': result.get('tournament_info', {}),
        'winner': weighted_winner,
        'participant_count': len(compiled_strategies),
        'total_matches': result.get('tournament_info', {}).get('n_groups', 1),
        'run_by': run_by,
        'run_by_email': run_by_email,
    }

    package_inputs = {
        'strategies': [s['name'] for s in compiled_strategies],
        'rounds': rounds,
        'group_size': group_size,
        'seed': seed,
        'payoff_model': payoff_model_config,
        'weights': weights,
        'mode': mode,
        'modes': modes,
        'discount_factor': discount_factor,
        'stochastic_prob': stochastic_prob,
    }
    tournament_doc['package_inputs_hash'] = sha256_text(canonical_json(package_inputs))

    db.collection('nplayer_tournament_results').document(tournament_id).set(to_firestore_safe(tournament_doc))
    app.logger.info(f"N-player tournament persisted with ID: {tournament_id}")
    return {
        'tournament_id': tournament_id,
        'winner': weighted_winner,
        'participant_count': len(compiled_strategies),
        'seed': seed,
    }


@app.route('/admin/run-tournament', methods=['POST'])
@limiter.limit("10 per minute")
@admin_required
def admin_run_tournament():
    """Run a tournament with all tournament strategies"""
    app.logger.debug("admin_run_tournament route called!")
    try:
        from firebase_admin import firestore
        from firebase_config import db
        
        data = request.get_json()
        tournament_name = data.get('name')
        rounds = data.get('rounds', 200)
        weights = data.get('weights', {'win_rate': 0.34, 'cooperation': 0.33, 'points': 0.33})
        payoff_matrix = data.get('payoff_matrix')
        modes = data.get('modes', ['standard'])
        selected_ids = data.get('selected_ids', [])
        
        # Extract and validate seed parameter
        seed = data.get('seed', None)
        if seed is not None:
            if not isinstance(seed, int):
                return jsonify({'error': 'seed must be an integer'}), 400
            # Validate seed is within safe bounds (avoid overflow in derived seeds)
            if seed < 0 or seed > 1_000_000_000:
                return jsonify({'error': 'seed must be between 0 and 1,000,000,000'}), 400
        
        # Derive subsystem seeds for reproducibility
        tournament_seed = seed

        # Extract new parameters
        discount_factor = data.get('discount_factor', 0.95)
        stochastic_prob = data.get('stochastic_prob', 0.995)

        app.logger.debug(f"Starting tournament '{tournament_name}' with {rounds} rounds")
        app.logger.debug(f"Modes: {modes}")
        app.logger.debug(f"Selected IDs: {len(selected_ids)} participants")
        
        if not tournament_name:
            return jsonify({'error': 'Tournament name is required'}), 400
        
        # Validate tournament name to prevent XSS
        is_valid, error_message = validate_name(tournament_name, field_type="tournament name")
        if not is_valid:
            return jsonify({'error': error_message}), 400
        
        # Get tournament strategies
        strategies = []
        tournament_strategies = db.collection('tournament_strategies').stream()
        
        for doc in tournament_strategies:
            # Filter if selected_ids are provided
            if selected_ids and doc.id not in selected_ids:
                continue
                
            strategy_data = doc.to_dict()
            strategies.append({
                'name': strategy_data.get('name', 'Unnamed'),
                'code': strategy_data.get('code', 'return "C"'),
                'player_email': strategy_data.get('user_email', 'Unknown'),
                'player_name': strategy_data.get('user_display_name', 'Unknown Player'),
                'user_id': doc.id
            })
        
        app.logger.debug(f"Found {len(strategies)} strategies")
        
        if len(strategies) < 2:
            app.logger.debug("Not enough strategies found")
            return jsonify({'error': 'At least 2 tournament strategies are required to run a tournament'}), 400
        
        # Capture request/session values, then dispatch the heavy compute to a
        # background worker so the request returns immediately. Running the full
        # tournament inline exceeded PythonAnywhere's ~5 min request limit, which
        # returned an HTML error page the frontend could not parse as JSON.
        run_by = session.get('user', {}).get('uid')

        if _active_tournament_job_exists():
            return jsonify({'error': 'A tournament is already running. Please wait for it to finish before starting another.'}), 409

        config = {
            'tournament_name': tournament_name,
            'rounds': rounds,
            'weights': weights,
            'payoff_matrix': payoff_matrix,
            'modes': modes,
            'selected_ids': selected_ids,
            'seed': seed,
            'tournament_seed': tournament_seed,
            'discount_factor': discount_factor,
            'stochastic_prob': stochastic_prob,
            'strategies': strategies,
            'created_by': run_by,
        }

        if app.config.get('RUN_TOURNAMENTS_SYNC'):
            # Synchronous path (used by the test suite): run inline and return
            # the legacy response shape so existing tests stay valid.
            result = _run_2player_tournament_core(config)
            return jsonify({
                'success': True,
                'winner': result['winner'],
                'participant_count': result['participant_count'],
                'total_matches': result['total_matches'],
                'tournament_id': result['tournament_id'],
                'seed': result['seed'],
            })

        job_id = _start_tournament_job('2player', tournament_name, run_by, config)
        return jsonify({'success': True, 'job_id': job_id, 'status': 'queued'}), 202
        
    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500


@app.route('/admin/run-nplayer-tournament', methods=['POST'])
@limiter.limit("10 per minute")
@admin_required
def admin_run_nplayer_tournament():
    """Run an N-player tournament using stored tournament strategies (admin-only)"""
    try:
        from firebase_admin import firestore
        from firebase_config import db
        from tournament_package import sha256_text, canonical_json
        import uuid
        from datetime import datetime, timezone
        
        data = request.get_json()
        tournament_name = data.get('name')
        rounds = int(data.get('rounds', 200))
        seed = data.get('seed', None)
        group_size = data.get('group_size', None)
        selected_ids = data.get('selected_ids', [])
        weights = data.get('weights', {'win_rate': 0.34, 'cooperation': 0.33, 'points': 0.33})
        payoff_model_config = data.get('payoff_model', None)
        mode = data.get('mode', 'standard')
        modes = data.get('modes', None)

        try:
            raw_discount_factor = data.get('discount_factor', None)
            raw_stochastic_prob = data.get('stochastic_prob', None)
            # Treat explicit null as missing (use defaults)
            discount_factor = 0.95 if raw_discount_factor is None else float(raw_discount_factor)
            stochastic_prob = 0.995 if raw_stochastic_prob is None else float(raw_stochastic_prob)
        except (TypeError, ValueError):
            return jsonify({'error': 'discount_factor and stochastic_prob must be numbers'}), 400

        if not (0.0 < discount_factor <= 1.0):
            return jsonify({'error': 'discount_factor must be in (0, 1]'}), 400
        if not (0.0 < stochastic_prob <= 1.0):
            return jsonify({'error': 'stochastic_prob must be in (0, 1]'}), 400

        allowed_modes = {'standard', 'discounted', 'stochastic', 'random'}
        if modes is not None:
            if not isinstance(modes, list) or any(not isinstance(m, str) for m in modes):
                return jsonify({'error': 'modes must be a list of strings'}), 400
            if len(modes) == 0:
                return jsonify({'error': 'modes must not be empty'}), 400
            if len(set(modes)) != len(modes):
                return jsonify({'error': 'modes must not contain duplicates'}), 400
            if any(m not in allowed_modes for m in modes):
                return jsonify({'error': f"Invalid modes. Allowed: {sorted(allowed_modes)}"}), 400
        else:
            if not isinstance(mode, str):
                return jsonify({'error': 'mode must be a string'}), 400
            if mode not in allowed_modes:
                return jsonify({'error': f"Invalid mode. Allowed: {sorted(allowed_modes)}"}), 400
        
        # Validate tournament name
        if not tournament_name:
            return jsonify({'error': 'Tournament name is required'}), 400
        
        is_valid, error_message = validate_name(tournament_name, field_type="tournament name")
        if not is_valid:
            return jsonify({'error': error_message}), 400
        
        # Validate seed
        if seed is not None:
            if not isinstance(seed, int):
                return jsonify({'error': 'seed must be an integer'}), 400
            if seed < 0 or seed > 1_000_000_000:
                return jsonify({'error': 'seed must be between 0 and 1,000,000,000'}), 400

        # Validate group_size
        if group_size is not None:
            if not isinstance(group_size, int):
                return jsonify({'error': 'group_size must be an integer or null'}), 400
            if group_size < 1:
                return jsonify({'error': 'group_size must be at least 1'}), 400
        
        # Validate rounds
        if rounds < 1:
            return jsonify({'error': 'Rounds must be at least 1'}), 400
        
        MAX_NPLAYER_ROUNDS = int(os.getenv('MAX_NPLAYER_ROUNDS', '1000'))
        if rounds > MAX_NPLAYER_ROUNDS:
            return jsonify({'error': f'Rounds limited to {MAX_NPLAYER_ROUNDS}'}), 400
        
        # Load strategies from Firestore
        strategies = []
        tournament_strategies = db.collection('tournament_strategies').stream()
        
        for doc in tournament_strategies:
            # Filter by selected_ids
            if selected_ids and doc.id not in selected_ids:
                continue
                
            strategy_data = doc.to_dict()
            strategies.append({
                'name': strategy_data.get('name', 'Unnamed'),
                'code': strategy_data.get('code', 'return "C"'),
                'player_email': strategy_data.get('user_email', 'Unknown'),
                'player_name': strategy_data.get('user_display_name', 'Unknown Player'),
                'user_id': doc.id
            })
        
        if len(strategies) < 1:
            return jsonify({'error': 'At least 1 strategy required for N-player tournament'}), 400
        
        MAX_NPLAYER_STRATEGIES = int(os.getenv('MAX_NPLAYER_STRATEGIES', '20'))
        if len(strategies) > MAX_NPLAYER_STRATEGIES:
            return jsonify({'error': f'N-player mode limited to {MAX_NPLAYER_STRATEGIES} strategies'}), 400

        # A group can't be larger than the number of strategies available to fill it.
        if group_size is not None and group_size > len(strategies):
            return jsonify({'error': f'group_size ({group_size}) cannot exceed the number of strategies ({len(strategies)}).'}), 400

        # Validate strategy names
        for strategy in strategies:
            strategy_name = strategy.get('name', '')
            is_valid, error_message = validate_name(strategy_name, field_type="strategy name")
            if not is_valid:
                return jsonify({'error': f'Invalid strategy name: {error_message}'}), 400
        
        # Parse payoff model
        try:
            payoff_model = parse_payoff_model(payoff_model_config)
        except Exception as e:
            return jsonify({'error': f'Invalid payoff model configuration: {str(e)}'}), 400

        # Dispatch the heavy compute to a background worker; the request returns
        # immediately so it never hits the PythonAnywhere request timeout.
        run_by = session['user']['uid']
        run_by_email = session['user'].get('email', '')

        if _active_tournament_job_exists():
            return jsonify({'error': 'A tournament is already running. Please wait for it to finish before starting another.'}), 409

        config = {
            'tournament_name': tournament_name,
            'rounds': rounds,
            'seed': seed,
            'group_size': group_size,
            'weights': weights,
            'payoff_model_config': payoff_model_config,
            'mode': mode,
            'modes': modes,
            'discount_factor': discount_factor,
            'stochastic_prob': stochastic_prob,
            'strategies': strategies,
            'created_by': run_by,
            'created_by_email': run_by_email,
        }

        if app.config.get('RUN_TOURNAMENTS_SYNC'):
            # Synchronous path (used by the test suite): run inline and return
            # the legacy response shape so existing tests stay valid.
            result = _run_nplayer_tournament_core(config)
            return jsonify({
                'success': True,
                'winner': result['winner'],
                'tournament_id': result['tournament_id'],
                'seed': result['seed'],
                'participant_count': result['participant_count'],
            })

        job_id = _start_tournament_job('nplayer', tournament_name, run_by, config)
        return jsonify({'success': True, 'job_id': job_id, 'status': 'queued'}), 202
        
    except Exception as e:
        app.logger.error(f"Admin N-player tournament error: {str(e)}")
        import traceback
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500


@app.route('/admin/tournament-job/<job_id>', methods=['GET'])
@admin_required
def admin_tournament_job_status(job_id):
    """Poll the status of an async tournament job (queued/running/completed/failed)."""
    from firebase_config import db
    try:
        doc = db.collection('tournament_jobs').document(job_id).get()
        if not doc.exists:
            return jsonify({'error': 'Job not found'}), 404
        d = doc.to_dict()
        return jsonify({
            'job_id': job_id,
            'status': d.get('status'),
            'type': d.get('type'),
            'name': d.get('name'),
            'tournament_id': d.get('tournament_id'),
            'winner': d.get('winner'),
            'error': d.get('error'),
        })
    except Exception as e:
        app.logger.error(f"Tournament job status error for {job_id}: {e}")
        return jsonify({'error': str(e)}), 500


def determine_weighted_results(leaderboard, weights):
    """Calculate weighted scores and return sorted leaderboard and winner"""
    if not leaderboard:
        return [], "No participants"
    
    # Calculate weighted scores for each participant
    weighted_leaderboard = []
    for entry in leaderboard:
        # Calculate individual scores (0-1 scale)
        total_games = entry.get('wins', 0) + entry.get('draws', 0) + entry.get('losses', 0)
        win_rate_score = (entry.get('wins', 0) / max(total_games, 1)) if total_games > 0 else 0
        
        # Use NORMALIZED cooperation percentage if available, else raw
        if 'norm_cooperation_percentage' in entry:
            cooperation_score = (entry.get('norm_cooperation_percentage', 0) / 100)
        else:
            cooperation_score = (entry.get('cooperation_percentage', 0) / 100) if entry.get('cooperation_percentage') else 0
            
        points_score = (entry.get('points_percentage', 0) / 100) if entry.get('points_percentage') else 0
        
        # Calculate weighted score
        weighted_score = (
            win_rate_score * weights.get('win_rate', 0) +
            cooperation_score * weights.get('cooperation', 0) +
            points_score * weights.get('points', 0)
        ) * 100
        
        # Add weighted score to entry
        entry_with_score = entry.copy()
        entry_with_score['weighted_score'] = weighted_score
        weighted_leaderboard.append(entry_with_score)
    
    # Sort by weighted score descending
    sorted_leaderboard = sorted(weighted_leaderboard, key=lambda x: x['weighted_score'], reverse=True)
    
    # Winner is the first entry
    winner = sorted_leaderboard[0]['name'] if sorted_leaderboard else "No participants"
    
    return sorted_leaderboard, winner


_SEED_KEYS = ('seed', 'seeds', 'seed_info', 'tournament_seed')


def _strip_seed(data):
    """Remove run seeds from a stored result. Only admins may see them."""
    if not isinstance(data, dict):
        return data
    for key in _SEED_KEYS:
        data.pop(key, None)
    for nested in ('tournament_info', 'config', 'core_simulation_config',
                   'core_simulation_results', 'core_simulation_heterogeneous'):
        if isinstance(data.get(nested), dict):
            for key in _SEED_KEYS:
                data[nested].pop(key, None)
    return data


@app.route('/api/tournaments', methods=['GET'])
@limiter.limit("30 per minute")
@_cached_json_list('tournaments')
def get_tournaments():
    """Get the most recent tournament results (bounded read; public)."""
    try:
        from firebase_admin import firestore
        from firebase_config import db

        tournaments = []
        # Cap the scan so an anonymous loop can't read the whole collection (Firestore read budget).
        tournaments_ref = db.collection('tournament_results').order_by('run_date', direction=firestore.Query.DESCENDING).limit(50)

        for doc in tournaments_ref.stream():
            tournament_data = doc.to_dict()

            # Hide scheduled results until their reveal time.
            if not _is_revealed(tournament_data):
                continue

            tournament_data['id'] = doc.id

            # Redact sensitive data for public view
            if 'participants' in tournament_data:
                for participant in tournament_data['participants']:
                    if isinstance(participant, dict):
                        participant.pop('player_email', None)
                        participant.pop('player_name', None)
                        participant.pop('code', None)
                        participant.pop('user_id', None)

            # Redact PII from leaderboard entries
            if 'leaderboard' in tournament_data:
                for entry in tournament_data['leaderboard']:
                    entry.pop('player_email', None)
                    entry.pop('player_name', None)
                    entry.pop('user_id', None)

            tournament_data.pop('run_by', None)
            tournament_data.pop('selected_ids', None)
            # The list is cached for every viewer, so seeds never go in it.
            _strip_seed(tournament_data)
            # Drop internal scheduling fields (reveal_at is a non-JSON datetime).
            tournament_data.pop('reveal_at', None)
            tournament_data.pop('hidden', None)
            tournament_data.pop('schedule_id', None)

            # Normalize run_date to JSON-safe format
            if 'run_date' in tournament_data and tournament_data['run_date'] is not None:
                run_date = tournament_data['run_date']
                # Check if it's a datetime object
                if hasattr(run_date, 'isoformat'):
                    tournament_data['run_date'] = run_date.isoformat()
                elif isinstance(run_date, (int, float)):
                    # Already a timestamp
                    tournament_data['run_date'] = run_date
                # If it's already a string, leave it as is
            
            tournaments.append(tournament_data)
        
        return jsonify({'success': True, 'tournaments': tournaments})
        
    except Exception as e:
        return _server_error(e, 'get_tournaments')


@app.route('/api/nplayer/tournaments', methods=['GET'])
@limiter.limit("30 per minute")
@_cached_json_list('nplayer_tournaments')
def get_nplayer_tournaments():
    """Get the most recent N-player tournament results (bounded read; public)."""
    try:
        from firebase_admin import firestore
        from firebase_config import db

        tournaments = []
        # Cap the scan so an anonymous loop can't read the whole collection (Firestore read budget).
        tournaments_ref = db.collection('nplayer_tournament_results').order_by('created_at', direction=firestore.Query.DESCENDING).limit(50)

        for doc in tournaments_ref.stream():
            tournament_data = doc.to_dict()

            # Hide scheduled results until their reveal time.
            if not _is_revealed(tournament_data):
                continue

            tournament_data['id'] = doc.id

            # Redact sensitive data for public view
            if 'participants' in tournament_data:
                for participant in tournament_data['participants']:
                    if isinstance(participant, dict):
                        participant.pop('player_email', None)
                        participant.pop('player_name', None)
                        participant.pop('code', None)
                        participant.pop('user_id', None)

            # Redact PII from leaderboard/results entries
            if 'leaderboard' in tournament_data:
                for entry in tournament_data['leaderboard']:
                    entry.pop('player_email', None)
                    entry.pop('player_name', None)
                    entry.pop('user_id', None)

            if 'results' in tournament_data:
                for entry in tournament_data['results']:
                    entry.pop('player_email', None)
                    entry.pop('player_name', None)
                    entry.pop('user_id', None)

            tournament_data.pop('run_by', None)
            tournament_data.pop('run_by_email', None)
            # The list is cached for every viewer, so seeds never go in it.
            _strip_seed(tournament_data)
            # Drop internal scheduling fields (reveal_at is a non-JSON datetime).
            tournament_data.pop('reveal_at', None)
            tournament_data.pop('hidden', None)
            tournament_data.pop('schedule_id', None)

            # Normalize created_at to JSON-safe format
            if 'created_at' in tournament_data and tournament_data['created_at'] is not None:
                created_at = tournament_data['created_at']
                if hasattr(created_at, 'isoformat'):
                    tournament_data['created_at'] = created_at.isoformat()
                elif isinstance(created_at, (int, float)):
                    tournament_data['created_at'] = created_at
            
            tournaments.append(tournament_data)
        
        return jsonify({'success': True, 'tournaments': tournaments})

    except Exception as e:
        return _server_error(e, 'get_nplayer_tournaments')


@app.route('/api/os-simulations', methods=['GET'])
@limiter.limit("30 per minute")
@_cached_json_list('os_simulations')
def get_os_simulations():
    """List the most recent standalone OS simulation runs (bounded read; public)."""
    try:
        from firebase_admin import firestore
        from firebase_config import db
        from firestore_utils import decode_core_sim_traces

        sims = []
        # Cap the scan so an anonymous loop can't read the whole collection (Firestore read budget).
        sims_ref = db.collection('os_simulation_results').order_by('created_at', direction=firestore.Query.DESCENDING).limit(50)
        for doc in sims_ref.stream():
            sim = doc.to_dict()
            # Hide scheduled runs until their reveal time.
            if not _is_revealed(sim):
                continue
            sim['id'] = doc.id
            # Redact internal identifiers for the public view.
            sim.pop('run_by', None)
            sim.pop('run_by_email', None)
            sim.pop('reveal_at', None)
            sim.pop('hidden', None)
            sim.pop('schedule_id', None)
            # The list is cached for every viewer, so seeds never go in it.
            _strip_seed(sim)
            # Decode Firestore-safe trace encoding back to list-of-lists for the renderer.
            sim['core_simulation_config'] = decode_core_sim_traces(sim.get('core_simulation_config'))
            created_at = sim.get('created_at')
            if created_at is not None and hasattr(created_at, 'isoformat'):
                sim['created_at'] = created_at.isoformat()
            sims.append(sim)
        return jsonify({'success': True, 'simulations': sims})
    except Exception as e:
        return _server_error(e, 'get_os_simulations')


@app.route('/api/os-simulation/<sim_id>', methods=['GET'])
@limiter.limit("60 per minute")
def get_os_simulation_details(sim_id):
    """Fetch a single saved OS simulation run by id."""
    try:
        from firebase_config import db
        from firestore_utils import decode_core_sim_traces

        doc = db.collection('os_simulation_results').document(sim_id).get()
        if not doc.exists:
            return jsonify({'error': 'OS simulation not found'}), 404
        sim = doc.to_dict()
        # Locked until reveal time: don't leak scheduled results via a direct link.
        if not _is_revealed(sim):
            return jsonify({'error': 'This simulation is not yet available'}), 404
        sim['id'] = doc.id
        sim.pop('run_by', None)
        sim.pop('run_by_email', None)
        if not is_admin():
            _strip_seed(sim)
        sim['core_simulation_config'] = decode_core_sim_traces(sim.get('core_simulation_config'))
        created_at = sim.get('created_at')
        if created_at is not None and hasattr(created_at, 'isoformat'):
            sim['created_at'] = created_at.isoformat()
        return jsonify({'success': True, 'simulation': sim})
    except Exception as e:
        return _server_error(e, 'get_os_simulation_details')


def _parse_iso_datetime_utc(value):
    """Parse an ISO-8601 datetime string into a timezone-aware UTC datetime."""
    from datetime import datetime, timezone

    if not isinstance(value, str) or not value.strip():
        raise ValueError('Expected non-empty ISO datetime string')

    text = value.strip()
    # Support common 'Z' suffix for UTC.
    if text.endswith('Z'):
        text = text[:-1] + '+00:00'

    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _is_revealed(doc_dict, now=None):
    """True if a result document is publicly visible.

    Scheduled tournaments are computed immediately but stored hidden with a
    ``reveal_at`` datetime; they only become public once that time passes. Docs
    without ``reveal_at`` (ordinary manual runs) are always revealed.
    """
    from datetime import datetime, timezone

    reveal_at = (doc_dict or {}).get('reveal_at')
    if reveal_at is None:
        return True
    if now is None:
        now = datetime.now(timezone.utc)
    # Firestore returns tz-aware datetimes; guard against naive values just in case.
    if isinstance(reveal_at, datetime) and reveal_at.tzinfo is None:
        reveal_at = reveal_at.replace(tzinfo=timezone.utc)
    try:
        return reveal_at <= now
    except TypeError:
        # Unexpected type -> fail closed (treat as not yet revealed).
        return False


def _datetime_to_iso_z(value):
    """Convert Firestore/Python datetime objects to compact ISO-8601 '...Z' strings."""
    from datetime import datetime, timezone

    if value is None:
        return None

    # Most Firestore timestamp fields arrive as datetime.
    if isinstance(value, datetime):
        dt = value
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt = dt.astimezone(timezone.utc).replace(microsecond=0)
        return dt.isoformat().replace('+00:00', 'Z')

    # If it's already JSON-safe (string/number), return as-is.
    return value


@app.route('/admin/schedule-nplayer-tournament', methods=['POST'])
@admin_required
def admin_schedule_nplayer_tournament():
    """Create a scheduled N-player tournament entry (admin only; no auto-run)."""
    try:
        from firebase_admin import firestore
        from firebase_config import db

        data = request.get_json(silent=True) or {}

        name = data.get('name')
        scheduled_for_raw = data.get('scheduled_for')

        if not name:
            return jsonify({'success': False, 'error': 'name is required'}), 400
        is_valid, error_message = validate_name(name, field_type='tournament name')
        if not is_valid:
            return jsonify({'success': False, 'error': error_message}), 400

        if not scheduled_for_raw:
            return jsonify({'success': False, 'error': 'scheduled_for is required'}), 400
        try:
            scheduled_for_dt = _parse_iso_datetime_utc(scheduled_for_raw)
        except Exception:
            return jsonify({'success': False, 'error': 'scheduled_for must be an ISO datetime string'}), 400

        # Store a minimal subset of the tournament config so the admin UI can replay/run later.
        allowed_config_fields = {
            'rounds',
            'group_size',
            'seed',
            'selected_ids',
            'weights',
            'payoff_model',
            'mode',
            'modes',
            'discount_factor',
            'stochastic_prob',
        }

        tournament_config = {k: data[k] for k in allowed_config_fields if k in data}

        # --- Minimal server-side validation (must be real) ---
        if 'rounds' in tournament_config and tournament_config.get('rounds') is not None:
            rounds_val = tournament_config.get('rounds')
            # Reject bools (since bool is a subclass of int)
            if not isinstance(rounds_val, int) or isinstance(rounds_val, bool) or rounds_val <= 0:
                return jsonify({'success': False, 'error': 'rounds must be a positive integer'}), 400

        if 'selected_ids' in tournament_config and tournament_config.get('selected_ids') is not None:
            selected_ids = tournament_config.get('selected_ids')
            if not isinstance(selected_ids, list) or len(selected_ids) < 2:
                return jsonify({'success': False, 'error': 'selected_ids must be a list with at least 2 elements'}), 400

        schedule_doc = {
            'name': name,
            'scheduled_for': scheduled_for_dt,
            'status': 'scheduled',
            'created_at': firestore.SERVER_TIMESTAMP,
            'tournament_config': tournament_config,
        }

        doc_ref = db.collection('nplayer_tournament_schedule').document()
        doc_ref.set(schedule_doc)

        # Run now, reveal later: compute the tournament immediately (off-request)
        # and store the result hidden until scheduled_for, instead of relying on a
        # background scheduler that the free tier can't run reliably.
        _dispatch_scheduled_tournament(
            'nplayer_tournament_schedule', doc_ref.id, name, tournament_config, scheduled_for_dt,
        )

        return jsonify({'success': True, 'schedule_id': doc_ref.id})

    except Exception as e:
        app.logger.error(f"Admin schedule N-player tournament error: {str(e)}")
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/admin/cancel-nplayer-tournament/<schedule_id>', methods=['POST'])
@admin_required
def admin_cancel_nplayer_tournament(schedule_id):
    """Cancel a scheduled N-player tournament entry (admin only)."""
    try:
        from firebase_admin import firestore
        from firebase_config import db
        from google.api_core.exceptions import NotFound

        schedule_id = sanitize_firestore_key(schedule_id)
        if not schedule_id:
            return jsonify({'success': False, 'error': 'Invalid schedule ID'}), 400

        db.collection('nplayer_tournament_schedule').document(schedule_id).update({
            'status': 'canceled',
            'canceled_at': firestore.SERVER_TIMESTAMP,
        })

        return jsonify({'success': True, 'schedule_id': schedule_id, 'status': 'canceled'})

    except NotFound:
        return jsonify({'success': False, 'error': 'Schedule not found'}), 404

    except Exception as e:
        app.logger.error(f"Admin cancel N-player schedule error for {schedule_id}: {str(e)}")
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/api/nplayer/schedule', methods=['GET'])
@limiter.limit("60 per minute")
def api_get_nplayer_schedule():
    """Public list of upcoming scheduled N-player tournaments (no auth required)."""
    try:
        from firebase_admin import firestore
        from firebase_config import db
        from datetime import datetime, timezone

        now = datetime.now(timezone.utc)
        schedules = []
        # Avoid composite-index requirements by filtering in Python.
        ref = db.collection('nplayer_tournament_schedule').order_by('scheduled_for', direction=firestore.Query.ASCENDING)
        for doc in ref.stream():
            item = doc.to_dict() or {}
            # Results now run immediately and reveal at scheduled_for, so "upcoming"
            # is purely time-based: show entries still in the future, hide canceled.
            scheduled_for = item.get('scheduled_for')
            if item.get('status') == 'canceled':
                continue
            if not scheduled_for or scheduled_for <= now:
                continue

            # Public API redaction: never return sensitive identifiers like selected_ids.
            raw_cfg = item.get('tournament_config')
            cfg = raw_cfg if isinstance(raw_cfg, dict) else {}
            public_cfg = {
                'rounds': cfg.get('rounds'),
                'group_size': cfg.get('group_size'),
                'mode': cfg.get('mode'),
                'modes': cfg.get('modes'),
            }

            schedules.append({
                'id': doc.id,
                'name': item.get('name', ''),
                # Always 'scheduled' to the public: these are upcoming reveals.
                'status': 'scheduled',
                'scheduled_for': _datetime_to_iso_z(item.get('scheduled_for')),
                'created_at': _datetime_to_iso_z(item.get('created_at')),
                'tournament_config': public_cfg,
            })

        return jsonify({'success': True, 'schedules': schedules})

    except Exception as e:
        return _server_error(e, 'api_get_nplayer_schedule')


def _execute_2player_scheduled_tournament(name, config, reveal_at=None, schedule_id=None):
    """Run a 2-player tournament from a scheduled config dict.

    The compute happens now (at schedule-creation time), but the stored result is
    kept hidden until ``reveal_at`` so the public results pages only unlock it once
    the scheduled time arrives. Returns ``(success, error_str, result_id)``.
    """
    from firebase_config import db
    from datetime import datetime, timezone

    selected_ids = config.get('selected_ids', [])
    rounds = config.get('rounds') or 200
    payoff_matrix = config.get('payoff_matrix')
    modes = config.get('modes') or ['standard']
    discount_factor = float(config.get('discount_factor') or 0.95)
    stochastic_prob = float(config.get('stochastic_prob') or 0.995)
    weights = config.get('weights') or {'win_rate': 0.34, 'cooperation': 0.33, 'points': 0.33}
    seed = config.get('seed')

    strategies = []
    for doc in db.collection('tournament_strategies').stream():
        if selected_ids and doc.id not in selected_ids:
            continue
        d = doc.to_dict()
        strategies.append({
            'name': d.get('name', 'Unnamed'),
            'code': d.get('code', 'return "C"'),
            'player_email': d.get('user_email', 'Unknown'),
            'player_name': d.get('user_display_name', 'Unknown Player'),
            'user_id': doc.id,
        })

    if len(strategies) < 2:
        return False, f'Only {len(strategies)} strategies available (need ≥2)', None

    result = round_robin_tournament(
        strategies, rounds, payoff_matrix,
        modes=modes, discount_factor=discount_factor,
        stochastic_prob=stochastic_prob, weights=weights, seed=seed,
    )

    winner = result['leaderboard'][0]['name'] if result.get('leaderboard') else 'Unknown'
    tournament_data = {
        'name': name,
        'leaderboard': result['leaderboard'],
        'total_matches': result['total_matches'],
        'run_date': datetime.now(timezone.utc).isoformat(),
        'rounds': rounds,
        'modes': modes,
        'weights': weights,
        'winner': winner,
        'participants': [{'name': s['name']} for s in strategies],
        'participant_count': len(strategies),
        'from_schedule': True,
    }

    # Hide the result until its scheduled reveal time. Stored as a real datetime
    # so the public read endpoints can compare it against "now".
    if reveal_at is not None:
        tournament_data['reveal_at'] = reveal_at
        tournament_data['hidden'] = True
    if schedule_id is not None:
        tournament_data['schedule_id'] = schedule_id
    _ts, doc_ref = db.collection('tournament_results').add(tournament_data)
    return True, None, doc_ref.id


def _execute_nplayer_scheduled_tournament(name, config, reveal_at=None, schedule_id=None):
    """Run an N-player tournament from a scheduled config dict.

    Computes now but keeps the result hidden until ``reveal_at`` (see the 2-player
    counterpart). Returns ``(success, error_str, result_id)``.
    """
    import uuid
    from firebase_admin import firestore as _fs
    from firebase_config import db
    from datetime import datetime, timezone

    rounds = int(config.get('rounds') or 200)
    selected_ids = config.get('selected_ids', [])
    weights = config.get('weights') or {'win_rate': 0.34, 'cooperation': 0.33, 'points': 0.33}
    payoff_model_config = config.get('payoff_model', None)
    mode = config.get('mode', 'standard')
    modes = config.get('modes', None)
    group_size = config.get('group_size', None)
    seed = config.get('seed', None)
    discount_factor = float(config.get('discount_factor') or 0.95)
    stochastic_prob = float(config.get('stochastic_prob') or 0.995)

    context_modes = modes if modes is not None else [mode]

    # Load strategies
    strategies = []
    for doc in db.collection('tournament_strategies').stream():
        if selected_ids and doc.id not in selected_ids:
            continue
        d = doc.to_dict()
        strategies.append({
            'name': d.get('name', 'Unnamed'),
            'code': d.get('code', 'return "C"'),
            'player_email': d.get('user_email', 'Unknown'),
            'player_name': d.get('user_display_name', 'Unknown Player'),
            'user_id': doc.id,
        })

    if len(strategies) < 1:
        return False, f'Only {len(strategies)} strategies available (need ≥1)', None

    # Parse payoff model
    try:
        payoff_model = parse_payoff_model(payoff_model_config)
    except Exception as e:
        return False, f'Invalid payoff model: {e}', None

    # Compile strategies
    compiled_strategies = []
    for strat in strategies:
        code = strat['code']
        strat_name = strat['name']
        safe, error = is_safe_code(code)
        if not safe:
            return False, f'Strategy "{strat_name}" failed safety check: {error}', None
        rng = random.Random(seed) if seed is not None else None
        tournament_info = {
            'weights': weights,
            'payoff_model': payoff_model_config.get('type') if payoff_model_config else 'pairwise_matrix',
            'format': 'n-player',
            'n_players': len(strategies),
            'group_size': group_size,
            'mode': context_modes[0] if context_modes else mode,
            'modes': context_modes,
            'discount_factor': discount_factor,
            'stochastic_prob': stochastic_prob,
        }
        globals_dict = get_safe_globals({'TOURNAMENT_INFO': tournament_info}, rng)
        exec(code, globals_dict)
        strategy_func = extract_strategy_function(code, globals_dict, prefer_n_args=4)
        if not callable(strategy_func):
            return False, f'Strategy "{strat_name}" does not define a callable function', None
        compiled_strategies.append({'name': strat_name, 'code': code, 'func': strategy_func})

    result = group_tournament(
        strategies=compiled_strategies,
        rounds=rounds,
        group_size=group_size,
        seed=seed,
        payoff_model=payoff_model,
        weights=weights,
        mode=mode,
        modes=modes,
        discount_factor=discount_factor,
        stochastic_prob=stochastic_prob,
    )

    weighted_leaderboard, weighted_winner = determine_weighted_results(result.get('leaderboard', []), weights)

    participants = [{'name': s['name']} for s in strategies]
    tournament_id = str(uuid.uuid4())
    tournament_doc = {
        'name': name,
        'format': 'n-player',
        'created_at': _fs.SERVER_TIMESTAMP,
        'rounds': rounds,
        'group_size': group_size,
        'seed': seed,
        'payoff_model': payoff_model_config,
        'weights': weights,
        'mode': result.get('tournament_info', {}).get('mode', mode),
        'modes': result.get('tournament_info', {}).get('modes', context_modes),
        'discount_factor': discount_factor,
        'stochastic_prob': stochastic_prob,
        'participants': participants,
        'results': weighted_leaderboard,
        'leaderboard': weighted_leaderboard,
        'matches': result.get('matches', []),
        'tournament_info': result.get('tournament_info', {}),
        'winner': weighted_winner,
        'participant_count': len(strategies),
        'total_matches': result.get('tournament_info', {}).get('n_groups', 1),
        'from_schedule': True,
    }

    # Hide the result until its scheduled reveal time (see 2-player counterpart).
    if reveal_at is not None:
        tournament_doc['reveal_at'] = reveal_at
        tournament_doc['hidden'] = True
    if schedule_id is not None:
        tournament_doc['schedule_id'] = schedule_id

    from firestore_utils import to_firestore_safe
    db.collection('nplayer_tournament_results').document(tournament_id).set(to_firestore_safe(tournament_doc))
    return True, None, tournament_id


def _execute_os_simulation_scheduled(name, config, reveal_at=None, schedule_id=None):
    """Run a standalone OS simulation from a scheduled config dict.

    Computes now but keeps the result hidden until ``reveal_at`` (mirrors the tournament
    executors). Returns ``(success, error_str, result_id)``.
    """
    import uuid
    from firebase_admin import firestore as _fs
    from firebase_config import db
    from firestore_utils import to_firestore_safe, encode_core_sim_traces

    selected_ids = config.get('selected_ids', [])
    num_cores = int(config.get('num_cores', 2))
    scheduler = config.get('scheduler', 'round_robin')
    core_assignment_mode = config.get('core_assignment_mode', 'homogeneous')
    seed = config.get('seed', None)

    # Resolve selected participants to {name, code}.
    strategies = []
    for doc in db.collection('tournament_strategies').stream():
        if selected_ids and doc.id not in selected_ids:
            continue
        d = doc.to_dict()
        strategies.append({'name': d.get('name', 'Unnamed'), 'code': d.get('code', 'return "C"')})
    if len(strategies) < 2:
        return False, f'Only {len(strategies)} strategies available (need ≥2)', None
    if core_assignment_mode == 'heterogeneous':
        het_error = _heterogeneous_combination_error(num_cores, len(strategies))
        if het_error:
            return False, het_error, None

    try:
        result = run_standalone_core_simulation(
            strategies, num_cores=num_cores, scheduler=scheduler,
            core_assignment_mode=core_assignment_mode, seed=seed)
    except Exception as e:
        return False, f'OS simulation failed: {e}', None

    sim_id = str(uuid.uuid4())
    sim_doc = {
        'name': name,
        'format': 'os-simulation',
        'created_at': _fs.SERVER_TIMESTAMP,
        'num_cores': num_cores,
        'scheduler': scheduler,
        'core_assignment_mode': core_assignment_mode,
        'seed': seed,
        'participants': [s['name'] for s in strategies],
        'core_simulation_results': result.get('core_simulation_results'),
        'core_simulation_heterogeneous': result.get('core_simulation_heterogeneous'),
        # Firestore-safe trace encoding (arrays-of-arrays are rejected otherwise).
        'core_simulation_config': encode_core_sim_traces(result.get('core_simulation_config')),
    }
    if reveal_at is not None:
        sim_doc['reveal_at'] = reveal_at
        sim_doc['hidden'] = True
    if schedule_id is not None:
        sim_doc['schedule_id'] = schedule_id
    db.collection('os_simulation_results').document(sim_id).set(to_firestore_safe(sim_doc))
    return True, None, sim_id


# Maps a schedule collection to the function that executes its tournaments. Used by
# the eager "run now, reveal later" dispatcher below.
_SCHEDULE_EXECUTORS = {
    'tournament_schedule': _execute_2player_scheduled_tournament,
    'nplayer_tournament_schedule': _execute_nplayer_scheduled_tournament,
    'os_simulation_schedule': _execute_os_simulation_scheduled,
}


def _run_scheduled_tournament_now(collection, schedule_id, name, config, reveal_at):
    """Compute a scheduled tournament immediately and record its outcome.

    The result document is written hidden until ``reveal_at`` (the schedule's
    ``scheduled_for``); we only track running/completed/failed status on the
    schedule doc here. Designed to run on a daemon thread so it can't hit the
    ~5-min web-request limit on PythonAnywhere free tier.
    """
    from firebase_admin import firestore as _fs
    from firebase_config import db

    executor = _SCHEDULE_EXECUTORS[collection]
    schedule_ref = db.collection(collection).document(schedule_id)
    try:
        schedule_ref.update({'status': 'running'})
        ok, err, result_id = executor(name, config, reveal_at=reveal_at, schedule_id=schedule_id)
        if ok:
            schedule_ref.update({
                'status': 'completed',
                'result_id': result_id,
                'executed_at': _fs.SERVER_TIMESTAMP,
            })
            app.logger.info(f"Scheduled tournament '{name}' computed -> result {result_id} (reveals at {reveal_at})")
        else:
            schedule_ref.update({'status': 'failed', 'error': err})
            app.logger.error(f"Scheduled tournament '{name}' failed: {err}")
    except Exception as exc:
        app.logger.exception(f"Scheduled tournament '{name}' raised: {exc}")
        try:
            schedule_ref.update({'status': 'failed', 'error': str(exc)})
        except Exception:
            pass


def _dispatch_scheduled_tournament(collection, schedule_id, name, config, reveal_at):
    """Run a scheduled tournament now: inline under the test sync flag, else on a
    background daemon thread (mirrors _start_tournament_job)."""
    if app.config.get('RUN_TOURNAMENTS_SYNC'):
        _run_scheduled_tournament_now(collection, schedule_id, name, config, reveal_at)
        return
    thread = threading.Thread(
        target=_run_scheduled_tournament_now,
        args=(collection, schedule_id, name, config, reveal_at),
        daemon=True,
        name=f'scheduled-tournament-{schedule_id}',
    )
    thread.start()


@app.route('/admin/run-due-scheduled-tournaments', methods=['POST'])
@admin_required
def admin_run_due_scheduled_tournaments():
    """Obsolete: scheduled tournaments now run immediately at schedule-creation
    time and reveal at their scheduled_for, so there is nothing to "run when due".
    Kept as a harmless no-op so any old admin UI button doesn't 404."""
    return jsonify({
        'success': True,
        'executed': [],
        'errors': [],
        'message': 'Scheduled tournaments now run immediately and reveal at their scheduled time; no manual run needed.',
    })


@app.route('/admin/schedule-tournament', methods=['POST'])
@admin_required
def admin_schedule_tournament():
    """Create a scheduled 1v1 tournament entry (admin only; no auto-run)."""
    try:
        from firebase_admin import firestore
        from firebase_config import db

        data = request.get_json(silent=True) or {}

        name = data.get('name')
        scheduled_for_raw = data.get('scheduled_for')

        if not name:
            return jsonify({'success': False, 'error': 'name is required'}), 400
        is_valid, error_message = validate_name(name, field_type='tournament name')
        if not is_valid:
            return jsonify({'success': False, 'error': error_message}), 400

        if not scheduled_for_raw:
            return jsonify({'success': False, 'error': 'scheduled_for is required'}), 400
        try:
            scheduled_for_dt = _parse_iso_datetime_utc(scheduled_for_raw)
        except Exception:
            return jsonify({'success': False, 'error': 'scheduled_for must be an ISO datetime string'}), 400

        allowed_config_fields = {
            'rounds',
            'seed',
            'selected_ids',
            'weights',
            'payoff_matrix',
            'modes',
            'discount_factor',
            'stochastic_prob',
        }

        tournament_config = {k: data[k] for k in allowed_config_fields if k in data}

        # --- Minimal server-side validation (must be real) ---
        if 'rounds' in tournament_config and tournament_config.get('rounds') is not None:
            rounds_val = tournament_config.get('rounds')
            if not isinstance(rounds_val, int) or isinstance(rounds_val, bool) or rounds_val <= 0:
                return jsonify({'success': False, 'error': 'rounds must be a positive integer'}), 400

        if 'selected_ids' in tournament_config and tournament_config.get('selected_ids') is not None:
            selected_ids = tournament_config.get('selected_ids')
            if not isinstance(selected_ids, list) or len(selected_ids) < 2:
                return jsonify({'success': False, 'error': 'selected_ids must be a list with at least 2 elements'}), 400

        schedule_doc = {
            'name': name,
            'scheduled_for': scheduled_for_dt,
            'status': 'scheduled',
            'created_at': firestore.SERVER_TIMESTAMP,
            'tournament_config': tournament_config,
        }

        doc_ref = db.collection('tournament_schedule').document()
        doc_ref.set(schedule_doc)

        # Run now, reveal later: compute immediately (off-request) and store the
        # result hidden until scheduled_for.
        _dispatch_scheduled_tournament(
            'tournament_schedule', doc_ref.id, name, tournament_config, scheduled_for_dt,
        )

        return jsonify({'success': True, 'schedule_id': doc_ref.id})

    except Exception as e:
        app.logger.error(f"Admin schedule 1v1 tournament error: {str(e)}")
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/admin/cancel-tournament/<schedule_id>', methods=['POST'])
@admin_required
def admin_cancel_tournament(schedule_id):
    """Cancel a scheduled 1v1 tournament entry (admin only)."""
    try:
        from firebase_admin import firestore
        from firebase_config import db
        from google.api_core.exceptions import NotFound

        schedule_id = sanitize_firestore_key(schedule_id)
        if not schedule_id:
            return jsonify({'success': False, 'error': 'Invalid schedule ID'}), 400

        db.collection('tournament_schedule').document(schedule_id).update({
            'status': 'canceled',
            'canceled_at': firestore.SERVER_TIMESTAMP,
        })

        return jsonify({'success': True, 'schedule_id': schedule_id, 'status': 'canceled'})

    except NotFound:
        return jsonify({'success': False, 'error': 'Schedule not found'}), 404

    except Exception as e:
        app.logger.error(f"Admin cancel 1v1 schedule error for {schedule_id}: {str(e)}")
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/api/tournament/schedule', methods=['GET'])
@limiter.limit("60 per minute")
def api_get_tournament_schedule():
    """Public list of upcoming scheduled 1v1 tournaments (no auth required)."""
    try:
        from firebase_admin import firestore
        from firebase_config import db
        from datetime import datetime, timezone

        now = datetime.now(timezone.utc)
        schedules = []
        # Avoid composite-index requirements by filtering in Python.
        ref = db.collection('tournament_schedule').order_by('scheduled_for', direction=firestore.Query.ASCENDING)
        for doc in ref.stream():
            item = doc.to_dict() or {}
            # Time-based "upcoming" (see N-player counterpart): results run now and
            # reveal at scheduled_for, so only future, non-canceled entries are listed.
            scheduled_for = item.get('scheduled_for')
            if item.get('status') == 'canceled':
                continue
            if not scheduled_for or scheduled_for <= now:
                continue

            raw_cfg = item.get('tournament_config')
            cfg = raw_cfg if isinstance(raw_cfg, dict) else {}
            public_cfg = {
                'rounds': cfg.get('rounds'),
                'modes': cfg.get('modes'),
            }

            schedules.append({
                'id': doc.id,
                'name': item.get('name', ''),
                # Always 'scheduled' to the public: these are upcoming reveals.
                'status': 'scheduled',
                'scheduled_for': _datetime_to_iso_z(item.get('scheduled_for')),
                'created_at': _datetime_to_iso_z(item.get('created_at')),
                'tournament_config': public_cfg,
            })

        return jsonify({'success': True, 'schedules': schedules})

    except Exception as e:
        return _server_error(e, 'api_get_tournament_schedule')


@app.route('/api/nplayer/tournament/<tournament_id>', methods=['GET'])
@limiter.limit("60 per minute")
def get_nplayer_tournament_details(tournament_id):
    """Get detailed N-player tournament results"""
    try:
        from firebase_config import db
        
        doc = db.collection('nplayer_tournament_results').document(tournament_id).get()
        
        if not doc.exists:
            return jsonify({'error': 'N-player tournament not found'}), 404

        tournament_data = doc.to_dict()

        # Locked until reveal time: don't leak scheduled results via a direct link.
        if not _is_revealed(tournament_data):
            return jsonify({'error': 'This tournament is not yet available'}), 404

        # Redact sensitive data for public view
        if 'participants' in tournament_data:
            for participant in tournament_data['participants']:
                participant.pop('player_email', None)
                participant.pop('player_name', None)
                participant.pop('code', None)
                participant.pop('user_id', None)

        # Redact PII from leaderboard/results entries
        if 'leaderboard' in tournament_data:
            for entry in tournament_data['leaderboard']:
                entry.pop('player_email', None)
                entry.pop('player_name', None)
                entry.pop('user_id', None)

        if 'results' in tournament_data:
            for entry in tournament_data['results']:
                entry.pop('player_email', None)
                entry.pop('player_name', None)
                entry.pop('user_id', None)

        tournament_data.pop('run_by', None)
        tournament_data.pop('run_by_email', None)
        tournament_data.pop('reveal_at', None)
        tournament_data.pop('hidden', None)
        tournament_data.pop('schedule_id', None)
        if not is_admin():
            _strip_seed(tournament_data)

        # Normalize created_at to JSON-safe format
        if 'created_at' in tournament_data and tournament_data['created_at'] is not None:
            created_at = tournament_data['created_at']
            if hasattr(created_at, 'isoformat'):
                tournament_data['created_at'] = created_at.isoformat()
            elif isinstance(created_at, (int, float)):
                tournament_data['created_at'] = created_at
        
        # Add tournament ID to response for traceability
        tournament_data['id'] = tournament_id
                    
        return jsonify({'success': True, 'tournament': tournament_data})
        
    except Exception as e:
        return _server_error(e, 'get_nplayer_tournament_details')


@app.route('/api/tournament/<tournament_id>', methods=['GET'])
@limiter.limit("60 per minute")
def get_tournament_details(tournament_id):
    """Get detailed tournament results"""
    try:
        from firebase_config import db
        
        doc = db.collection('tournament_results').document(tournament_id).get()
        
        if not doc.exists:
            return jsonify({'error': 'Tournament not found'}), 404

        tournament_data = doc.to_dict()

        # Locked until reveal time: don't leak scheduled results via a direct link.
        if not _is_revealed(tournament_data):
            return jsonify({'error': 'This tournament is not yet available'}), 404

        # Redact sensitive data for public view
        if 'participants' in tournament_data:
            for participant in tournament_data['participants']:
                participant.pop('player_email', None)
                participant.pop('player_name', None)
                participant.pop('code', None)
                participant.pop('user_id', None)

        # Redact PII from leaderboard entries
        if 'leaderboard' in tournament_data:
            for entry in tournament_data['leaderboard']:
                entry.pop('player_email', None)
                entry.pop('player_name', None)
                entry.pop('user_id', None)

        tournament_data.pop('run_by', None)
        tournament_data.pop('selected_ids', None)
        tournament_data.pop('reveal_at', None)
        tournament_data.pop('hidden', None)
        tournament_data.pop('schedule_id', None)
        if not is_admin():
            _strip_seed(tournament_data)

        # Normalize run_date to JSON-safe format
        if 'run_date' in tournament_data and tournament_data['run_date'] is not None:
            run_date = tournament_data['run_date']
            if hasattr(run_date, 'isoformat'):
                tournament_data['run_date'] = run_date.isoformat()
            elif isinstance(run_date, (int, float)):
                tournament_data['run_date'] = run_date

        # Add tournament ID to response for traceability
        tournament_data['id'] = tournament_id

        # Decode any Firestore-safe trace encoding for the embedded OS-sim tab (no-op otherwise).
        if tournament_data.get('core_simulation_config'):
            from firestore_utils import decode_core_sim_traces
            tournament_data['core_simulation_config'] = decode_core_sim_traces(tournament_data['core_simulation_config'])

        return jsonify({'success': True, 'tournament': tournament_data})

    except Exception as e:
        return _server_error(e, 'get_tournament_details')


@app.route('/admin/api/tournament/<tournament_id>', methods=['GET'])
@admin_required
def admin_get_tournament_details(tournament_id):
    """Get full tournament details including PII (admin only)"""
    try:
        from firebase_config import db
        
        doc = db.collection('tournament_results').document(tournament_id).get()
        
        if not doc.exists:
            return jsonify({'error': 'Tournament not found'}), 404
        
        tournament_data = doc.to_dict()

        # Return full data without redaction for admins
        # Normalize run_date to JSON-safe format
        if 'run_date' in tournament_data and tournament_data['run_date'] is not None:
            run_date = tournament_data['run_date']
            if hasattr(run_date, 'isoformat'):
                tournament_data['run_date'] = run_date.isoformat()
            elif isinstance(run_date, (int, float)):
                tournament_data['run_date'] = run_date

        # Admins see scheduled (still-hidden) results; expose reveal_at as a string.
        if tournament_data.get('reveal_at') is not None:
            tournament_data['reveal_at'] = _datetime_to_iso_z(tournament_data['reveal_at'])

        # Add tournament ID to response for traceability
        tournament_data['id'] = tournament_id

        # Decode any Firestore-safe trace encoding for the embedded OS-sim tab (no-op otherwise).
        if tournament_data.get('core_simulation_config'):
            from firestore_utils import decode_core_sim_traces
            tournament_data['core_simulation_config'] = decode_core_sim_traces(tournament_data['core_simulation_config'])

        return jsonify({'success': True, 'tournament': tournament_data})

    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/admin/api/tournament/<tournament_id>/export', methods=['GET'])
@admin_required
def admin_export_tournament(tournament_id):
    """Export tournament as standardized package (admin only)"""
    try:
        from firebase_config import db
        
        # Fetch tournament data
        doc = db.collection('tournament_results').document(tournament_id).get()
        
        if not doc.exists:
            return jsonify({'error': 'Tournament not found'}), 404
        
        tournament_data = doc.to_dict()
        
        # Parse query parameters with defaults
        redact = request.args.get('redact', '0') == '1'
        include_code = request.args.get('include_code', '1') == '1'
        include_pii = request.args.get('include_pii', '0') == '1'
        download = request.args.get('download', '0') == '1'
        
        # Build tournament package
        package = build_tournament_package(
            tournament_data,
            tournament_id=tournament_id,
            redact=redact,
            include_code=include_code,
            include_pii=include_pii
        )
        
        # Extract package hash for audit logging
        package_sha256 = package['integrity']['package_sha256']
        
        # Log audit event
        context = get_request_context(request)
        log_audit_event(
            action='tournament_exported',
            actor_uid=session['user']['uid'],
            actor_email=session['user']['email'],
            actor_role=session['user'].get('role', 'admin'),
            remote_ip=context['remote_ip'],
            user_agent=context['user_agent'],
            success=True,
            metadata={
                'tournament_id': tournament_id,
                'package_sha256': package_sha256,
                'redact': redact,
                'include_code': include_code,
                'include_pii': include_pii
            }
        )
        
        # Return package as JSON with optional download header
        response = jsonify(package)
        if download:
            # Sanitize tournament name for filename
            safe_name = ''.join(c if c.isalnum() or c in '-_' else '_' for c in tournament_data.get('name', 'tournament')[:50])
            filename = f"{safe_name}_{tournament_id[:8]}.json"
            response.headers['Content-Disposition'] = f'attachment; filename="{filename}"'
        return response, 200
        
    except Exception as e:
        # Sanitize error message for admin endpoint (log details but return generic message)
        app.logger.error(f"Admin export error for tournament {tournament_id}: {str(e)}")
        return jsonify({'error': 'Failed to export tournament'}), 500


@app.route('/api/tournament/<tournament_id>/export', methods=['GET'])
@limiter.limit("60 per minute")
def public_export_tournament(tournament_id):
    """Export tournament as redacted package (public, no auth required)"""
    try:
        from firebase_config import db
        
        # Fetch tournament data
        doc = db.collection('tournament_results').document(tournament_id).get()
        
        if not doc.exists:
            return jsonify({'error': 'Tournament not found'}), 404

        tournament_data = doc.to_dict()

        # Locked until reveal time: don't leak scheduled results via export.
        if not _is_revealed(tournament_data):
            return jsonify({'error': 'This tournament is not yet available'}), 404

        # Check for download parameter
        download = request.args.get('download', '0') == '1'

        # Always enforce redaction for public endpoint (ignore query params).
        # Seeds are admin-only, so leave them out before the package (and its hash) is built.
        _strip_seed(tournament_data)
        package = build_tournament_package(
            tournament_data,
            tournament_id=tournament_id,
            redact=True,
            include_code=False,
            include_pii=False
        )
        
        # Return package as JSON (no audit logging for public endpoint)
        response = jsonify(package)
        if download:
            # Sanitize tournament name for filename
            safe_name = ''.join(c if c.isalnum() or c in '-_' else '_' for c in tournament_data.get('name', 'tournament')[:50])
            filename = f"{safe_name}_{tournament_id[:8]}.json"
            response.headers['Content-Disposition'] = f'attachment; filename="{filename}"'
        return response, 200
        
    except Exception as e:
        # Use generic error message for public endpoint to avoid leaking internals
        app.logger.error(f"Public export error for tournament {tournament_id}: {str(e)}")
        return jsonify({'error': 'Failed to export tournament'}), 500


@app.route('/admin/api/nplayer/tournament/<tournament_id>/export', methods=['GET'])
@admin_required
def admin_export_nplayer_tournament(tournament_id):
    """Export N-player tournament as standardized package (admin only)"""
    try:
        from firebase_config import db
        
        # Fetch N-player tournament data
        doc = db.collection('nplayer_tournament_results').document(tournament_id).get()
        
        if not doc.exists:
            return jsonify({'error': 'N-player tournament not found'}), 404
        
        tournament_data = doc.to_dict()
        
        # Parse query parameters with defaults
        redact = request.args.get('redact', '0') == '1'
        include_code = request.args.get('include_code', '1') == '1'
        include_pii = request.args.get('include_pii', '0') == '1'
        download = request.args.get('download', '0') == '1'
        
        # Build N-player tournament package (using same builder as 2-player)
        # The builder will detect format='n-player' from tournament_data
        package = build_tournament_package(
            tournament_data,
            tournament_id=tournament_id,
            redact=redact,
            include_code=include_code,
            include_pii=include_pii
        )
        
        # Extract package hash for audit logging
        package_sha256 = package['integrity']['package_sha256']
        
        # Log audit event
        context = get_request_context(request)
        log_audit_event(
            action='nplayer_tournament_exported',
            actor_uid=session['user']['uid'],
            actor_email=session['user']['email'],
            actor_role=session['user'].get('role', 'admin'),
            remote_ip=context['remote_ip'],
            user_agent=context['user_agent'],
            success=True,
            metadata={
                'tournament_id': tournament_id,
                'package_sha256': package_sha256,
                'redact': redact,
                'include_code': include_code,
                'include_pii': include_pii
            }
        )
        
        # Return package as JSON with optional download header
        response = jsonify(package)
        if download:
            # Sanitize tournament name for filename
            safe_name = ''.join(c if c.isalnum() or c in '-_' else '_' for c in tournament_data.get('name', 'tournament')[:50])
            filename = f"{safe_name}_nplayer_{tournament_id[:8]}.json"
            response.headers['Content-Disposition'] = f'attachment; filename="{filename}"'
        return response, 200
        
    except Exception as e:
        # Sanitize error message for admin endpoint (log details but return generic message)
        app.logger.error(f"Admin N-player export error for tournament {tournament_id}: {str(e)}")
        return jsonify({'error': 'Failed to export N-player tournament'}), 500


@app.route('/admin/api/tournament/<tournament_id>/delete', methods=['POST'])
@admin_required
def admin_delete_tournament(tournament_id):
    """Delete a tournament result permanently (admin only)"""
    try:
        from firebase_config import db
        
        # Sanitize tournament ID
        tournament_id = sanitize_firestore_key(tournament_id)
        if not tournament_id:
            return jsonify({'error': 'Invalid tournament ID'}), 400
        
        # Get confirmation from request body (silent=True prevents BadRequest exception)
        data = request.get_json(silent=True)
        if not data:
            return jsonify({'error': 'Request body required with confirm_id field'}), 400
        
        confirm_id = data.get('confirm_id', '')
        if confirm_id != tournament_id:
            return jsonify({'error': 'Confirmation ID does not match tournament ID'}), 400
        
        # Fetch tournament document
        doc_ref = db.collection('tournament_results').document(tournament_id)
        doc = doc_ref.get()
        
        if not doc.exists:
            return jsonify({'error': 'Tournament not found'}), 404
        
        tournament_data = doc.to_dict()
        
        # Log audit event before deletion
        context = get_request_context(request)
        log_audit_event(
            action='tournament_deleted',
            actor_uid=session['user']['uid'],
            actor_email=session['user']['email'],
            actor_role=session['user'].get('role', 'admin'),
            remote_ip=context['remote_ip'],
            user_agent=context['user_agent'],
            success=True,
            metadata={
                'tournament_id': tournament_id,
                'tournament_name': tournament_data.get('name', 'Unknown'),
                'participant_count': tournament_data.get('participant_count', 0),
                'total_matches': tournament_data.get('total_matches', 0),
                'package_inputs_hash': tournament_data.get('package_inputs_hash', 'N/A')
            }
        )
        
        # Delete the document
        doc_ref.delete()
        
        return jsonify({
            'success': True,
            'deleted': True,
            'tournament_id': tournament_id,
            'message': 'Tournament deleted successfully'
        }), 200
        
    except Exception as e:
        app.logger.error(f"Admin delete error for tournament {tournament_id}: {str(e)}")
        return jsonify({'error': 'Failed to delete tournament'}), 500


@app.route('/admin/api/nplayer/tournament/<tournament_id>/delete', methods=['POST'])
@admin_required
def admin_delete_nplayer_tournament(tournament_id):
    """Delete an N-player tournament result permanently (admin only)"""
    try:
        from firebase_config import db
        
        # Sanitize tournament ID
        tournament_id = sanitize_firestore_key(tournament_id)
        if not tournament_id:
            return jsonify({'error': 'Invalid tournament ID'}), 400
        
        # Get confirmation from request body (silent=True prevents BadRequest exception)
        data = request.get_json(silent=True)
        if not data:
            return jsonify({'error': 'Request body required with confirm_id field'}), 400
        
        confirm_id = data.get('confirm_id', '')
        if confirm_id != tournament_id:
            return jsonify({'error': 'Confirmation ID does not match tournament ID'}), 400
        
        # Fetch tournament document
        doc_ref = db.collection('nplayer_tournament_results').document(tournament_id)
        doc = doc_ref.get()
        
        if not doc.exists:
            return jsonify({'error': 'N-player tournament not found'}), 404
        
        tournament_data = doc.to_dict()
        
        # Log audit event before deletion
        context = get_request_context(request)
        log_audit_event(
            action='nplayer_tournament_deleted',
            actor_uid=session['user']['uid'],
            actor_email=session['user']['email'],
            actor_role=session['user'].get('role', 'admin'),
            remote_ip=context['remote_ip'],
            user_agent=context['user_agent'],
            success=True,
            metadata={
                'tournament_id': tournament_id,
                'tournament_name': tournament_data.get('name', 'Unknown'),
                'participant_count': tournament_data.get('participant_count', 0),
                'total_matches': tournament_data.get('total_matches', 0),
                'package_inputs_hash': tournament_data.get('package_inputs_hash', 'N/A')
            }
        )
        
        # Delete the document
        doc_ref.delete()
        
        return jsonify({
            'success': True,
            'deleted': True,
            'tournament_id': tournament_id,
            'message': 'N-player tournament deleted successfully'
        }), 200
        
    except Exception as e:
        app.logger.error(f"Admin delete error for N-player tournament {tournament_id}: {str(e)}")
        return jsonify({'error': 'Failed to delete N-player tournament'}), 500


@app.route('/admin/api/os-simulation/<sim_id>/delete', methods=['POST'])
@admin_required
def admin_delete_os_simulation(sim_id):
    """Delete a standalone OS simulation result permanently (admin only)."""
    try:
        from firebase_config import db

        sim_id = sanitize_firestore_key(sim_id)
        if not sim_id:
            return jsonify({'error': 'Invalid simulation ID'}), 400

        data = request.get_json(silent=True)
        if not data:
            return jsonify({'error': 'Request body required with confirm_id field'}), 400

        confirm_id = data.get('confirm_id', '')
        if confirm_id != sim_id:
            return jsonify({'error': 'Confirmation ID does not match simulation ID'}), 400

        doc_ref = db.collection('os_simulation_results').document(sim_id)
        doc = doc_ref.get()
        if not doc.exists:
            return jsonify({'error': 'OS simulation not found'}), 404

        sim_data = doc.to_dict()

        context = get_request_context(request)
        log_audit_event(
            action='os_simulation_deleted',
            actor_uid=session['user']['uid'],
            actor_email=session['user']['email'],
            actor_role=session['user'].get('role', 'admin'),
            remote_ip=context['remote_ip'],
            user_agent=context['user_agent'],
            success=True,
            metadata={
                'simulation_id': sim_id,
                'simulation_name': sim_data.get('name', 'Unknown'),
                'scheduler': sim_data.get('scheduler', 'Unknown'),
                'num_cores': sim_data.get('num_cores', 0),
            }
        )

        doc_ref.delete()

        return jsonify({
            'success': True,
            'deleted': True,
            'simulation_id': sim_id,
            'message': 'OS simulation deleted successfully'
        }), 200

    except Exception as e:
        app.logger.error(f"Admin delete error for OS simulation {sim_id}: {str(e)}")
        return jsonify({'error': 'Failed to delete OS simulation'}), 500


@app.route('/admin/api/tournament/import', methods=['POST'])
@admin_required
def admin_import_tournament():
    """Import and optionally replay tournament package (admin only)"""
    try:
        from firebase_admin import firestore
        from firebase_config import db
        from tournament_package import validate_tournament_package, extract_run_config_from_package
        import uuid
        
        data = request.get_json()
        
        if not data or 'package' not in data:
            return jsonify({'error': 'Package is required'}), 400
        
        package = data['package']
        mode = data.get('mode', 'validate')  # Default to validate mode
        
        # Validate mode parameter
        if mode not in ['validate', 'replay']:
            return jsonify({'error': f"Invalid mode: '{mode}'. Must be 'validate' or 'replay'"}), 400
        
        # --- VALIDATE MODE ---
        if mode == 'validate':
            # Validate package
            is_valid, error_message = validate_tournament_package(package)
            
            # Extract package SHA-256
            package_sha256 = package.get('integrity', {}).get('package_sha256', '')
            
            if is_valid:
                return jsonify({
                    'valid': True,
                    'errors': [],
                    'package_sha256': package_sha256
                }), 200
            else:
                return jsonify({
                    'valid': False,
                    'errors': [error_message],
                    'package_sha256': package_sha256
                }), 200
        
        # --- REPLAY MODE ---
        if mode == 'replay':
            # First validate package
            is_valid, error_message = validate_tournament_package(package)
            
            if not is_valid:
                return jsonify({
                    'valid': False,
                    'errors': [error_message]
                }), 400
            
            # Detect tournament format (2-player vs N-player)
            tournament_format = package.get('format', '2-player')
            
            # Route to appropriate replay logic based on format
            if tournament_format == 'n-player':
                return _replay_nplayer_tournament(package, db)
            else:
                return _replay_2player_tournament(package, db)
        
    except ValueError as e:
        # ValueError typically comes from validation or expected checks
        # Safe to return specific error message
        app.logger.warning(f"Import validation error: {str(e)}")
        return jsonify({'error': str(e)}), 400
    
    except KeyError as e:
        # KeyError suggests missing required field - could be validation issue
        app.logger.warning(f"Import missing field error: {str(e)}")
        return jsonify({'error': f'Invalid package structure: missing required field'}), 400
    
    except Exception as e:
        # Unexpected errors - log full details but return generic message
        app.logger.error(f"Import unexpected error: {str(e)}", exc_info=True)
        return jsonify({'error': 'Failed to import tournament. Please check package validity.'}), 500


def _replay_nplayer_tournament(package, db):
    """Helper function to replay N-player tournament from package (stub - not yet implemented)"""
    return jsonify({
        'error': 'N-player tournament replay is not yet implemented. Please use 2-player tournament replay.'
    }), 501


def _replay_2player_tournament(package, db):
    """Helper function to replay 2-player tournament from package"""
    from firebase_admin import firestore
    import uuid
    from tournament_package import extract_run_config_from_package
    
    try:
        # Extract configuration from package
        config = extract_run_config_from_package(package)
        
        # Build strategies list from package participants
        strategies = []
        for participant in package['participants']:
            # Skip participants without code (redacted packages)
            if 'code' not in participant or participant['code'] is None:
                return jsonify({'error': 'Cannot replay package without strategy code'}), 400
            
            # Validate code safety
            code = participant['code']
            safe, safety_error = is_safe_code(code)
            if not safe:
                return jsonify({
                    'error': f"Unsafe code in participant '{participant['label']}': {safety_error}"
                }), 400
            
            strategies.append({
                'name': participant['label'],
                'code': code,
                'player_email': participant.get('email') or 'replayed@system.local',
                'player_name': participant.get('display_name') or f"Replayed_{participant['label']}",
                'user_id': participant['stable_id']
            })
        
        if len(strategies) < 2:
            return jsonify({'error': 'At least 2 strategies with code required to replay tournament'}), 400
        
        # Extract tournament configuration
        tournament_name = config['name']
        rounds = config.get('rounds') or 200
        modes = config['modes']
        discount_factor = config.get('discount_factor') or 0.95
        stochastic_prob = config.get('stochastic_prob') or 0.995
        payoff_matrix = config['payoff_matrix']
        weights = config['weights']
        
        # Extract seed for determinism
        seed_info = config.get('seed_info')
        tournament_seed = seed_info.get('tournament_seed') if seed_info else None
        
        # Run tournament engine
        app.logger.info(f"Replaying tournament '{tournament_name}' with {len(strategies)} strategies")
        tournament_result = round_robin_tournament(
            strategies,
            rounds,
            payoff_matrix,
            modes=modes,
            discount_factor=discount_factor,
            stochastic_prob=stochastic_prob,
            weights=weights,
            seed=tournament_seed
        )
        
        # Check if tournament ran successfully
        if 'error' in tournament_result:
            return jsonify({'error': f"Tournament failed: {tournament_result['error']}"}), 500
        
        # Extract winner from leaderboard (first place)
        leaderboard = tournament_result['leaderboard']
        winner = leaderboard[0]['name'] if leaderboard else 'Unknown'
        
        # Store result in Firestore with new tournament_id
        new_tournament_id = str(uuid.uuid4())
        
        tournament_doc = {
            'name': tournament_name,
            'rounds': rounds,
            'modes': modes,
            'discount_factor': discount_factor,
            'stochastic_prob': stochastic_prob,
            'payoff_matrix': payoff_matrix,
            'weights': weights,
            'seed_info': seed_info,
            'participants': strategies,
            'winner': winner,
            'leaderboard': leaderboard,
            'matches': tournament_result.get('matches', []),
            'total_matches': tournament_result['total_matches'],
            'participant_count': len(strategies),
            'run_date': firestore.SERVER_TIMESTAMP,
            'run_by': session['user']['uid'],
            'replayed_from_package': True,
            'original_package_sha256': package['integrity']['package_sha256'],
            # Core-sim fields (not used in replay but kept for schema consistency)
            'core_simulation_config': None,
            'core_simulation_results': None
        }
        
        db.collection('tournament_results').document(new_tournament_id).set(tournament_doc)
        
        # Log audit event
        context = get_request_context(request)
        log_audit_event(
            action='tournament_replayed',
            actor_uid=session['user']['uid'],
            actor_email=session['user']['email'],
            actor_role=session['user'].get('role', 'admin'),
            remote_ip=context['remote_ip'],
            user_agent=context['user_agent'],
            success=True,
            metadata={
                'tournament_id': new_tournament_id,
                'package_sha256': package['integrity']['package_sha256'],
                'original_tournament_id': package.get('source', {}).get('tournament_id'),
                'tournament_name': tournament_name,
                'participant_count': len(strategies)
            }
        )
        
        # Return success with results
        return jsonify({
            'success': True,
            'tournament_id': new_tournament_id,
            'winner': winner,
            'leaderboard': leaderboard
        }), 200
        
    except ValueError as e:
        # ValueError typically comes from validation or expected checks
        app.logger.warning(f"Replay validation error: {str(e)}")
        return jsonify({'error': str(e)}), 400
    
    except Exception as e:
        # Unexpected errors
        app.logger.error(f"Replay unexpected error: {str(e)}", exc_info=True)
        return jsonify({'error': 'Failed to replay tournament. Please check package validity.'}), 500


@app.route('/admin/api/logs', methods=['GET'])
@admin_required
def admin_get_logs():
    """Get recent log tail with redaction (admin only)"""
    import re
    
    try:
        # Parse lines parameter with default 200, max 500
        lines_param = request.args.get('lines', '200')
        try:
            lines = int(lines_param)
        except (ValueError, TypeError):
            lines = 200
        
        # Enforce max limit
        lines = min(lines, 500)
        
        # Parse redact parameter (default 1 = redact enabled, 0 = show identities)
        redact_param = request.args.get('redact', '1')
        try:
            redact_enabled = int(redact_param) != 0
        except (ValueError, TypeError):
            redact_enabled = True  # Default to redaction enabled
        
        log_file_path = os.path.join('logs', 'app.log')
        
        # Check if log file exists
        if not os.path.exists(log_file_path):
            return jsonify({
                'success': False,
                'error': 'Log file does not exist'
            })
        
        try:
            # Read with byte limit (64KB max)
            MAX_BYTES = 64 * 1024  # 64KB
            
            with open(log_file_path, 'r', encoding='utf-8', errors='replace') as f:
                # Seek to end and work backwards
                f.seek(0, os.SEEK_END)
                file_size = f.tell()
                
                # Determine how much to read (min of file size and MAX_BYTES)
                read_size = min(file_size, MAX_BYTES)
                
                # Seek to position to start reading
                f.seek(max(0, file_size - read_size))
                
                # Read content
                content = f.read(read_size)
                
                # Split into lines and take last N lines
                log_lines = content.split('\n')
                
                # If we didn't start at beginning, first line might be partial
                if file_size > read_size and log_lines:
                    log_lines = log_lines[1:]
                
                # Take last N lines
                log_lines = log_lines[-lines:]
                
                # Apply redaction based on redact parameter
                processed_lines = []
                for line in log_lines:
                    # Conditionally redact emails
                    if redact_enabled:
                        # Redact emails: word@word.word -> ***@***.***
                        line = re.sub(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b', '***@***.***', line)
                    
                    # ALWAYS redact long alphanumeric tokens (40+ chars) - security tokens, API keys, etc.
                    line = re.sub(r'\b[A-Za-z0-9]{40,}\b', '***TOKEN***', line)
                    
                    processed_lines.append(line)
                
                return jsonify({
                    'success': True,
                    'logs': processed_lines,
                    'redacted': redact_enabled
                })
        
        except PermissionError:
            return jsonify({
                'success': False,
                'error': 'Permission denied reading log file'
            })
        except Exception as e:
            return jsonify({
                'success': False,
                'error': f'Error reading log file: {str(e)}'
            })
    
    except Exception as e:
        return jsonify({
            'success': False,
            'error': f'Internal error: {str(e)}'
        })


@app.route('/admin/api/audit-events', methods=['GET'])
@admin_required
def admin_get_audit_events():
    """Get recent audit events from Firestore (admin only)"""
    try:
        from firebase_admin import firestore
        from firebase_config import db
        
        # Parse limit parameter (default 100, max 500)
        limit_param = request.args.get('limit', '100')
        try:
            limit = int(limit_param)
        except (ValueError, TypeError):
            limit = 100
        
        # Enforce max limit
        limit = min(limit, 500)
        
        # Parse action filter (optional)
        action_filter = request.args.get('action', '').strip()
        
        # Query audit events collection
        query = db.collection('audit_events')
        
        # Apply action filter if provided
        if action_filter:
            query = query.where('action', '==', action_filter)
        
        # Order by timestamp descending and limit
        query = query.order_by('timestamp', direction=firestore.Query.DESCENDING).limit(limit)
        
        # Fetch events
        events = []
        for doc in query.stream():
            event_data = doc.to_dict()
            event_data['id'] = doc.id
            
            # Convert Firestore timestamp to ISO string
            if 'timestamp' in event_data and hasattr(event_data['timestamp'], 'isoformat'):
                event_data['timestamp'] = event_data['timestamp'].isoformat() + 'Z'
            
            events.append(event_data)
        
        return jsonify({
            'success': True,
            'events': events,
            'count': len(events)
        })
    
    except Exception as e:
        app.logger.error(f"Error retrieving audit events: {str(e)}")
        return jsonify({
            'success': False,
            'error': f'Error retrieving audit events: {str(e)}'
        }), 500


def _recover_stale_tournament_jobs():
    """Mark abandoned async tournament jobs as failed.

    Scheduled tournaments no longer need a background runner -- they compute at
    schedule-creation time and reveal at their scheduled_for (see
    _dispatch_scheduled_tournament). This periodic task only protects the separate
    manual async-run path: a free-tier worker can be recycled mid-run, leaving a
    'tournament_jobs' entry stuck in 'queued'/'running' forever (the UI would poll
    it indefinitely). Mark such jobs failed once their heartbeat is too old.
    """
    from firebase_admin import firestore as _fs
    from firebase_config import db
    from datetime import datetime, timezone, timedelta

    now = datetime.now(timezone.utc)
    try:
        cutoff = now - timedelta(seconds=TOURNAMENT_JOB_TIMEOUT_SECONDS)
        for status in ('queued', 'running'):
            for doc in db.collection('tournament_jobs').where('status', '==', status).stream():
                d = doc.to_dict()
                updated = d.get('updated_at')
                if updated is not None and updated < cutoff:
                    doc.reference.update({
                        'status': 'failed',
                        'error': 'Worker timed out or was recycled before the tournament finished.',
                        'updated_at': _fs.SERVER_TIMESTAMP,
                    })
                    app.logger.warning(f"Marked stale tournament job {doc.id} as failed")
    except Exception as e:
        app.logger.error(f"Stale tournament-job recovery error: {e}")


def _scheduler_loop():
    import time
    while True:
        time.sleep(60)
        try:
            _recover_stale_tournament_jobs()
        except Exception as e:
            app.logger.error(f"Scheduler loop error: {e}")


import threading as _threading
_scheduler_thread = _threading.Thread(target=_scheduler_loop, daemon=True, name='tournament-job-recovery')
_scheduler_thread.start()


if __name__ == '__main__':
    # Environment-based debug mode
    # Default to False for production safety
    # Set FLASK_DEBUG=True environment variable to enable debug mode
    debug_mode = os.environ.get('FLASK_DEBUG', 'False') == 'True'
    
    if debug_mode:
        print("WARNING: Debug mode is ENABLED. Only use this in development!")
        print("Set FLASK_DEBUG=False or remove the variable for production.")
    else:
        print("Debug mode is disabled (production-safe)")
    
    host = '127.0.0.1'
    port = 5000
    print(f"Starting server on http://{host}:{port}")
    app.run(host=host, port=port, debug=debug_mode)