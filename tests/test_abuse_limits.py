"""Abuse / overload protection on the website (review of Oct 2026).

Covers: real client IP behind the proxy, JSON 429 replies, per-route limits, the 30 s listing
cache, result-draft caps, the pending-signup cap, and generic 500 messages. Firestore is mocked;
the rate limiter is switched on for these tests only.
"""
from unittest.mock import MagicMock

import pytest

import app as hub
import firebase_config

pytestmark = pytest.mark.security

STRATEGY_CODE = "def t(last_moves, my_history, opponents_histories, meta):\n    return 'C'"


@pytest.fixture
def limited(app_instance, monkeypatch):
    """Test client with the rate limiter ON and fresh counters, plus an empty cache."""
    hub.limiter.enabled = True
    hub.limiter.reset()
    hub._LIST_CACHE.clear()
    monkeypatch.setattr(hub, 'HUB_API_TOKEN', 'class-token')
    with app_instance.test_client() as c:
        yield c
    hub.limiter.reset()
    hub._LIST_CACHE.clear()
    hub.limiter.enabled = False


def _db(monkeypatch):
    db = MagicMock()
    monkeypatch.setattr(firebase_config, 'db', db)
    return db


def _login(c, uid='student-1'):
    with c.session_transaction() as s:
        s['user'] = {'uid': uid, 'email': f'{uid}@example.edu', 'display_name': uid, 'role': 'student'}


def _ip(addr):
    return {'environ_base': {'REMOTE_ADDR': addr}}


# --- 429 replies --------------------------------------------------------------------------

def test_rate_limited_reply_is_json_with_retry_after(limited):
    codes = [limited.post('/auth/verify', json={}, **_ip('198.51.100.1')).status_code for _ in range(11)]
    assert codes[:10] == [401] * 10 and codes[10] == 429
    r = limited.post('/auth/verify', json={}, **_ip('198.51.100.1'))
    assert r.status_code == 429 and r.is_json
    assert 'try again' in r.get_json()['error'] and int(r.headers['Retry-After']) > 0


def test_login_limit_is_per_client_ip(limited):
    for _ in range(10):
        limited.post('/auth/verify', json={}, **_ip('198.51.100.1'))
    assert limited.post('/auth/verify', json={}, **_ip('198.51.100.1')).status_code == 429
    # A different student (different IP) is unaffected.
    assert limited.post('/auth/verify', json={}, **_ip('198.51.100.2')).status_code == 401


def test_proxyfix_reads_the_forwarded_client_ip(limited, monkeypatch):
    """Behind the host's proxy every request comes from the proxy address; with ProxyFix the
    forwarded client IP decides the bucket, so one spammer can't lock everyone out."""
    from werkzeug.middleware.proxy_fix import ProxyFix
    monkeypatch.setattr(hub.app, 'wsgi_app', ProxyFix(hub.app.wsgi_app, x_for=1))
    proxy = {'REMOTE_ADDR': '10.0.0.1'}
    for _ in range(10):
        limited.post('/auth/verify', json={}, environ_base=proxy,
                     headers={'X-Forwarded-For': '203.0.113.5'})
    blocked = limited.post('/auth/verify', json={}, environ_base=proxy,
                           headers={'X-Forwarded-For': '203.0.113.5'})
    other = limited.post('/auth/verify', json={}, environ_base=proxy,
                         headers={'X-Forwarded-For': '203.0.113.6'})
    assert blocked.status_code == 429 and other.status_code == 401


# --- strategy save ------------------------------------------------------------------------

def test_sixth_save_in_a_minute_is_refused(limited, monkeypatch):
    db = _db(monkeypatch)
    db.collection.return_value.stream.return_value = []
    _login(limited)
    codes = [limited.post('/save-tournament-strategy', json={'name': 'my bot', 'code': STRATEGY_CODE}).status_code
             for _ in range(6)]
    assert codes == [200] * 5 + [429]


def test_save_failure_does_not_leak_internal_error_text(limited, monkeypatch):
    db = _db(monkeypatch)
    db.collection.side_effect = RuntimeError('projects/secret-project/databases/(default) unavailable')
    _login(limited)
    r = limited.post('/save-tournament-strategy', json={'name': 'my bot', 'code': STRATEGY_CODE})
    assert r.status_code == 500
    assert 'secret-project' not in r.get_data(as_text=True)
    assert r.get_json()['error'].startswith('Something went wrong')


# --- listing cache ------------------------------------------------------------------------

def test_strategy_list_is_served_from_cache_and_cleared_by_a_save(limited, monkeypatch):
    db = _db(monkeypatch)
    doc = MagicMock(id='s1')
    doc.to_dict.return_value = {'name': 'tft', 'code': STRATEGY_CODE}
    db.collection.return_value.stream.return_value = [doc]
    auth = {'Authorization': 'Bearer class-token', 'X-IPD-App-Version': '1.4.0'}

    first = limited.get('/api/strategies', headers=auth)
    second = limited.get('/api/strategies', headers=auth)
    assert first.status_code == second.status_code == 200 and first.data == second.data
    assert db.collection.return_value.stream.call_count == 1          # second call: no Firestore read

    assert limited.get('/api/strategies').status_code == 401          # the cache never skips the token

    _login(limited)
    assert limited.post('/save-tournament-strategy', json={'name': 'mine', 'code': STRATEGY_CODE}).status_code == 200
    reads_before = db.collection.return_value.stream.call_count
    limited.get('/api/strategies', headers=auth)
    assert db.collection.return_value.stream.call_count == reads_before + 1   # cache was cleared


# --- result drafts ------------------------------------------------------------------------

def _drafts_db(monkeypatch, pending_by_ip):
    db = _db(monkeypatch)
    drafts = MagicMock()
    db.collection.return_value = drafts

    def where(field, op, value):
        q = MagicMock()
        n = 0 if field == 'created_at' else pending_by_ip.get(value, 0)
        q.limit.return_value.stream.return_value = [MagicMock()] * n
        return q
    drafts.where.side_effect = where
    drafts.limit.return_value.stream.return_value = []
    drafts.add.return_value = (None, MagicMock(id='draft-1'))
    return drafts


def test_one_sender_cannot_fill_the_draft_queue(limited, monkeypatch):
    drafts = _drafts_db(monkeypatch, {'198.51.100.7': 10})
    pkg = {'name': 'T', 'kind': '1v1', 'result': {'leaderboard': []}}
    auth = {'Authorization': 'Bearer class-token', 'X-IPD-App-Version': '1.4.1'}
    full = limited.post('/api/result-draft', json=pkg, headers=auth, **_ip('198.51.100.7'))
    assert full.status_code == 429 and 'too many unpublished' in full.get_json()['error']
    ok = limited.post('/api/result-draft', json=pkg, headers=auth, **_ip('198.51.100.8'))
    assert ok.status_code == 200 and ok.get_json()['draft_id'] == 'draft-1'
    stored = drafts.add.call_args[0][0]
    assert stored['source_ip'] == '198.51.100.8'


def test_result_draft_needs_app_141_and_is_trimmed(limited, monkeypatch):
    drafts = _drafts_db(monkeypatch, {})
    match = {'player_a': 'a', 'player_b': 'b', 'winner': 'A', 'a_points': 3, 'b_points': 1,
             'rounds_detail': [{'round': 1}] * 2000, 'mode_results': [{'rounds_detail': []}]}
    pkg = {'name': 'T', 'kind': '1v1', 'result': {'leaderboard': [], 'matches': [match] * 100}}
    old = {'Authorization': 'Bearer class-token', 'X-IPD-App-Version': '1.4.0'}
    r = limited.post('/api/result-draft', json=pkg, headers=old, **_ip('198.51.100.20'))
    assert r.status_code == 426 and '1.4.1' in r.get_json()['error']   # not a bare 413
    new = {**old, 'X-IPD-App-Version': '1.4.1'}
    r = limited.post('/api/result-draft', json=pkg, headers=new, **_ip('198.51.100.20'))
    assert r.status_code == 200                                         # well over 256 KB
    stored = drafts.add.call_args[0][0]['result']['matches'][0]
    assert stored == {'player_a': 'a', 'player_b': 'b', 'winner': 'A', 'a_points': 3, 'b_points': 1}


# --- sign-up queue ------------------------------------------------------------------------

def test_pending_signup_queue_is_capped(limited, monkeypatch):
    monkeypatch.setenv('MAX_PENDING_SIGNUPS', '2')
    db = _db(monkeypatch)
    q = db.collection.return_value
    q.where.return_value.where.return_value.limit.return_value.stream.return_value = []   # no request for this email
    q.where.return_value.limit.return_value.stream.return_value = [MagicMock(), MagicMock()]  # 2 already pending
    r = limited.post('/auth/signup-request', json={'email': 'new.student@players.example.edu'}, **_ip('198.51.100.9'))
    assert r.status_code == 429 and 'waiting for approval' in r.get_json()['error']
    q.document.return_value.set.assert_not_called()
