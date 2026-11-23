"""Strategy snapshots (freeze submissions for judging) and the minimum app version."""
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest

import app as hub
import auth_utils
import firebase_config

pytestmark = pytest.mark.security

TOKEN = {'Authorization': 'Bearer class-token'}
NEW = {**TOKEN, 'X-IPD-App-Version': '1.4.0'}
WHEN = datetime(2026, 10, 23, 18, 0, tzinfo=timezone.utc)


def _doc(doc_id, data, exists=True):
    d = MagicMock()
    d.id, d.exists = doc_id, exists
    d.to_dict.return_value = dict(data)
    return d


@pytest.fixture
def api(client, monkeypatch):
    monkeypatch.setattr(hub, 'HUB_API_TOKEN', 'class-token')
    return client


@pytest.mark.parametrize('headers, ok', [
    (TOKEN, False),                                       # apps before 1.3 send no version
    ({**TOKEN, 'X-IPD-App-Version': '1.2.0'}, False),
    ({**TOKEN, 'X-IPD-App-Version': '1.3.0'}, False),
    ({**TOKEN, 'X-IPD-App-Version': '1.3.1'}, False),
    ({**TOKEN, 'X-IPD-App-Version': '1.4.0'}, True),
    ({**TOKEN, 'X-IPD-App-Version': '1.10.2'}, True),     # compared as numbers, not text
])
def test_old_apps_are_refused(api, monkeypatch, headers, ok):
    monkeypatch.setattr(firebase_config, 'db', None)
    resp = api.get('/api/strategies', headers=headers)
    if ok:
        assert resp.status_code == 200
    else:
        assert resp.status_code == 426
        assert 'Download version 1.4.0' in resp.get_json()['error']


def test_wrong_token_is_still_401_before_the_version_check(api):
    assert api.get('/api/strategies', headers={'Authorization': 'Bearer nope'}).status_code == 401


@pytest.fixture
def snap_db(monkeypatch):
    stored = {}
    student = _doc('uid-9', {'name': 'tft', 'code': "def t(a, b, c, d):\n    return 'C'",
                             'type': 'tournament', 'user_display_name': 'Real Name',
                             'user_email': 'real@example.edu', 'updated_at': WHEN})
    bot = _doc('bot_1', {'name': 'house', 'code': "def b(a, b, c, d):\n    return 'D'", 'type': 'bot'})
    snap_ref = MagicMock()
    snap_ref.id = 'snap1'
    batch = MagicMock()
    batch.set.side_effect = lambda ref, row: stored.setdefault('rows', []).append(row)
    db = MagicMock()
    db.batch.return_value = batch

    def collection(name):
        col = MagicMock()
        if name == 'tournament_strategies':
            col.stream.return_value = [student, bot]
        elif name == 'strategy_snapshots':
            col.document.side_effect = lambda *a: snap_ref
            col.stream.return_value = [_doc('snap1', {'label': 'Sprint 1', 'count': 2, 'created_at': WHEN})]
        return col
    db.collection.side_effect = collection
    snap_ref.get.return_value = _doc('snap1', {'label': 'Sprint 1', 'count': 2, 'created_at': WHEN})
    snap_ref.collection.return_value.stream.side_effect = \
        lambda: [_doc(r['id'], r) for r in stored.get('rows', [])]
    monkeypatch.setattr(firebase_config, 'db', db)
    return stored


def _admin(client, monkeypatch):
    with client.session_transaction() as s:
        s['user'] = {'uid': 'admin-1', 'email': 'a@example.edu', 'role': 'admin'}
    monkeypatch.setattr(auth_utils, 'get_user_role', lambda uid: 'admin')


def test_snapshot_freezes_every_strategy_and_hides_authors_from_the_class(api, snap_db, monkeypatch):
    _admin(api, monkeypatch)
    made = api.post('/admin/api/snapshots', json={'label': 'Sprint 1'}).get_json()
    assert made['count'] == 2 and made['label'] == 'Sprint 1'
    rows = {r['name']: r for r in snap_db['rows']}
    assert rows['tft']['submitted_at'] == '2026-10-23T18:00:00Z'
    assert rows['tft']['author'] == 'Real Name'                    # kept for marking (admin only)
    assert rows['tft']['id'].startswith('p_') and rows['house']['id'] == 'bot_1'

    listed = api.get('/api/snapshots', headers=NEW).get_json()['snapshots']
    assert listed[0]['label'] == 'Sprint 1' and listed[0]['count'] == 2
    body = api.get('/api/snapshots/snap1/strategies', headers=NEW).get_data(as_text=True)
    assert 'Real Name' not in body and 'real@example.edu' not in body and 'uid-9' not in body
    assert '"tft"' in body

    detail = api.get('/admin/api/snapshots/snap1').get_json()
    assert {r['author'] for r in detail['strategies']} >= {'Real Name'}


def test_students_cannot_take_snapshots(api, snap_db, monkeypatch):
    with api.session_transaction() as s:
        s['user'] = {'uid': 'student-1', 'email': 's@example.edu', 'role': 'user'}
    monkeypatch.setattr(auth_utils, 'get_user_role', lambda uid: 'user')
    assert api.post('/admin/api/snapshots', json={}).status_code in (302, 401, 403)
    assert api.get('/admin/api/snapshots/snap1').status_code in (302, 401, 403)
    assert 'rows' not in snap_db
