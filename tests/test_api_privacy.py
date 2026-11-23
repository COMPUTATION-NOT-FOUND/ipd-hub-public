"""The token-gated strategy API must not send author names (student privacy report, Oct 2026).

Every student holds the shared class token, so whatever these endpoints return is visible to the
whole class. Admins still see authors on the website itself."""
from unittest.mock import MagicMock

import pytest

pytestmark = pytest.mark.security

REAL_NAME = 'Full Student Name'
RECORD = {'name': 'tft', 'code': "def t(a, b, c, d):\n    return 'C'", 'type': 'tournament',
          'user_display_name': REAL_NAME, 'user_email': 'student@example.edu', 'user_id': 'uid-123'}
AUTH = {'Authorization': 'Bearer class-token', 'X-IPD-App-Version': '1.4.0'}


def _doc(doc_id, data):
    d = MagicMock()
    d.id, d.exists = doc_id, True
    d.to_dict.return_value = dict(data)
    return d


@pytest.fixture
def api(client, monkeypatch):
    import app as hub_app
    import firebase_config
    monkeypatch.setattr(hub_app, 'HUB_API_TOKEN', 'class-token')
    db = MagicMock()

    def collection(name):
        # A student's submission is stored under their account id, as on the real site;
        # organizer practice strategies have their own (non-personal) ids.
        doc = _doc('uid-123', RECORD) if name == 'tournament_strategies' else _doc('practice-1', RECORD)
        col = MagicMock()
        col.stream.return_value = [doc]
        col.document.return_value.get.return_value = doc
        return col
    db.collection.side_effect = collection
    monkeypatch.setattr(firebase_config, 'db', db)
    return client


@pytest.mark.parametrize('path', ['/api/strategies', '/api/practice-strategies', '/api/strategies/s1'])
def test_no_author_or_pii_in_api(api, path):
    resp = api.get(path, headers=AUTH)
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert REAL_NAME not in body
    assert 'student@example.edu' not in body and 'uid-123' not in body
    assert '"author"' not in body
    assert 'tft' in body                       # the strategy itself is still served


def test_api_still_requires_the_class_token(api):
    assert api.get('/api/strategies').status_code == 401


def test_public_id_maps_back_to_the_submission(api):
    listed = api.get('/api/strategies', headers=AUTH).get_json()['strategies'][0]
    assert listed['id'].startswith('p_')
    one = api.get(f"/api/strategies/{listed['id']}", headers=AUTH)
    assert one.status_code == 200 and one.get_json()['id'] == listed['id']
