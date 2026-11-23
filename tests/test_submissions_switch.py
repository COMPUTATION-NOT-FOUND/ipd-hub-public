"""Admin switch to temporarily close (and reopen) strategy submissions."""
from unittest.mock import MagicMock

import pytest

import app as hub
import auth_utils
import firebase_config

pytestmark = pytest.mark.security

CODE = "def t(last_moves, my_history, opponents_histories, meta):\n    return 'C'"


class FakeDB:
    """Just enough Firestore for these routes: documents by (collection, id), and stream()."""
    def __init__(self):
        self.docs = {}

    def collection(self, name):
        db = self
        col = MagicMock()

        def document(doc_id):
            ref = MagicMock()

            def get():
                snap = MagicMock()
                data = db.docs.get((name, doc_id))
                snap.exists = data is not None
                snap.to_dict.return_value = dict(data or {})
                return snap
            ref.get.side_effect = get
            ref.set.side_effect = lambda data, merge=False: db.docs.__setitem__((name, doc_id), dict(data))
            return ref
        col.document.side_effect = document
        col.stream.return_value = []
        return col


@pytest.fixture
def site(client, monkeypatch):
    db = FakeDB()
    monkeypatch.setattr(firebase_config, 'db', db)
    monkeypatch.setattr(hub, 'log_audit_event', lambda **kw: None)
    role = {'value': 'student'}
    monkeypatch.setattr(auth_utils, 'get_user_role', lambda uid: role['value'])
    monkeypatch.setattr(hub, 'is_admin', lambda: role['value'] == 'admin')

    def login(as_role):
        role['value'] = as_role
        with client.session_transaction() as s:
            s['user'] = {'uid': f'{as_role}-1', 'email': f'{as_role}@example.edu', 'role': as_role}
    client.login = login
    client.db = db
    return client


def _submit(c):
    return c.post('/save-tournament-strategy', json={'name': 'my bot', 'code': CODE})


def test_open_by_default(site):
    site.login('student')
    assert _submit(site).status_code == 200
    page = site.get('/tournament').get_data(as_text=True)
    assert 'id="submissionsClosed"' not in page


def test_admin_can_close_and_students_are_refused(site):
    site.login('admin')
    r = site.post('/admin/api/submissions', json={'open': False, 'message': 'Sprint 1 is being judged.'})
    assert r.status_code == 200 and r.get_json()['open'] is False
    assert site.get('/admin/api/submissions').get_json() == {'open': False, 'message': 'Sprint 1 is being judged.'}

    site.login('student')
    resp = _submit(site)
    assert resp.status_code == 403
    assert resp.get_json()['error'] == 'Sprint 1 is being judged.' and resp.get_json()['submissions_closed']
    page = site.get('/tournament').get_data(as_text=True)
    assert 'Sprint 1 is being judged.' in page and 'disabled title="Submissions are closed for now"' in page


def test_closed_without_message_uses_a_default(site):
    site.login('admin')
    site.post('/admin/api/submissions', json={'open': False})
    site.login('student')
    assert 'closed for now' in _submit(site).get_json()['error']


def test_admin_can_still_save_while_closed(site):
    site.login('admin')
    site.post('/admin/api/submissions', json={'open': False})
    assert _submit(site).status_code == 200


def test_reopen(site):
    site.login('admin')
    site.post('/admin/api/submissions', json={'open': False})
    site.post('/admin/api/submissions', json={'open': True})
    site.login('student')
    assert _submit(site).status_code == 200


def test_only_admins_can_switch(site):
    site.login('student')
    resp = site.post('/admin/api/submissions', json={'open': False})
    assert resp.status_code in (302, 403)
    assert ('site_settings', 'submissions') not in site.db.docs


def test_bad_payload_rejected(site):
    site.login('admin')
    assert site.post('/admin/api/submissions', json={'open': 'no'}).status_code == 400


def test_admin_page_shows_the_switch(site):
    site.login('admin')
    page = site.get('/admin').get_data(as_text=True)
    assert 'id="submissionsToggleBtn"' in page and 'Close submissions' in page
