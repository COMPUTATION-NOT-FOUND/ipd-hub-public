"""Auto-approve latch: off by default, approves valid university sign-ups at once while on."""
from types import SimpleNamespace

import firebase_admin.auth as fb_auth
import pytest

import app as hub
import auth_utils
import firebase_config

pytestmark = pytest.mark.security


class _Snap:
    def __init__(self, data):
        self.exists = data is not None
        self._d = data

    def to_dict(self):
        return dict(self._d or {})


class _Query:
    def where(self, *args, **kwargs):
        return self

    def limit(self, _n):
        return self

    def stream(self):
        return []


class FakeDB:
    """Documents by (collection, id) with get / set(merge) / update. Queries find nothing."""
    def __init__(self):
        self.docs = {}

    def collection(self, name):
        db = self

        def document(doc_id):
            key = (name, doc_id)

            def set_(data, merge=False):
                db.docs[key] = {**db.docs.get(key, {}), **data} if merge else dict(data)

            def update(data):
                db.docs[key] = {**db.docs.get(key, {}), **data}
            return SimpleNamespace(get=lambda: _Snap(db.docs.get(key)), set=set_, update=update)
        return SimpleNamespace(document=document, where=lambda *a, **k: _Query())


@pytest.fixture
def site(client, monkeypatch):
    db = FakeDB()
    monkeypatch.setattr(firebase_config, 'db', db)
    monkeypatch.setattr(hub, 'log_audit_event', lambda **kw: None)
    monkeypatch.setattr(hub, 'SIGNUP_EMAIL_DOMAINS', ('players.example.edu',))
    monkeypatch.setattr(auth_utils, 'get_user_role', lambda uid: 'admin')
    created = {}

    def get_user_by_email(email):
        if email in created:
            return SimpleNamespace(uid=created[email])
        raise fb_auth.UserNotFoundError('none')

    def create_user(email):
        created[email] = 'uid-' + email.split('@')[0]
        return SimpleNamespace(uid=created[email])
    monkeypatch.setattr(fb_auth, 'get_user_by_email', get_user_by_email)
    monkeypatch.setattr(fb_auth, 'create_user', create_user)
    client.db, client.created = db, created
    return client


def _as_admin(c):
    with c.session_transaction() as s:
        s['user'] = {'uid': 'admin-1', 'email': 'admin@players.example.edu', 'role': 'admin'}


def _request(c, email='kid@players.example.edu', ip='198.51.100.30', **extra):
    return c.post('/auth/signup-request', json={'email': email, **extra}, environ_base={'REMOTE_ADDR': ip})


def _request_docs(db):
    return [v for (col, _), v in db.docs.items() if col == 'signup_requests']


def test_off_by_default_so_requests_wait_for_an_admin(site):
    resp = _request(site)
    assert resp.status_code == 200 and not resp.get_json().get('auto_approved')
    assert [r['status'] for r in _request_docs(site.db)] == ['pending']
    assert not [k for k in site.db.docs if k[0] == 'users']


def test_admin_turns_it_on_and_a_university_request_is_approved_at_once(site):
    _as_admin(site)
    assert site.post('/admin/api/signup-auto-approve', json={'enabled': True}).status_code == 200
    assert site.get('/admin/api/signup-auto-approve').get_json() == {'enabled': True}
    with site.session_transaction() as s:
        s.clear()

    resp = _request(site, display_name='Kid K')
    body = resp.get_json()
    assert resp.status_code == 200 and body['auto_approved'] is True and 'Continue with Google' in body['message']
    user = site.db.docs[('users', 'uid-kid')]
    assert user['role'] == 'user' and user['email'] == 'kid@players.example.edu' and user['display_name'] == 'Kid K'
    assert [r['status'] for r in _request_docs(site.db)] == ['approved']


def test_other_domains_are_still_refused_while_on(site):
    _as_admin(site)
    site.post('/admin/api/signup-auto-approve', json={'enabled': True})
    with site.session_transaction() as s:
        s.clear()
    assert _request(site, email='someone@gmail.com').status_code == 400
    assert not [k for k in site.db.docs if k[0] == 'users']


def test_with_no_domain_rule_any_address_is_auto_approved(site, monkeypatch):
    _as_admin(site)
    site.post('/admin/api/signup-auto-approve', json={'enabled': True})
    with site.session_transaction() as s:
        s.clear()
    monkeypatch.setattr(hub, 'SIGNUP_EMAIL_DOMAINS', ())
    resp = _request(site, email='anyone@gmail.com')
    assert resp.status_code == 200 and resp.get_json()['auto_approved'] is True
    assert site.db.docs[('users', 'uid-anyone')]['email'] == 'anyone@gmail.com'


def test_requesting_access_never_demotes_an_existing_admin(site):
    site.db.docs[('users', 'uid-boss')] = {'uid': 'uid-boss', 'email': 'boss@players.example.edu', 'role': 'admin'}
    site.created['boss@players.example.edu'] = 'uid-boss'
    _as_admin(site)
    site.post('/admin/api/signup-auto-approve', json={'enabled': True})
    with site.session_transaction() as s:
        s.clear()
    assert _request(site, email='boss@players.example.edu').get_json()['auto_approved'] is True
    assert site.db.docs[('users', 'uid-boss')]['role'] == 'admin'


def test_a_disabled_account_stays_disabled(site):
    site.db.docs[('users', 'uid-kid')] = {'uid': 'uid-kid', 'email': 'kid@players.example.edu', 'role': 'user', 'disabled': True}
    site.created['kid@players.example.edu'] = 'uid-kid'
    _as_admin(site)
    site.post('/admin/api/signup-auto-approve', json={'enabled': True})
    with site.session_transaction() as s:
        s.clear()
    _request(site)
    assert site.db.docs[('users', 'uid-kid')]['disabled'] is True


def test_the_approve_button_still_works(site):
    _request(site)
    request_id = next(k[1] for k in site.db.docs if k[0] == 'signup_requests')
    _as_admin(site)
    resp = site.post(f'/admin/api/signup-requests/{request_id}/approve')
    assert resp.status_code == 200 and resp.get_json()['uid'] == 'uid-kid'
    assert site.db.docs[('users', 'uid-kid')]['approved_by_email'] == 'admin@players.example.edu'
    assert site.db.docs[('signup_requests', request_id)]['status'] == 'approved'


def test_only_admins_can_flip_the_latch(site, monkeypatch):
    monkeypatch.setattr(auth_utils, 'get_user_role', lambda uid: 'student')
    with site.session_transaction() as s:
        s['user'] = {'uid': 's-1', 'email': 's@players.example.edu', 'role': 'student'}
    assert site.post('/admin/api/signup-auto-approve', json={'enabled': True}).status_code in (302, 403)
    assert ('site_settings', 'signup_auto_approve') not in site.db.docs


def test_bad_payload_rejected_and_admin_page_shows_the_switch(site):
    _as_admin(site)
    assert site.post('/admin/api/signup-auto-approve', json={'enabled': 'yes'}).status_code == 400
    page = site.get('/admin').get_data(as_text=True)
    assert 'id="autoApproveToggleBtn"' in page and 'Turn auto-approve on' in page
