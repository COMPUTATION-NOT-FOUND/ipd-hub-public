"""Signing in a different way (e.g. Google) must keep the role and approval of an existing account."""
from types import SimpleNamespace

import pytest

import app as hub
import firebase_config

pytestmark = pytest.mark.security


class _Snap:
    def __init__(self, doc_id, data):
        self.id = doc_id
        self.exists = data is not None
        self._data = data

    def to_dict(self):
        return dict(self._data or {})


class _Query:
    def __init__(self, users, email):
        self._users, self._email = users, email

    def limit(self, _n):
        return self

    def stream(self):
        return [_Snap(uid, d) for uid, d in self._users.items() if d.get('email') == self._email]


class _Users:
    def __init__(self, users):
        self._users = users

    def document(self, uid):
        users = self._users
        return SimpleNamespace(get=lambda: _Snap(uid, users.get(uid)))

    def where(self, *args, filter=None):
        email = filter.value if filter is not None else args[2]
        return _Query(self._users, email)


class FakeDB:
    def __init__(self, users):
        self.users = users

    def collection(self, name):
        assert name == 'users'
        return _Users(self.users)


@pytest.fixture
def login(client, monkeypatch):
    users = {
        'old-admin-uid': {'email': 'boss@players.example.edu', 'role': 'admin'},
        'old-student-uid': {'email': 'kid@players.example.edu', 'role': 'user', 'disabled': True},
    }
    monkeypatch.setattr(firebase_config, 'db', FakeDB(users))
    monkeypatch.setattr(hub, 'log_audit_event', lambda **kw: None)
    monkeypatch.setattr(hub, 'create_or_update_user', lambda *a, **k: None)
    monkeypatch.setattr(hub, 'get_user_role', lambda uid: users.get(uid, {}).get('role', 'user'))

    def go(uid, email, verified=True):
        token = {'uid': uid, 'email': email, 'email_verified': verified, 'name': 'X'}
        monkeypatch.setattr(hub, 'verify_firebase_token', lambda _t: token)
        return client.post('/auth/verify', json={'idToken': 'x'})
    client.go = go
    return client


def _session_user(c):
    with c.session_transaction() as s:
        return s.get('user')


def test_existing_account_still_signs_in(login):
    resp = login.go('old-admin-uid', 'boss@players.example.edu')
    assert resp.status_code == 200 and _session_user(login)['uid'] == 'old-admin-uid'


def test_new_sign_in_method_keeps_the_old_account_and_role(login):
    resp = login.go('brand-new-google-uid', 'Boss@players.example.edu')
    assert resp.status_code == 200
    user = _session_user(login)
    assert user['uid'] == 'old-admin-uid' and user['role'] == 'admin'


def test_unverified_email_is_not_matched(login):
    resp = login.go('brand-new-uid', 'boss@players.example.edu', verified=False)
    assert resp.status_code == 403 and _session_user(login) is None


def test_unknown_email_is_not_approved(login):
    resp = login.go('another-uid', 'stranger@players.example.edu')
    assert resp.status_code == 403 and resp.get_json()['requiresSignup'] is True


def test_disabled_account_stays_blocked_through_email_match(login):
    resp = login.go('brand-new-uid', 'kid@players.example.edu')
    assert resp.status_code == 403 and 'disabled' in resp.get_json()['error'].lower()


def test_login_page_offers_google_and_allows_its_popup(client):
    resp = client.get('/login')
    page = resp.get_data(as_text=True)
    assert 'id="googleBtn"' in page and 'signInWithGoogle' in page
    csp = resp.headers['Content-Security-Policy']
    assert 'https://apis.google.com' in csp and 'https://accounts.google.com' in csp
    assert "frame-src 'self' https://*.firebaseapp.com" in csp
    assert "'unsafe-inline'" not in csp.split('style-src')[0]   # scripts still need the nonce


def test_login_page_has_no_email_link_option(client):
    page = client.get('/login').get_data(as_text=True)
    assert 'id="googleBtn"' in page
    for gone in ('sendSignInLinkToEmail', 'signInWithEmailLink', 'type="email"', 'Send Login Link'):
        assert gone not in page


def test_auto_approve_lets_a_new_google_user_in(login, monkeypatch):
    users = firebase_config.db.users

    def _set(uid):
        return lambda data, merge=False: users.__setitem__(uid, {**users.get(uid, {}), **data})
    orig_doc = _Users.document
    monkeypatch.setattr(_Users, 'document', lambda self, uid: SimpleNamespace(
        get=orig_doc(self, uid).get, set=_set(uid)))
    monkeypatch.setattr(hub, '_auto_approve_enabled', lambda: True)
    monkeypatch.setattr(hub, 'SIGNUP_EMAIL_DOMAINS', ())
    resp = login.go('new-google-uid', 'fresh@gmail.com')
    assert resp.status_code == 200 and users['new-google-uid']['role'] == 'user'
    assert login.go('other-uid', 'sneaky@gmail.com', verified=False).status_code == 403


def test_without_auto_approve_new_users_still_wait(login, monkeypatch):
    monkeypatch.setattr(hub, '_auto_approve_enabled', lambda: False)
    assert login.go('new-google-uid', 'fresh@gmail.com').status_code == 403
