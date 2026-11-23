"""Sign-up page: university emails only, and an admin switch to close or reopen it."""
import os

import pytest

import app as hub
import auth_utils
import firebase_config
from tests.test_submissions_switch import FakeDB

pytestmark = pytest.mark.security


@pytest.fixture
def site(client, monkeypatch):
    db = FakeDB()
    monkeypatch.setattr(firebase_config, 'db', db)
    monkeypatch.setattr(hub, 'log_audit_event', lambda **kw: None)
    monkeypatch.setattr(hub, 'SIGNUP_EMAIL_DOMAINS', ('players.example.edu',))
    monkeypatch.setattr(auth_utils, 'get_user_role', lambda uid: 'admin')
    client.db = db
    return client


def _request(c, email, ip='198.51.100.20'):
    return c.post('/auth/signup-request', json={'email': email, 'display_name': 'A Student'},
                  environ_base={'REMOTE_ADDR': ip})


def _requests_saved(db):
    return [k for k in db.docs if k[0] == 'signup_requests']


def test_university_email_is_accepted(site):
    resp = _request(site, 'a.student@players.example.edu')
    assert resp.status_code == 200 and resp.get_json()['success'] is True
    assert len(_requests_saved(site.db)) == 1


@pytest.mark.parametrize('email', ['someone@gmail.com', 'x@example.edu', 'x@fakeplayers.example.edu',
                                   'x@players.example.edu.evil.com', 'x@sub.players.example.edu'])
def test_other_emails_are_refused(site, email):
    resp = _request(site, email)
    assert resp.status_code == 400 and '@players.example.edu' in resp.get_json()['error']
    assert _requests_saved(site.db) == []


@pytest.mark.skipif(bool(os.environ.get('SIGNUP_EMAIL_DOMAINS')), reason='domain rule set in this environment')
def test_no_email_rule_by_default():
    assert hub.SIGNUP_EMAIL_DOMAINS == ()


def test_any_email_is_accepted_when_there_is_no_rule(site, monkeypatch):
    monkeypatch.setattr(hub, 'SIGNUP_EMAIL_DOMAINS', ())
    resp = _request(site, 'someone@gmail.com')
    assert resp.status_code == 200 and resp.get_json()['success'] is True
    assert 'Use the email of the Google account' in site.get('/signup').get_data(as_text=True)


def test_admin_can_close_and_reopen_signups(site):
    with site.session_transaction() as s:
        s['user'] = {'uid': 'admin-1', 'email': 'admin@players.example.edu', 'role': 'admin'}
    assert site.post('/admin/api/signup', json={'open': False, 'message': 'Closed until Monday.'}).status_code == 200
    with site.session_transaction() as s:
        s.clear()

    resp = _request(site, 'a.student@players.example.edu')
    assert resp.status_code == 403 and resp.get_json()['error'] == 'Closed until Monday.'
    page = site.get('/signup').get_data(as_text=True)
    assert 'Sign-ups are closed' in page and 'id="signupForm"' not in page
    assert 'Request access' not in site.get('/login').get_data(as_text=True)

    with site.session_transaction() as s:
        s['user'] = {'uid': 'admin-1', 'email': 'admin@players.example.edu', 'role': 'admin'}
    site.post('/admin/api/signup', json={'open': True})
    with site.session_transaction() as s:
        s.clear()
    assert _request(site, 'a.student@players.example.edu').status_code == 200


def test_open_signup_page_and_login_link(site):
    page = site.get('/signup').get_data(as_text=True)
    assert 'id="signupForm"' in page and '@players.example.edu' in page
    # The login page no longer advertises the sign-up page (the page itself still exists).
    assert 'href="/signup"' not in site.get('/login').get_data(as_text=True)


def test_only_admins_can_switch_signups(site, monkeypatch):
    monkeypatch.setattr(auth_utils, 'get_user_role', lambda uid: 'student')
    with site.session_transaction() as s:
        s['user'] = {'uid': 'student-1', 'email': 's@players.example.edu', 'role': 'student'}
    assert site.post('/admin/api/signup', json={'open': False}).status_code in (302, 403)
    assert ('site_settings', 'signup') not in site.db.docs


def test_admin_page_shows_the_signup_switch(site):
    with site.session_transaction() as s:
        s['user'] = {'uid': 'admin-1', 'email': 'admin@players.example.edu', 'role': 'admin'}
    page = site.get('/admin').get_data(as_text=True)
    assert 'id="signupToggleBtn"' in page and 'Close sign-ups' in page


@pytest.mark.parametrize('extra', [{'display_name': None, 'reason': None}, {}, {'display_name': 5}])
def test_empty_optional_fields_do_not_crash(site, extra):
    # The sign-up form sends null for the optional fields when they are left empty.
    resp = site.post('/auth/signup-request', json={'email': 'a.student@players.example.edu', **extra},
                     environ_base={'REMOTE_ADDR': '198.51.100.21'})
    assert resp.status_code == 200 and resp.get_json()['success'] is True
    assert len(_requests_saved(site.db)) == 1


def test_missing_body_is_a_clear_error(site):
    resp = site.post('/auth/signup-request', data='not json', content_type='text/plain')
    assert resp.status_code == 400 and resp.get_json()['error'] == 'Email is required'
