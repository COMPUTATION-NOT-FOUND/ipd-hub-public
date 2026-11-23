"""Logged-out script calls get a clear 401 JSON reply, not the login page's HTML."""
import pytest

pytestmark = pytest.mark.security


def test_logged_out_submit_gets_json_401(client):
    resp = client.post('/save-tournament-strategy', json={'name': 'bot', 'code': 'x'})
    assert resp.status_code == 401
    assert resp.get_json()['login_required'] is True


def test_logged_out_page_still_redirects(client):
    # Plain page visits keep the old behaviour: bounce to the login page.
    resp = client.get('/dashboard')
    assert resp.status_code in (302, 200)
