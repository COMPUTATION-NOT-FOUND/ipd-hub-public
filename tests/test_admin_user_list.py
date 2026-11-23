"""The admin user list sends each user's name so the page can show and sort by it, and the page
has click-to-sort headers and search boxes on the user and submission tables."""
from unittest.mock import MagicMock

import pytest

import auth_utils
import firebase_config

pytestmark = pytest.mark.smoke


def _doc(doc_id, data):
    d = MagicMock()
    d.id = doc_id
    d.to_dict.return_value = dict(data)
    return d


@pytest.fixture
def admin_client(client, monkeypatch):
    db = MagicMock()
    db.collection.return_value.stream.return_value = [
        _doc('u1', {'email': 'zara@example.edu', 'display_name': 'Zara', 'role': 'user'}),
        _doc('u2', {'email': 'new@example.edu', 'role': 'user'}),   # never signed in yet
    ]
    monkeypatch.setattr(firebase_config, 'db', db)
    monkeypatch.setattr(auth_utils, 'get_user_role', lambda uid: 'admin')
    with client.session_transaction() as s:
        s['user'] = {'uid': 'admin-1', 'email': 'admin@example.edu', 'role': 'admin'}
    return client


def test_user_list_includes_names(admin_client):
    users = {u['uid']: u for u in admin_client.get('/admin/users').get_json()['users']}
    assert users['u1']['display_name'] == 'Zara'
    assert users['u2']['display_name'] == ''


def test_admin_page_has_sorting_and_search(admin_client):
    page = admin_client.get('/admin').get_data(as_text=True)
    for hook in ('data-arg="users" data-arg2="display_name"', 'data-arg="users" data-arg2="email"',
                 'data-arg="players" data-arg2="name"', 'data-arg="players" data-arg2="user_email"',
                 'id="usersSearch"', 'id="playersSearch"'):
        assert hook in page
