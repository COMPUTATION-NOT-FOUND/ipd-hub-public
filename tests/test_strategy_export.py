"""Admin "Download all strategies (ZIP)": one .py per strategy plus strategies.csv."""
import csv
import io
import zipfile
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest

import app as hub
import auth_utils
import firebase_config

pytestmark = pytest.mark.security

WHEN = datetime(2026, 10, 20, 9, 30, tzinfo=timezone.utc)


def _doc(doc_id, data):
    d = MagicMock()
    d.id = doc_id
    d.to_dict.return_value = dict(data)
    return d


@pytest.fixture
def export_client(client, monkeypatch):
    db = MagicMock()
    tournament = [
        _doc('uid-1', {'name': 'Grim Trigger', 'code': "def g(a, b, c, d):\n    return 'C'",
                       'user_display_name': 'Ali Khan', 'user_email': 'ali@example.edu',
                       'created_at': WHEN, 'updated_at': WHEN, 'type': 'tournament'}),
        _doc('uid-2', {'name': '=HYPERLINK("x")', 'code': "def h(a, b, c, d):\n    return 'D'",
                       'user_display_name': '@evil', 'user_email': 'e@example.edu', 'type': 'tournament'}),
        _doc('bot-1', {'name': 'house bot', 'code': "def b(a, b, c, d):\n    return 'D'",
                       'user_display_name': '[BOT] house bot', 'type': 'bot'}),
    ]
    practice = [_doc('p-1', {'name': 'Tit for Tat', 'code': "def t(a, b, c, d):\n    return 'C'"})]

    def collection(name):
        col = MagicMock()
        col.stream.return_value = tournament if name == 'tournament_strategies' else practice
        return col
    db.collection.side_effect = collection
    monkeypatch.setattr(firebase_config, 'db', db)
    monkeypatch.setattr(hub, 'log_audit_event', lambda **kw: None)
    with client.session_transaction() as s:
        s['user'] = {'uid': 'admin-1', 'email': 'admin@example.edu', 'role': 'admin'}
    return client


def test_admin_gets_a_zip_with_every_strategy(export_client, monkeypatch):
    monkeypatch.setattr(auth_utils, 'get_user_role', lambda uid: 'admin')
    resp = export_client.get('/admin/api/strategies/export')
    assert resp.status_code == 200 and resp.mimetype == 'application/zip'
    assert 'attachment; filename="ipd-strategies-' in resp.headers['Content-Disposition']
    zf = zipfile.ZipFile(io.BytesIO(resp.data))
    names = set(zf.namelist())
    assert {'players/Grim_Trigger.py', 'bots/house_bot.py', 'practice/Tit_for_Tat.py', 'strategies.csv'} <= names
    grim = zf.read('players/Grim_Trigger.py').decode()
    assert grim.startswith('# Strategy: Grim Trigger') and "return 'C'" in grim and '2026-10-20' in grim
    rows = list(csv.DictReader(io.StringIO(zf.read('strategies.csv').decode())))
    assert len(rows) == 4
    assert {r['folder'] for r in rows} == {'players', 'bots', 'practice'}


def test_list_cannot_run_spreadsheet_formulas(export_client, monkeypatch):
    monkeypatch.setattr(auth_utils, 'get_user_role', lambda uid: 'admin')
    zf = zipfile.ZipFile(io.BytesIO(export_client.get('/admin/api/strategies/export').data))
    rows = list(csv.DictReader(io.StringIO(zf.read('strategies.csv').decode())))
    sneaky = next(r for r in rows if 'HYPERLINK' in r['name'])
    assert sneaky['name'].startswith("'=") and sneaky['author'].startswith("'@")


def test_students_cannot_download(export_client, monkeypatch):
    monkeypatch.setattr(auth_utils, 'get_user_role', lambda uid: 'student')
    resp = export_client.get('/admin/api/strategies/export')
    assert resp.status_code in (302, 403)
    assert resp.mimetype != 'application/zip'


def test_admin_page_has_the_button(export_client, monkeypatch):
    monkeypatch.setattr(auth_utils, 'get_user_role', lambda uid: 'admin')
    page = export_client.get('/admin').get_data(as_text=True)
    assert 'href="/admin/api/strategies/export"' in page
