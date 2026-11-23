"""Announcements and FAQ pages and the settings file behind them."""
import json
import os
import random
from datetime import date, datetime, timezone
from unittest.mock import MagicMock

import pytest

import auth_utils
import firebase_config
import site_content as sc

pytestmark = pytest.mark.smoke


def _post(doc_id, title, body, pinned=False, when=None):
    d = MagicMock()
    d.id = doc_id
    d.to_dict.return_value = {'title': title, 'body': body, 'pinned': pinned,
                              'created_at': when or datetime(2026, 10, 22, 9, 0, tzinfo=timezone.utc)}
    return d


@pytest.fixture
def db(monkeypatch):
    db = MagicMock()
    db.collection.return_value.stream.return_value = [
        _post('a', 'Older news', 'hello', when=datetime(2026, 10, 21, tzinfo=timezone.utc)),
        _post('b', 'Pinned rule', 'read me <script>x</script>', pinned=True),
    ]
    monkeypatch.setattr(firebase_config, 'db', db)
    return db


def test_faq_is_public_and_explains_the_matrix(client):
    resp = client.get('/faq')
    assert resp.status_code == 200
    page = resp.get_data(as_text=True)
    assert "table[my_move + their_move][0]" in page
    assert "payoff_matrix" in page and "payoff_model" in page and "ranking" in page
    assert "'win_rate'" in page and 'usually <code>None</code>' not in page
    for hidden in ('[6, 0]', '[7, 0]', 'groups grow to 8'):
        assert hidden not in page, hidden
    for code in sc.EXAMPLES.values():
        assert code.splitlines()[0] in page


def test_announcements_show_posts_schedule_and_settings(client, db):
    page = client.get('/announcements').get_data(as_text=True)
    assert page.index('Pinned rule') < page.index('Older news')        # pinned first
    assert '&lt;script&gt;' in page and '<script>x' not in page         # text is escaped
    # All three rounds are released, so the Final's settings show too.
    assert '<td>0.4</td>' in page and '<td>Round Robin</td>' in page
    assert '<td>0.3</td>' in page and '<td>Priority</td>' in page
    assert 'Points 50%, cooperation 30%, win rate 20%' in page
    assert '<td>0.25</td>' in page and 'To be released' not in page
    # The Final uses the elimination style in N-Player and the OS simulation.
    assert 'Elimination' in page and 'Heterogeneous, elimination' in page and '(new)' not in page
    assert page.count('Groups play once') == 2 and page.count('<td>Homogeneous</td>') == 2
    # How Round 1 is ranked, for every game.
    assert 'Points 100%' in page and 'Cooperation %, then win rate, then earliest submission' in page
    assert 'Average response time, lowest first' in page and 'How to read the OS results' in page
    for tab in ('Introduction', '1v1', 'N-Player', 'OS Simulation'):
        assert f'</i> {tab}</button>' in page                           # one tab per game
    assert 'bonus' not in page and 'No dates set yet' in page
    assert 'Post an announcement' not in page                           # players can't post


def test_round1_match_length_uses_the_engine_defaults(client, db):
    import inspect
    import app as hub
    for fn in (hub.game, hub.round_robin_tournament):
        params = inspect.signature(fn).parameters
        assert params['discount_factor'].default == sc.DEFAULT_MATCH['discount_factor']
        assert params['stochastic_prob'].default == sc.DEFAULT_MATCH['stochastic_prob']
    s1 = sc.ROUND_SETTINGS[0]
    assert s1['key'] == 'round1'
    assert s1['match']['1v1'] == s1['match']['nplayer'] == sc.DEFAULT_MATCH
    page = client.get('/announcements').get_data(as_text=True)
    assert page.count('How long a match lasts') == 2                    # 1v1 and N-Player tabs
    assert page.count('<td>0.95</td>') == 6                              # all 3 rounds, both tabs
    assert page.count('0.995 (99.5%), about 200 rounds on average') == 6


ROWS = [
    {'key': 'round1', 'name': 'Round 1', 'start': date(2030, 1, 7), 'end': date(2030, 1, 9),
     'level': 'Easy settings', 'what': 'Submit a strategy.'},
    {'key': 'final', 'name': 'Final', 'start': date(2030, 1, 10), 'end': date(2030, 1, 10),
     'level': '', 'what': ''},
]


def test_current_round_by_date(monkeypatch):
    assert sc.current_round_key(date(2030, 1, 7)) is None       # no schedule by default
    monkeypatch.setattr(sc, 'SCHEDULE', ROWS)
    assert sc.current_round_key(date(2030, 1, 6)) is None
    assert sc.current_round_key(date(2030, 1, 9)) == 'round1'
    assert sc.current_round_key(date(2030, 1, 10)) == 'final'
    assert sc.current_round_key(date(2030, 1, 11)) is None


def test_schedule_is_shown_once_it_is_set(client, db, monkeypatch):
    monkeypatch.setattr(sc, 'SCHEDULE', ROWS)
    page = client.get('/announcements').get_data(as_text=True)
    assert 'Submit a strategy.' in page and 'No dates set yet' not in page


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_example_tournament_file_loads():
    loaded = sc.load_tournament(os.path.join(ROOT, 'tournament.example.json'))
    assert [r['key'] for r in loaded['rounds']] == ['round1', 'round2', 'final']
    assert {r['key'] for r in loaded['schedule']} == {'round1', 'round2', 'final'}


def test_missing_tournament_file_means_defaults(tmp_path):
    assert sc.load_tournament(str(tmp_path / 'none.json')) == {}


@pytest.mark.parametrize('text, problem', [
    ('{', 'not valid JSON'),
    ('[]', 'one JSON object'),
    ('{"shedule": []}', 'unknown setting shedule'),
    ('{"schedule": [{"key": "a", "name": "A", "start": "2030-01-02", "end": "2030-01-01"}]}', 'ends before it starts'),
    ('{"schedule": [{"key": "a", "name": "A", "start": "2030-01-02"}]}', "missing 'end'"),
    ('{"rounds": []}', 'at least one round'),
    ('{"rounds": [{"key": "a"}]}', 'round 1 is missing'),
])
def test_tournament_file_problems_are_explained(tmp_path, text, problem):
    path = tmp_path / 'tournament.json'
    path.write_text(text, encoding='utf-8')
    with pytest.raises(sc.TournamentFileError, match=problem):
        sc.load_tournament(str(path))


def test_web_config_comes_from_the_environment(monkeypatch):
    for name in ('FIREBASE_WEB_CONFIG', *firebase_config._WEB_FIELDS.values()):
        monkeypatch.delenv(name, raising=False)
    assert firebase_config.load_web_config() is None
    monkeypatch.setenv('FIREBASE_WEB_CONFIG', 'not json')
    assert firebase_config.load_web_config() is None
    good = {'apiKey': 'k', 'authDomain': 'd', 'projectId': 'p', 'appId': 'a'}
    monkeypatch.setenv('FIREBASE_WEB_CONFIG', json.dumps(good))
    assert good.items() <= firebase_config.load_web_config().items()


def test_login_page_without_web_config(client, monkeypatch):
    monkeypatch.setattr(firebase_config, 'firebase_client_config', None)
    assert 'const firebaseConfig = null' in client.get('/login').get_data(as_text=True)


def test_make_admin(monkeypatch):
    from scripts.make_admin import make_admin
    auth, db = MagicMock(), MagicMock()
    auth.UserNotFoundError = KeyError
    auth.get_user_by_email.side_effect = KeyError
    auth.create_user.return_value.uid = 'u1'
    ref = db.collection.return_value.document.return_value
    ref.get.return_value.exists = False
    assert make_admin('a@example.org', db, auth, 'now') == 'u1'
    assert ref.set.call_args[0][0] == {'uid': 'u1', 'email': 'a@example.org', 'role': 'admin',
                                       'created_at': 'now', 'approved_at': 'now'}
    ref.get.return_value.exists = True                       # promoting keeps the original dates
    make_admin('a@example.org', db, auth, 'now')
    assert 'created_at' not in ref.set.call_args[0][0]


def test_only_admins_can_post(client, db, monkeypatch):
    with client.session_transaction() as s:
        s['user'] = {'uid': 'player-1', 'email': 's@example.edu', 'role': 'user'}
    monkeypatch.setattr(auth_utils, 'get_user_role', lambda uid: 'user')
    resp = client.post('/admin/api/announcements', json={'title': 't', 'body': 'b'})
    assert resp.status_code in (302, 401, 403)
    assert not db.collection.return_value.add.called


def test_admin_posts_edits_and_deletes(client, db, monkeypatch):
    with client.session_transaction() as s:
        s['user'] = {'uid': 'admin-1', 'email': 'a@example.edu', 'role': 'admin'}
    monkeypatch.setattr(auth_utils, 'get_user_role', lambda uid: 'admin')
    ref = MagicMock()
    ref.id = 'new'
    db.collection.return_value.add.return_value = (None, ref)
    assert client.post('/admin/api/announcements', json={'title': 'Round closed', 'body': 'Judging now.'}).status_code == 200
    added = db.collection.return_value.add.call_args[0][0]
    assert added['title'] == 'Round closed' and added['pinned'] is False
    assert client.post('/admin/api/announcements', json={'title': '', 'body': 'x'}).status_code == 400
    assert client.post('/admin/api/announcements/b', json={'title': 'T', 'body': 'B', 'pinned': True}).status_code == 200
    assert client.post('/admin/api/announcements/b/delete').status_code == 200
    assert 'Post an announcement' in client.get('/announcements').get_data(as_text=True)


# The meta shapes the FAQ documents, one per game (kept in step with the local app's engine).
META_1V1 = {'format': '2-player', 'n_players': 2, 'payoff_model': 'standard', 'mode': 'standard',
            'modes': ['standard'], 'rounds': 200, 'weights': None,
            'payoff_matrix': {'CC': [4, 4], 'CD': [0, 7], 'DC': [7, 0], 'DD': [2, 2]},
            'ranking': {'metric': 'total_points', 'direction': 'desc', 'tiebreak': [], 'shared_rank': False}}
META_NP = {'format': 'n_player', 'n_players': 5, 'mode': 'standard', 'modes': ['standard'], 'rounds': 200,
           'group_index': 0, 'weights': None,
           'payoff_model': {'type': 'PublicGoodsPayoff', 'name': 'public_goods', 'b': 0.3, 'c': 1,
                            'nonlinear': {'type': 'linear'}},
           'ranking': {'metric': 'cooperation_percentage', 'direction': 'desc', 'tiebreak': [], 'shared_rank': False}}
META_OS = {'format': 'os_simulation', 'n_players': 4, 'scheduler': 'priority'}


@pytest.mark.parametrize('name', sorted(sc.EXAMPLES))
@pytest.mark.parametrize('info, others', [(META_1V1, 1), (META_NP, 4), (META_OS, 1)])
def test_every_faq_example_runs_in_every_game(name, info, others):
    g = {}
    exec(sc.EXAMPLES[name], g)
    func = next(v for k, v in g.items() if callable(v) and not k.startswith('__'))
    rng = random.Random(1)
    mine, theirs = [], [[] for _ in range(others)]
    for rnd in range(12):
        last = [h[-1] for h in theirs] if rnd else []
        move = func(last, list(mine), [list(h) for h in theirs],
                    {'round': rnd, 'rng': rng, 'n_players': others + 1, 'player_index': 0,
                     'tournament_info': info})
        assert move in ('C', 'D'), (name, rnd, move)
        mine.append(move)
        for h in theirs:
            h.append(rng.choice('CD'))
