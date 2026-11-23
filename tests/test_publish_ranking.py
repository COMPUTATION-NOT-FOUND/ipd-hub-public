"""Publishing a result ranks it by the admin's choice (default: the itinerary) and keeps the
disqualified list (student reports, Oct 2026: fixed ranking order, unclear disqualification)."""
from unittest.mock import MagicMock

import pytest

import app as hub
import auth_utils
import firebase_config
from ranking import apply_ranking_to_result, preview_rows

pytestmark = pytest.mark.regression

BOARD = [
    {'name': 'coop', 'total_points': 10.0, 'wins': 1, 'cooperation_percentage': 90.0, 'weighted_score': 80.0},
    {'name': 'greedy', 'total_points': 12.0, 'wins': 1, 'cooperation_percentage': 10.0, 'weighted_score': 40.0},
    {'name': 'tie', 'total_points': 10.0, 'wins': 2, 'cooperation_percentage': 0.0, 'weighted_score': 50.0},
]
DQ = [{'name': 'loops', 'reason': 'exceeded the instruction limit', 'stage': 'during the run'}]


@pytest.fixture
def publish_client(client, monkeypatch):
    stored = {}
    draft = {'kind': '1v1', 'name': 'Sprint 1',
             'gallery_source': {'source': 'snapshot', 'snapshot_id': 'snap1', 'label': 'Sprint 1 end',
                                'created_at': '2026-10-23T18:00:00Z', 'junk': 'x' * 500},
             'result': {'leaderboard': [dict(e) for e in BOARD], 'disqualified': DQ,
                        'winner': 'coop'}}
    db = MagicMock()

    def collection(name):
        col = MagicMock()
        if name == 'result_drafts':
            snap = MagicMock()
            snap.exists = True
            snap.to_dict.return_value = draft
            col.document.return_value.get.return_value = snap
        else:
            def add(doc):
                stored[name] = doc
                ref = MagicMock()
                ref.id = 'new-id'
                return (None, ref)
            col.add.side_effect = add
        return col
    db.collection.side_effect = collection
    monkeypatch.setattr(firebase_config, 'db', db)
    monkeypatch.setattr(auth_utils, 'get_user_role', lambda uid: 'admin')
    with client.session_transaction() as s:
        s['user'] = {'uid': 'admin-1', 'email': 'admin@example.edu', 'role': 'admin'}
    client.stored = stored
    return client


def test_default_publish_ranks_by_total_points(publish_client):
    resp = publish_client.post('/admin/publish', json={'draft_id': 'd1'})
    assert resp.status_code == 200, resp.get_json()
    doc = publish_client.stored['tournament_results']
    assert [e['name'] for e in doc['leaderboard']] == ['greedy', 'coop', 'tie']   # tie: higher cooperation first
    assert doc['winner'] == 'greedy'
    assert doc['ranking']['metric'] == 'total_points'
    assert doc['disqualified'][0]['name'] == 'loops'
    assert doc['gallery_source'] == {'source': 'snapshot', 'snapshot_id': 'snap1',
                                     'label': 'Sprint 1 end', 'created_at': '2026-10-23T18:00:00Z'}


def test_admin_choice_is_applied(publish_client):
    resp = publish_client.post('/admin/publish', json={
        'draft_id': 'd1', 'ranking': {'metric': 'cooperation_percentage', 'tiebreak': []}})
    assert resp.status_code == 200
    doc = publish_client.stored['tournament_results']
    assert [e['name'] for e in doc['leaderboard']] == ['coop', 'greedy', 'tie']
    assert doc['winner'] == 'coop'


def test_publish_page_shows_preview_and_disqualified(publish_client):
    resp = publish_client.get('/admin/publish?draft=d1')
    assert resp.status_code == 200
    page = resp.get_data(as_text=True)
    assert 'loops' in page and 'rankingControlsHtml' in page and 'greedy' in page


def test_os_result_is_ranked_by_lowest_response_time():
    result = {'core_simulation_results': {'strategies': {
        'fast': {'avg': {'avg_response': 9.0, 'throughput': 5.0}},
        'slow': {'avg': {'avg_response': 2.0, 'throughput': 1.0}}}}}
    apply_ranking_to_result(result, 'os', None)
    assert list(result['core_simulation_results']['strategies']) == ['slow', 'fast']
    assert result['winner'] == 'slow'
    assert [r['name'] for r in preview_rows(result, 'os')] == ['slow', 'fast']
