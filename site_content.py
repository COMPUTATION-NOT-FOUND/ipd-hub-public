"""Content for the Announcements and FAQ pages.

The values here are neutral defaults. To run your own tournament, copy tournament.example.json to
tournament.json and edit that: it replaces the schedule, notes and round settings below. The FAQ's example strategies live here too, so the
test suite can run every one of them through the real engine (tests/test_site_pages.py).
"""
from datetime import date, datetime, timedelta, timezone
import json
import os

APP_REPO_URL = 'https://github.com/COMPUTATION-NOT-FOUND/ipd-app'
APP_RELEASES_URL = APP_REPO_URL + '/releases'

# Dates are shown in the tournament's time zone (hours ahead of UTC).
try:
    CLASS_UTC_OFFSET_HOURS = float(os.environ.get('CLASS_UTC_OFFSET_HOURS', '0'))
except ValueError:
    CLASS_UTC_OFFSET_HOURS = 0.0

# --- Schedule --------------------------------------------------------------------------------
# Rows: key (a round's key, or anything else), name, start, end, level, what.
SCHEDULE = []

GOOD_TO_KNOW = [
    'The strategy you have submitted when a round ends is the one that counts. You can update it '
    'any time before then.',
    'Submissions may close for a short while when a round is being judged. This page will say so.',
    'Results appear on the Results page.',
    "Test your strategy in the app before you submit. If it crashes, loops forever or returns "
    "anything other than 'C' or 'D', it is disqualified: removed from the ranking, and its "
    "matches do not count for anyone.",
]

# --- Settings for each round ------------------------------------------------------------------
# payoff_matrix is exactly what strategies read from meta['tournament_info']['payoff_matrix'].
# A round with released=False shows as "To be released" on every page. Keep unreleased numbers out
# of a public repo: put them in tournament.json, which git ignores.
# ranking per game is a ranking.py spec; None means the defaults (all points, then ties by
# cooperation %, win rate, earliest submission; OS by lowest average response time).
from ranking import DEFAULT_RANKING, METRICS, describe_weights, normalize_ranking  # noqa: E402

# Match length settings, the same defaults the engine uses in app.py (discount_factor=0.95,
# stochastic_prob=0.995). discount_factor: each round counts this much of the one before it
# (discounted mode). stochastic_prob: the chance of one more round (stochastic mode).
DEFAULT_MATCH = {'discount_factor': 0.95, 'stochastic_prob': 0.995}

# Round 2 ranks 1v1 and N-Player by a weighted score. Win rate runs against points in practice
# (a strategy wins matches by defecting on that one opponent), so it gets the smallest share.
ROUND2_PD_RANKING = {**DEFAULT_RANKING['1v1'], 'metric': 'weighted_score', 'direction': 'desc',
                      'weights': {'win_rate': 0.2, 'cooperation': 0.3, 'points': 0.5}}

# The Final weighs the three parts about equally: points 33%, cooperation 33%, win rate 34%.
FINAL_PD_RANKING = {**DEFAULT_RANKING['1v1'], 'metric': 'weighted_score', 'direction': 'desc',
                    'weights': {'win_rate': 0.34, 'cooperation': 0.33, 'points': 0.33}}

ROUND_SETTINGS = [
    {'key': 'round1', 'name': 'Round 1', 'released': True,
     'ranking': {'1v1': DEFAULT_RANKING['1v1'], 'nplayer': DEFAULT_RANKING['nplayer'],
                 'os': DEFAULT_RANKING['os']},
     'match': {'1v1': dict(DEFAULT_MATCH), 'nplayer': dict(DEFAULT_MATCH)},
     'payoff_matrix': {'CC': [3, 3], 'CD': [0, 5], 'DC': [5, 0], 'DD': [1, 1]},
     'greed': 2, 'fear': 1, 'change': 'The classic table',
     'nplayer': {'b': 0.4, 'c': 1, 'group_size': 5},
     'os': {'scheduler': 'Round Robin', 'scheduler_key': 'round_robin', 'cores': 8, 'tasks': 100}},
    {'key': 'round2', 'name': 'Round 2', 'released': True,
     'ranking': {'1v1': ROUND2_PD_RANKING, 'nplayer': ROUND2_PD_RANKING,
                 'os': DEFAULT_RANKING['os']},
     'match': {'1v1': dict(DEFAULT_MATCH), 'nplayer': dict(DEFAULT_MATCH)},
     'payoff_matrix': {'CC': [4, 4], 'CD': [0, 6], 'DC': [6, 0], 'DD': [2, 2]},
     'greed': 2, 'fear': 2, 'change': 'Fear goes up, so suspicious strategies look safer',
     'nplayer': {'b': 0.3, 'c': 1, 'group_size': 5},
     'os': {'scheduler': 'Priority', 'scheduler_key': 'priority', 'cores': 8, 'tasks': 100}},
    {'key': 'final', 'name': 'Final', 'released': True,
     'ranking': {'1v1': FINAL_PD_RANKING, 'nplayer': FINAL_PD_RANKING, 'os': DEFAULT_RANKING['os']},
     'match': {'1v1': dict(DEFAULT_MATCH), 'nplayer': dict(DEFAULT_MATCH)},
     'payoff_matrix': {'CC': [4, 4], 'CD': [0, 7], 'DC': [7, 0], 'DD': [2, 2]},
     'greed': 3, 'fear': 2, 'change': 'Greed goes up too, so betraying pays more',
     'nplayer': {'b': 0.25, 'c': 1, 'group_size': 8, 'style': 'elimination'},
     'os': {'scheduler': 'Priority', 'scheduler_key': 'priority', 'cores': 4, 'tasks': 200,
            'mode': 'Heterogeneous', 'style': 'elimination'}},
]

# --- Introduction tab (icons are Font Awesome 6.0 names, coloured by the site theme) -----------
REAL_LIFE = [
    {'icon': 'fa-utensils', 'title': 'Roommates and the dishes', 'game': '1v1',
     'text': 'Leave your plate and you save five minutes. Leave it every day and so does your roommate, '
             'and now the sink has its own ecosystem.'},
    {'icon': 'fa-users', 'title': 'The group project', 'game': 'N-Player',
     'text': 'Everyone gets a better grade if everyone works. Everyone is also tempted to let the other '
             'four carry it. You know exactly who we mean.'},
    {'icon': 'fa-mug-hot', 'title': 'Two cafes on one street', 'game': '1v1',
     'text': "If one cuts its prices it steals the other's customers. If both cut, both are selling coffee "
             'at a loss and nobody wins.'},
    {'icon': 'fa-wifi', 'title': 'Shared WiFi at midnight', 'game': 'OS Simulation',
     'text': 'If everyone downloads at full speed, everyone gets a spinning wheel. If people take turns, '
             'it stays fast. This is the OS Simulation, just with Netflix.'},
    {'icon': 'fa-hand-holding-heart', 'title': 'Vampire bats', 'game': '1v1',
     'text': 'Bats that found food share it with hungry roost mates, and they remember who shared with '
             'them before. Nature figured out Tit for Tat long before we did.'},
    {'icon': 'fa-earth-asia', 'title': 'Climate deals', 'game': 'N-Player',
     'text': 'Every country gains if all of them cut pollution. Each one is tempted to keep polluting and '
             'let the others pay the cost. A very big N-Player game.'},
]

HABITS = [
    {'icon': 'fa-face-smile', 'title': 'Be nice', 'text': 'Never be the first one to defect.'},
    {'icon': 'fa-hand-fist', 'title': 'Hit back', 'text': 'Do not let anyone take advantage of you for free.'},
    {'icon': 'fa-handshake', 'title': 'Forgive', 'text': 'Once they cooperate again, go back to cooperating.'},
    {'icon': 'fa-magnifying-glass', 'title': 'Be clear', 'text': 'Simple strategies are easy for others to understand and trust.'},
]

COMMON_SETTINGS = {
    '1v1': 'All four modes every round (standard, discounted, stochastic, random), 200 rounds.',
    'os_mode': 'In homogeneous rounds every core runs your strategy, so the result belongs to you '
               'alone.',
    'os_ranking': 'Lowest average response time wins. Response time is how long a task waits before '
                  'it first gets the CPU. 10 runs, same seed for everyone.',
}


# --- Overrides from tournament.json -----------------------------------------------------------
class TournamentFileError(ValueError):
    """tournament.json cannot be used; the message says why."""


def load_tournament(path):
    """The overrides in a tournament file, checked and ready to use. {} if there is no file."""
    if not os.path.exists(path):
        return {}

    def fail(message):
        raise TournamentFileError(f'{os.path.basename(path)}: {message}')

    try:
        with open(path, encoding='utf-8') as handle:
            data = json.load(handle)
    except ValueError as exc:
        fail(f'not valid JSON ({exc})')
    if not isinstance(data, dict):
        fail('the file must hold one JSON object')
    unknown = set(data) - {'utc_offset_hours', 'schedule', 'good_to_know', 'rounds'}
    if unknown:
        fail('unknown setting ' + ', '.join(sorted(unknown)))
    out, where = {}, ''
    try:
        if 'utc_offset_hours' in data:
            where = 'utc_offset_hours'
            out['offset'] = float(data['utc_offset_hours'])
        if 'good_to_know' in data:
            where = 'good_to_know'
            out['good_to_know'] = [str(item) for item in data['good_to_know']]
        if 'schedule' in data:
            out['schedule'] = []
            for n, row in enumerate(data['schedule'], 1):
                where = f'schedule row {n}'
                row = {'level': '', 'what': '', **row, 'start': date.fromisoformat(row['start']),
                       'end': date.fromisoformat(row['end']), 'key': str(row['key']), 'name': str(row['name'])}
                if row['end'] < row['start']:
                    fail(f'{where} ends before it starts')
                out['schedule'].append(row)
        if 'rounds' in data:
            out['rounds'] = []
            for n, given in enumerate(data['rounds'], 1):
                where = f'round {n}'
                out['rounds'].append(_load_round(given))
            where = 'rounds'
            if not out['rounds']:
                fail('rounds needs at least one round')
            if not out['rounds'][0]['released']:
                fail('the first round must be released: the FAQ uses it as its example')
    except TournamentFileError:
        raise
    except KeyError as exc:
        fail(f'{where} is missing {exc}')
    except (TypeError, ValueError, AttributeError) as exc:
        fail(f'{where}: {exc}')
    return out


def _load_round(given):
    """One round from the file: required numbers checked, the rest filled with defaults."""
    matrix = {k: [float(v) if v % 1 else int(v) for v in given['payoff_matrix'][k]] for k in ('CC', 'CD', 'DC', 'DD')}
    if any(len(pair) != 2 for pair in matrix.values()):
        raise ValueError('each payoff_matrix entry needs two numbers')
    reward, temptation = matrix['CC'][0], matrix['CD'][1]
    sucker, punishment = matrix['CD'][0], matrix['DD'][0]
    nplayer = {**given['nplayer']}
    for field in ('b', 'c', 'group_size'):
        nplayer[field]
    system = {**given['os']}
    for field in ('scheduler', 'scheduler_key', 'cores', 'tasks'):
        system[field]
    ranking = given.get('ranking') or {}
    match = given.get('match') or {}
    return {**given, 'key': str(given['key']), 'name': str(given['name']),
            'released': bool(given.get('released', True)), 'payoff_matrix': matrix,
            'greed': temptation - reward, 'fear': punishment - sucker, 'change': given.get('change', ''),
            'ranking': {m: normalize_ranking(ranking.get(m) or DEFAULT_RANKING[m], m)
                        for m in ('1v1', 'nplayer', 'os')},
            'match': {m: {**DEFAULT_MATCH, **(match.get(m) or {})} for m in ('1v1', 'nplayer')},
            'nplayer': nplayer, 'os': system}


# TOURNAMENT_FILE points somewhere else, or is "none" to use the defaults above.
_path = os.environ.get('TOURNAMENT_FILE') or os.path.join(os.path.dirname(os.path.abspath(__file__)), 'tournament.json')
_overrides = {} if _path == 'none' else load_tournament(_path)
CLASS_UTC_OFFSET_HOURS = _overrides.get('offset', CLASS_UTC_OFFSET_HOURS)
SCHEDULE = _overrides.get('schedule', SCHEDULE)
GOOD_TO_KNOW = _overrides.get('good_to_know', GOOD_TO_KNOW)
ROUND_SETTINGS = _overrides.get('rounds', ROUND_SETTINGS)


def match_summary(match):
    """Plain words for one game's match length settings, or None if not set yet."""
    if not match:
        return None
    d, p = match['discount_factor'], match['stochastic_prob']
    return {'discount': f'{d:g}', 'continue': f'{p:g}',
            'continue_pct': f'{p * 100:g}%', 'average': round(1 / (1 - p)) if p < 1 else None}


def released_rounds():
    return [r for r in ROUND_SETTINGS if r.get('released')]


def ranking_summary(spec, mode):
    """{'score': ..., 'weights': ... or None, 'ties': ...} in plain words for the pages."""
    spec = normalize_ranking(spec, mode)
    cat = METRICS[mode]
    first = 'lowest first' if spec['direction'] == 'asc' else 'highest first'
    lower = lambda t: t[0].lower() + t[1:]   # noqa: E731
    ties = ', then '.join(lower(cat[t][0]) for t in spec['tiebreak'])
    out = {'score': f"{cat[spec['metric']][0]}, {first}", 'ties': (ties[0].upper() + ties[1:]) if ties else 'None',
           'weights': None}
    if mode != 'os':
        w = describe_weights(spec['weights'])
        out['weights'] = w[0].upper() + w[1:]
    return out


def class_today():
    return (datetime.now(timezone.utc) + timedelta(hours=CLASS_UTC_OFFSET_HOURS)).date()


def current_round_key(today=None):
    """The schedule row running today, else None (before the start or after the final)."""
    today = today or class_today()
    for row in SCHEDULE:
        if row['start'] <= today <= row['end']:
            return row['key']
    return None


def format_days(row):
    fmt = lambda d: d.strftime('%a %d %b').replace(' 0', ' ')   # noqa: E731
    if row['start'] == row['end']:
        return fmt(row['start'])
    joiner = 'and' if (row['end'] - row['start']).days == 1 else 'to'
    return f"{fmt(row['start'])} {joiner} {fmt(row['end'])}"


# --- FAQ example strategies (all run in the test suite) --------------------------------------
EXAMPLES = {
    'tit_for_tat': '''def tit_for_tat(last_moves, my_history, opponents_histories, meta):
    if not last_moves:
        return 'C'
    return last_moves[0]''',

    'slow_start': '''def slow_start(last_moves, my_history, opponents_histories, meta):
    # Be friendly for the first 5 rounds, then copy the opponent.
    if meta['round'] < 5 or not last_moves:
        return 'C'
    return last_moves[0]''',

    'generous_tit_for_tat': '''def generous_tit_for_tat(last_moves, my_history, opponents_histories, meta):
    # Like Tit for Tat, but forgive a defection about 1 time in 10.
    if not last_moves or last_moves[0] == 'C':
        return 'C'
    if meta['rng'].random() < 0.1:
        return 'C'
    return 'D\'''',

    'careful_in_crowds': '''def careful_in_crowds(last_moves, my_history, opponents_histories, meta):
    # In a big group, only cooperate if nobody defected last round.
    if not last_moves:
        return 'C'
    if meta['n_players'] > 2:
        return 'C' if 'D' not in last_moves else 'D'
    return last_moves[0]''',

    'adapts_to_the_game': '''def adapts_to_the_game(last_moves, my_history, opponents_histories, meta):
    game = meta['tournament_info'].get('format')
    if not last_moves:
        return 'C'
    if game == 'os_simulation':
        # last_moves[0] is 'D' when the computer is busy. Give way when it is busy.
        return 'C' if last_moves[0] == 'D' else 'D'
    if game == 'n_player':
        return 'C' if last_moves.count('C') * 2 >= len(last_moves) else 'D'
    return last_moves[0]''',

    'reads_the_table': '''def reads_the_table(last_moves, my_history, opponents_histories, meta):
    table = meta['tournament_info'].get('payoff_matrix')
    if not last_moves:
        return 'C'
    if not table:                      # N-Player and OS Simulation have no 2x2 table
        return last_moves[0]
    # My points for one round: table[my_move + their_move][0]
    greed = table['DC'][0] - table['CC'][0]   # extra I get by betraying a cooperator
    # When betraying pays 3 or more, answer a defection for two rounds instead of one.
    if greed >= 3 and 'D' in opponents_histories[0][-2:]:
        return 'D'
    return last_moves[0]''',

    'reads_the_jar': """def reads_the_jar(last_moves, my_history, opponents_histories, meta):
    info = meta['tournament_info']
    if not last_moves:
        return 'C'
    if info.get('format') != 'n_player':
        return last_moves[0]
    jar = info['payoff_model']
    b, c = jar.get('b', 0), jar.get('c', 1)
    group = meta['n_players']
    # If everyone puts a coin in, each player gets b * group - c. If nobody does, 0.
    worth_it = b * group - c > 0
    # Cooperate while that is worth it and at least half the others cooperated last round.
    return 'C' if worth_it and last_moves.count('C') * 2 >= len(last_moves) else 'D'""",

    'knows_the_ranking': '''def knows_the_ranking(last_moves, my_history, opponents_histories, meta):
    ranking = meta['tournament_info'].get('ranking') or {}
    if not last_moves:
        return 'C'
    if ranking.get('metric') == 'cooperation_percentage':
        return 'C'          # this round rewards cooperating
    return last_moves[0]''',
}
