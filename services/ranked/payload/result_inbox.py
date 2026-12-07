"""RX2 durable ranked-result intake core. No HTTP listener and no rating writes.

Trusted controller calls register/bind_native/revoke. Only a per-assignment
credential may call submit. import_evidence never grants server authority.
"""
import hashlib
import json
import re
import secrets
import sqlite3
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

MAX_BYTES = 2 * 1024 * 1024
MODES = {'DeathMatch', 'Extraction', 'CTF'}
HEX64 = re.compile(r'[0-9a-f]{64}')


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False)


def digest(value):
    return hashlib.sha256(canonical(value).encode('utf-8')).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def bounded_copy(value):
    raw = canonical(value).encode('utf-8')
    require(len(raw) <= MAX_BYTES, 'Document exceeds 2 MiB')
    return json.loads(raw)


def read_json(path):
    def pairs(items):
        out = {}
        for k, v in items:
            require(k not in out, 'Duplicate JSON property')
            out[k] = v
        return out
    def constant(_):
        raise ValueError('Nonfinite JSON number')
    with Path(path).open('rb') as stream:
        data = stream.read(MAX_BYTES + 1)
    require(len(data) <= MAX_BYTES, 'Document exceeds 2 MiB')
    return json.loads(data, object_pairs_hook=pairs, parse_constant=constant)


def player_id(value):
    return (isinstance(value, str) and re.fullmatch(r'53485255[0-9a-f]{8}', value) is not None
            and 0x20000000 <= int(value[8:], 16) < 0x60000000)


def hex_value(value, length):
    return isinstance(value, str) and re.fullmatch('[0-9a-f]{%d}' % length, value) is not None


def uid(value):
    try:
        return isinstance(value, str) and str(uuid.UUID(value)) == value and uuid.UUID(value).int != 0
    except ValueError:
        return False


def identifier(value):
    return isinstance(value, str) and re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.-]{0,95}', value) is not None


def validate_export(report):
    report = bounded_copy(report)
    require(isinstance(report, dict) and report.get('schema') == 'shadowrun.rx1.export.v1'
            and report.get('version') == 'RX1', 'Unsupported export')
    require(all(report.get(k) is False for k in ('rating_ready', 'rank_updates', 'authoritative_results', 'source_trusted')),
            'RX1 must remain untrusted evidence')
    require(hex_value(report.get('source_archive_sha256'), 64), 'Invalid archive hash')
    require(isinstance(report.get('capture'), dict), 'Missing capture metadata')
    matches = report.get('matches')
    require(isinstance(matches, list) and 0 < len(matches) <= 32, 'Invalid match count')
    ids = set()
    for m in matches:
        require(isinstance(m, dict) and hex_value(m.get('observation_id'), 64), 'Invalid observation ID')
        require(m['observation_id'] not in ids, 'Duplicate observation ID')
        ids.add(m['observation_id'])
        require(m.get('rating_ready') is False, 'Observation must not authorize ratings')
        require(hex_value(m.get('native_game_id'), 32) and int(m['native_game_id'], 16) != 0, 'Invalid native ID')
        require(m.get('mode_native') in MODES and isinstance(m.get('map_path'), str)
                and 0 < len(m['map_path']) <= 512, 'Invalid mode/map')
        require(m.get('status') in ('incomplete', 'terminal_observed'), 'Invalid match status')
        for name in ('humans', 'bots', 'review_flags', 'human_roster_changes', 'missing_human_stat_ids', 'native_excluded_rows'):
            require(isinstance(m.get(name), list), 'Missing list: ' + name)
        require(len(m['humans']) + len(m['bots']) <= 16, 'Too many scoreboard rows')
        require(all(isinstance(x, str) for x in m['review_flags']), 'Invalid review flags')
        for row in m['humans'] + m['bots']:
            require(isinstance(row, dict) and isinstance(row.get('scoreboard_values'), dict)
                    and isinstance(row.get('source_words_u32'), dict), 'Invalid scoreboard row')
        # This is a consistency check, not proof of authenticity.
        expected = digest(['RX1', report['source_archive_sha256'],
                           [m['native_game_id'], m['mode_native'], m['map_path']], m.get('first_sequence')])
        require(m['observation_id'] == expected, 'Observation identity mismatch')
    return report


def validate_assignment(a):
    a = bounded_copy(a)
    require(a.get('schema') == 'shadowrun.rx2.assignment.v1' and a.get('server_kind') == 'ranked', 'Ranked assignment required')
    require(uid(a.get('match_id')) and uid(a.get('series_id')), 'Invalid controller IDs')
    require(type(a.get('game_number')) is int and 1 <= a['game_number'] <= 3, 'Invalid series game number')
    require(identifier(a.get('instance_id')) and identifier(a.get('service')), 'Invalid server instance/service')
    require(a['service'] != 'shadowrun-dedicated.service', 'Public dedicated server is not a ranked instance')
    require(uid(a.get('boot_id')) and type(a.get('pid')) is int and a['pid'] > 0
            and type(a.get('process_start_ticks')) is int and a['process_start_ticks'] > 0, 'Missing process identity')
    require(a.get('mode_native') in MODES and isinstance(a.get('map_path'), str)
            and 0 < len(a['map_path']) <= 512, 'Invalid mode/map')
    require(isinstance(a.get('sha256'), dict)
            and all(hex_value(a['sha256'].get(k), 64) for k in ('shadowrun.exe', 'xlive.dll')), 'Missing build hashes')
    roster = a.get('players')
    require(isinstance(roster, list) and len(roster) == 8, 'Exactly eight assigned players required')
    require(all(isinstance(p, dict) and player_id(p.get('player_id_hex'))
                and type(p.get('team')) is int and p['team'] in (0, 1) for p in roster), 'Invalid assigned player/team')
    require(len({p['player_id_hex'] for p in roster}) == 8 and [sum(p['team'] == t for p in roster) for t in (0, 1)] == [4, 4],
            'Eight unique accounts, four per team required')
    return a


def binding_issues(a, native_id, report, m):
    issues = []
    c = report['capture']
    if c.get('version') != 'RS1' or c.get('capture_scope') == 'local_process':
        issues.append('not_dedicated_observer')
    for k in ('service', 'boot_id', 'pid', 'process_start_ticks', 'sha256'):
        if c.get(k) != a[k]:
            issues.append('assigned_' + k + '_mismatch')
    for k in ('mode_native', 'map_path'):
        if m[k] != a[k]:
            issues.append('assigned_' + k + '_mismatch')
    if not native_id or native_id != m['native_game_id']:
        issues.append('native_game_not_bound_to_assignment')
    expected = {p['player_id_hex']: p['team'] for p in a['players']}
    actual = {}
    for p in m['humans']:
        pid = p.get('player_id_hex')
        if (not player_id(pid) or pid in actual or p.get('bot') is not False
                or p.get('native_type') != 'humanPlayer' or p.get('roster_match') != 'matched'
                or type(p.get('team_index')) is not int or p['team_index'] not in (0, 1)
                or p.get('team_id_raw') != p['team_index']):
            issues.append('unresolved_human_identity')
        else:
            actual[pid] = p['team_index']
    if actual != expected:
        issues.append('assigned_roster_mismatch')
    if m['bots']:
        issues.append('bots_not_allowed')
    return sorted(set(issues))


def review_issues(report, m):
    # Neither caller flags nor credential possession can authorize ranking.
    issues = set(m['review_flags'])
    issues.update(('rating_policy_not_enabled', 'native_result_certification_pending'))
    if report['capture'].get('error'):
        issues.add('capture_error')
    if report['capture'].get('rejected_samples', 0):
        issues.add('capture_has_rejected_samples_without_per_sample_timestamps')
    if m['status'] != 'terminal_observed':
        issues.add('terminal_not_observed')
    score = m.get('terminal_score')
    winner = m.get('winner_team_raw')
    if (not isinstance(score, list) or len(score) != 2 or any(type(v) is not int or v < 0 for v in score)
            or type(winner) is not int or winner not in (0, 1)
            or score[winner] != 6 or score[1 - winner] >= 6):
        issues.add('invalid_first_to_six_outcome')
    if type(m.get('play_start_sequence')) is not int or m['play_start_sequence'] < 1:
        issues.add('play_start_not_observed')
    if m['human_roster_changes']:
        issues.add('human_roster_changed')
    if m['missing_human_stat_ids'] or m['native_excluded_rows']:
        issues.add('incomplete_scoreboard')
    if type(m.get('terminal_observation_span_seconds')) not in (int, float) or m['terminal_observation_span_seconds'] < 5:
        issues.add('terminal_not_stable_for_five_seconds')
    return sorted(issues)


def outcome(m):
    # Ignore display names, sample sequence and entity handles; preserve every
    # numeric stat and raw word. A changed upkeep counter is a real conflict.
    return dict(native_game_id=m['native_game_id'], mode_native=m['mode_native'], map_path=m['map_path'],
                terminal_score=m.get('terminal_score'), winner_team_raw=m.get('winner_team_raw'),
                round_counter_raw=m.get('round_counter_raw'),
                humans=sorted([dict(player_id_hex=p['player_id_hex'], team=p['team_index'],
                                    scoreboard_values=p['scoreboard_values'], source_words_u32=p['source_words_u32'])
                               for p in m['humans']], key=lambda p: p['player_id_hex']))


class Inbox:
    def __init__(self, path, clock=time.time):
        self.path = str(path)
        self.clock = clock
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with self.transaction() as db:
            app_id = db.execute('PRAGMA application_id').fetchone()[0]
            version = db.execute('PRAGMA user_version').fetchone()[0]
            existing = db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall()
            require((app_id == 0 and version == 0 and not existing)
                    or (app_id == 0x53525832 and version == 2),
                    'Not an RX2 inbox database; existing databases are preserved')
            db.execute('CREATE TABLE IF NOT EXISTS assignments (match_id TEXT PRIMARY KEY, series_id TEXT NOT NULL, game_number INTEGER NOT NULL, instance_id TEXT NOT NULL, definition TEXT NOT NULL, token_hash TEXT UNIQUE NOT NULL, expires INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0, native_id TEXT, UNIQUE(series_id,game_number))')
            db.execute('CREATE UNIQUE INDEX IF NOT EXISTS native_assignment ON assignments(instance_id,native_id) WHERE native_id IS NOT NULL')
            db.execute('CREATE TABLE IF NOT EXISTS evidence (digest TEXT PRIMARY KEY, document TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS receipts (match_id TEXT NOT NULL REFERENCES assignments(match_id), evidence_digest TEXT NOT NULL REFERENCES evidence(digest), observation_id TEXT NOT NULL, binding_issues TEXT NOT NULL, review_issues TEXT NOT NULL, outcome_hash TEXT, PRIMARY KEY(match_id,evidence_digest,observation_id))')
            db.execute('CREATE TABLE IF NOT EXISTS results (match_id TEXT PRIMARY KEY REFERENCES assignments(match_id), first_hash TEXT NOT NULL, first_outcome TEXT NOT NULL, conflict INTEGER NOT NULL DEFAULT 0)')
            db.execute('PRAGMA user_version=2')
            db.execute('PRAGMA application_id=1397905458')

    @contextmanager
    def transaction(self):
        db = sqlite3.connect(self.path, timeout=15, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA foreign_keys=ON')
        db.execute('PRAGMA synchronous=FULL')
        try:
            db.execute('BEGIN IMMEDIATE')
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def register(self, assignment, lifetime=86400):
        """Controller-only operation, not an upload endpoint. Returns secret ONCE."""
        a = validate_assignment(assignment)
        require(type(lifetime) is int and 60 <= lifetime <= 172800, 'Invalid credential lifetime')
        token = secrets.token_hex(32)
        with self.transaction() as db:
            db.execute('INSERT INTO assignments(match_id,series_id,game_number,instance_id,definition,token_hash,expires) VALUES(?,?,?,?,?,?,?)',
                       (a['match_id'], a['series_id'], a['game_number'], a['instance_id'], canonical(a),
                        hashlib.sha256(token.encode()).hexdigest(), int(self.clock()) + lifetime))
        return token

    def bind_native(self, match_id, native_id):
        """Controller-only binding from the launched instance, never from upload."""
        require(hex_value(native_id, 32) and int(native_id, 16) != 0, 'Invalid native game ID')
        with self.transaction() as db:
            a = db.execute('SELECT native_id,revoked FROM assignments WHERE match_id=?', (match_id,)).fetchone()
            require(a is not None and not a['revoked'], 'Unknown or revoked assignment')
            require(a['native_id'] in (None, native_id), 'Native game binding is immutable')
            db.execute('UPDATE assignments SET native_id=? WHERE match_id=?', (native_id, match_id))

    def revoke(self, match_id):
        with self.transaction() as db:
            require(db.execute('UPDATE assignments SET revoked=1 WHERE match_id=?', (match_id,)).rowcount == 1, 'Unknown assignment')

    def import_evidence(self, report):
        report = validate_export(report)
        key = digest(report)
        with self.transaction() as db:
            added = db.execute('INSERT OR IGNORE INTO evidence VALUES (?,?)', (key, canonical(report))).rowcount
        return {'status': 'stored_untrusted' if added else 'duplicate', 'evidence_digest': key,
                'match_observations': len(report['matches']), 'rank_updates': False}

    def submit(self, match_id, token, report, observation_id):
        """Internal service adapter. Credential grants attribution, not correctness.

        A future HTTP adapter must require TLS and never log this token. This
        module deliberately exposes no network route or controller credentials.
        """
        require(hex_value(token, 64), 'Unauthorized result submission')
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        with self.transaction() as db:
            a = db.execute('SELECT * FROM assignments WHERE match_id=?', (match_id,)).fetchone()
            require(a is not None and secrets.compare_digest(token_hash, a['token_hash'])
                    and not a['revoked'] and self.clock() < a['expires'], 'Unauthorized result submission')
            report = validate_export(report)
            matches = [m for m in report['matches'] if m['observation_id'] == observation_id]
            require(len(matches) == 1, 'Selected observation not found')
            m = matches[0]
            bissues = binding_issues(json.loads(a['definition']), a['native_id'], report, m)
            rissues = review_issues(report, m)
            key = digest(report)
            old = db.execute('SELECT 1 FROM receipts WHERE match_id=? AND evidence_digest=? AND observation_id=?',
                             (match_id, key, observation_id)).fetchone()
            db.execute('INSERT OR IGNORE INTO evidence VALUES (?,?)', (key, canonical(report)))
            candidate = outcome(m) if not bissues and m['status'] == 'terminal_observed' else None
            candidate_hash = digest(candidate) if candidate is not None else None
            if old:
                status = 'duplicate'
            else:
                db.execute('INSERT INTO receipts VALUES (?,?,?,?,?,?)',
                           (match_id, key, observation_id, canonical(bissues), canonical(rissues), candidate_hash))
                status = 'binding_rejected' if bissues else 'incomplete_review' if candidate is None else 'received_review'
                if candidate is not None:
                    prior = db.execute('SELECT first_hash FROM results WHERE match_id=?', (match_id,)).fetchone()
                    if prior is None:
                        db.execute('INSERT INTO results VALUES (?,?,?,0)', (match_id, candidate_hash, canonical(candidate)))
                    elif prior['first_hash'] != candidate_hash:
                        db.execute('UPDATE results SET conflict=1 WHERE match_id=?', (match_id,))
                        status = 'conflict'
                    else:
                        status = 'same_result_new_evidence'
            state = db.execute('SELECT conflict FROM results WHERE match_id=?', (match_id,)).fetchone()
            return {'status': status, 'match_id': match_id, 'evidence_digest': key,
                    'credential_verified': True, 'assignment_matches': not bissues,
                    'binding_issues': bissues, 'review_issues': rissues,
                    'conflict': bool(state and state['conflict']), 'rating_ready': False, 'rank_updates': False}

    def summary(self):
        with self.transaction() as db:
            return dict(schema='shadowrun.rx2.inbox_summary.v1', rank_updates=False, rating_ready=False,
                        evidence_documents=db.execute('SELECT count(*) FROM evidence').fetchone()[0],
                        assignments=db.execute('SELECT count(*) FROM assignments').fetchone()[0],
                        receipts=db.execute('SELECT count(*) FROM receipts').fetchone()[0],
                        results_held_for_review=db.execute('SELECT count(*) FROM results').fetchone()[0],
                        conflicts=db.execute('SELECT count(*) FROM results WHERE conflict=1').fetchone()[0])
