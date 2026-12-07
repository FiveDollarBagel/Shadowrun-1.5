"""RQ1 persistent eight-player queue. Trusted-adapter API; no network or game IO.

One coordinator owns voice snapshots. SQLite serializes concurrent commands.
This is NOT an authentication boundary: the future Discord adapter must derive
the actor from verified interactions and the account link from the auth service.
Launch requests are durable intents, not permission to spawn from a Discord DM.
"""
import starter_elo
import ranked_queues
import hashlib
import itertools
import json
import math
import re
import sqlite3
import time
import uuid
from contextlib import contextmanager

READY_SECONDS = 180
DIAGNOSTIC_READY_SECONDS = 300
VOICE_FRESH_SECONDS = 15


def require(ok, message):
    if not ok:
        raise ValueError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


def valid_player_id(value):
    return (isinstance(value, str) and re.fullmatch(r'53485255[0-9a-f]{8}', value)
            and 0x20000000 <= int(value[8:], 16) < 0x60000000)


def snowflake(value):
    return isinstance(value, str) and re.fullmatch(r'[1-9][0-9]{0,19}', value) and int(value) < 2**64


def balanced_roster(players):
    """Exhaustively balance the first eight, never wait for closer-rated players.

    Provisional rating is a trusted snapshot, default 1000; no ratings updated.
    Tie break follows stable queue order; team side alternates by match in core.
    """
    require(len(players) in (2, 4, 8, 10, 12, 14, 16), 'Unsupported ranked roster size')
    total = sum(p['rating'] for p in players)
    choices = itertools.combinations(range(1, len(players)), len(players)//2 - 1)
    side = min(((0,) + c for c in choices),
               key=lambda c: (abs(2 * sum(players[i]['rating'] for i in c) - total), c))
    return [{'player_id_hex': p['player_id'], 'team': 0 if i in side else 1}
            for i, p in enumerate(players)]


class Queue:
    def __init__(self, path, clock=time.time, *, size=8, max_active_matches=1):
        require(type(size) is int and size in (2, 8), 'Only eight-player or two-account diagnostic queues supported')
        require(type(max_active_matches) is int and 1<=max_active_matches<=8, "Invalid match capacity")
        self.max_active_matches=max_active_matches
        self.size = size
        self.clock = clock
        # Persisted voice data never authorizes launch after coordinator restart.
        self.voice_epoch = uuid.uuid4().hex
        self.db = sqlite3.connect(str(path), isolation_level=None, timeout=15)
        try:
            self._initialize()
        except BaseException:
            # __init__ did not return an owner who can close this connection.
            # Rollback/context-manager exit alone does not release the handle.
            self.db.close()
            raise

    def _initialize(self):
        size = self.size
        self.db.row_factory = sqlite3.Row
        self.db.execute('PRAGMA foreign_keys=ON')
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA synchronous=FULL')
        version = self.db.execute('PRAGMA user_version').fetchone()[0]
        require(version in (0, 1), 'Unsupported queue database version')
        self.db.executescript('''
        CREATE TABLE IF NOT EXISTS accounts(
          discord_id TEXT PRIMARY KEY, player_id TEXT NOT NULL UNIQUE,
          name TEXT NOT NULL, eligible INTEGER NOT NULL, rating INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS matches(
          id TEXT PRIMARY KEY, status TEXT NOT NULL, created REAL NOT NULL,
          deadline REAL NOT NULL, channel_id TEXT, voice_epoch TEXT,
          voice_at REAL, reason TEXT);
        CREATE TABLE IF NOT EXISTS entries(
          discord_id TEXT PRIMARY KEY REFERENCES accounts(discord_id),
          ticket INTEGER NOT NULL UNIQUE, joined REAL NOT NULL,
          match_id TEXT REFERENCES matches(id));
        CREATE TABLE IF NOT EXISTS members(
          match_id TEXT NOT NULL REFERENCES matches(id),
          discord_id TEXT NOT NULL REFERENCES accounts(discord_id),
          accepted INTEGER NOT NULL DEFAULT 0, in_voice INTEGER NOT NULL DEFAULT 0,
          team INTEGER, rating INTEGER NOT NULL,
          PRIMARY KEY(match_id, discord_id));
        CREATE TABLE IF NOT EXISTS launches(
          match_id TEXT PRIMARY KEY REFERENCES matches(id),
          state TEXT NOT NULL, assignment TEXT NOT NULL, digest TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS events(
          id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL,
          match_id TEXT, payload TEXT NOT NULL, created REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value INTEGER NOT NULL);
        INSERT OR IGNORE INTO meta VALUES('ticket', 0);
        INSERT OR IGNORE INTO meta VALUES('side', 0);
        INSERT OR IGNORE INTO meta VALUES('pairing_paused', 0);
        PRAGMA user_version=1;
        ''')
        with self.transaction():
            # Existing RQ1 databases are always eight-player databases.
            prior = self.db.execute("SELECT value FROM meta WHERE key='queue_size'").fetchone()
            if prior is None:
                existing = self.db.execute('SELECT 1 FROM matches LIMIT 1').fetchone()
                require(not existing or size == 8, 'Existing RQ1 history requires eight-player mode')
                self.db.execute("INSERT INTO meta VALUES('queue_size',?)", (size,))
            else:
                require(prior[0] == size, 'Queue size cannot change inside an existing database')
            if self.size == 8: ranked_queues.setup(self)

    def close(self):
        self.db.close()

    def now(self):
        value = self.clock()
        require(type(value) in (int, float) and math.isfinite(value) and value >= 0,
                'Invalid coordinator clock')
        return value

    @contextmanager
    def transaction(self):
        self.db.execute('BEGIN IMMEDIATE')
        try:
            yield
            self.db.execute('COMMIT')
        except BaseException:
            self.db.execute('ROLLBACK')
            raise

    def event(self, kind, match_id, payload):
        self.db.execute('INSERT INTO events(kind,match_id,payload,created) VALUES(?,?,?,?)',
                        (kind, match_id, canonical(payload), self.now()))

    def link_account(self, discord_id, player_id, name, eligible=True, rating=None):
        """Administrative/auth-adapter operation, NEVER a user-supplied binding.

        Binding cannot be changed by rejoining; changing names is harmless.
        Rating is fixed while a user is queued/reserved. Eligibility loss after
        worker claim emits an intervention event; cannot pretend a game stopped.
        """
        require(snowflake(discord_id) and valid_player_id(player_id), 'Invalid account IDs')
        require(isinstance(name, str) and 0 < len(name) <= 100, 'Invalid display name')
        if rating is None:
            old_rating=self.db.execute('SELECT rating FROM accounts WHERE discord_id=?',(discord_id,)).fetchone()
            rating=old_rating[0] if old_rating else starter_elo.START
        require(type(eligible) is bool and type(rating) in (int,float) and math.isfinite(rating) and 0 <= rating <= 10000,
                'Invalid membership/rating')
        with self.transaction():
            old = self.db.execute('SELECT * FROM accounts WHERE discord_id=?', (discord_id,)).fetchone()
            if old:
                require(old['player_id'] == player_id, 'Account relinking requires separate administration')
                queued = self.db.execute('SELECT * FROM entries WHERE discord_id=?', (discord_id,)).fetchone()
                require(not queued or old['rating'] == rating, 'Cannot change a queued rating')
            self.db.execute('''INSERT INTO accounts VALUES(?,?,?,?,?)
              ON CONFLICT(discord_id) DO UPDATE SET name=excluded.name,
              eligible=excluded.eligible, rating=excluded.rating''',
                            (discord_id, player_id, name, int(eligible), rating))
            if not eligible:
                self._remove(discord_id, 'membership_lost', intervention=True)

    def join(self, discord_id, mode="4v4", *, rating=None):
        if self.size == 8: return ranked_queues.join(self, discord_id, mode, rating)
        self.tick()
        with self.transaction():
            account = self.db.execute('SELECT * FROM accounts WHERE discord_id=?', (discord_id,)).fetchone()
            require(account and account['eligible'], 'Linked eligible account required')
            entry = self.db.execute('SELECT * FROM entries WHERE discord_id=?', (discord_id,)).fetchone()
            if entry:
                return dict(entry)
            self.db.execute("UPDATE meta SET value=value+1 WHERE key='ticket'")
            ticket = self.db.execute("SELECT value FROM meta WHERE key='ticket'").fetchone()[0]
            self.db.execute('INSERT INTO entries VALUES(?,?,?,NULL)', (discord_id, ticket, self.now()))
            self.event('queue_joined', None, {'discord_id': discord_id})
            self._pump()
            return dict(self.db.execute('SELECT * FROM entries WHERE discord_id=?', (discord_id,)).fetchone())

    def leave(self, discord_id):
        self.tick()
        with self.transaction():
            self._remove(discord_id, 'left_queue')
            self._pump()

    def _remove(self, discord_id, reason, intervention=False):
        e = self.db.execute('SELECT * FROM entries WHERE discord_id=?', (discord_id,)).fetchone()
        if not e:
            return
        if e['match_id']:
            m = self._match(e['match_id'])
            if m['status'] == 'starting':
                require(intervention, 'Launch claimed; controller must resolve the match first')
                self.event('controller_intervention_required', m['id'],
                           {'discord_id': discord_id, 'reason': reason})
                return
            if (self.size == 8 and m['status'] == 'ready_check'
                    and ranked_queues.target(self, m['id']) > 8):
                self.db.execute('DELETE FROM members WHERE match_id=? AND discord_id=?', (m['id'], discord_id))
                self.db.execute('DELETE FROM entries WHERE discord_id=?', (discord_id,))
            else:
                self._cancel(m['id'], reason, remove={discord_id})
        else:
            self.db.execute('DELETE FROM entries WHERE discord_id=?', (discord_id,))
        self.event('queue_left', e['match_id'], {'discord_id': discord_id, 'reason': reason})

    def _match(self, match_id):
        m = self.db.execute('SELECT * FROM matches WHERE id=?', (match_id,)).fetchone()
        require(m is not None, 'Unknown match')
        return m

    def _open_check(self, match_id):
        m = self._match(match_id)
        require((self.size == 8 and m['status'] == 'start_pending') or
                (m['status'] in ('ready_check','start_pending') and self.now() < m['deadline']),
                'This ready check is closed or expired')
        return m

    def _pump(self):
        if self.size == 8: return ranked_queues.pump(self, READY_SECONDS)
        # Configured capacity bounds independent reserved/starting matches.
        if self.db.execute("SELECT value FROM meta WHERE key='pairing_paused'").fetchone()[0]:
            return
        while True:
            busy = self.db.execute("SELECT COUNT(*) FROM matches WHERE status IN ('ready_check','start_pending','starting')").fetchone()[0]
            if busy>=self.max_active_matches:
                return
            players = self.db.execute('''SELECT a.*,e.ticket FROM entries e JOIN accounts a USING(discord_id)
              WHERE e.match_id IS NULL AND a.eligible=1 ORDER BY ticket LIMIT ?''', (self.size,)).fetchall()
            if len(players) < self.size:
                return
            mid, now = uuid.uuid4().hex, self.now()
            self.db.execute('INSERT INTO matches(id,status,created,deadline) VALUES(?,?,?,?)',
                            (mid, 'ready_check', now, now + DIAGNOSTIC_READY_SECONDS))
            for p in players:
                self.db.execute('UPDATE entries SET match_id=? WHERE discord_id=?', (mid, p['discord_id']))
                self.db.execute('INSERT INTO members(match_id,discord_id,rating) VALUES(?,?,?)',
                                (mid, p['discord_id'], p['rating']))
            self.event('ready_check_created', mid, {'discord_ids': [p['discord_id'] for p in players],
                       'deadline': now + DIAGNOSTIC_READY_SECONDS,
                       'notification_intent': 'dm_accept_decline_and_match_channel_fallback',
                       'voice_intent': 'create_staging_channel'})

    def bind_staging(self, match_id, channel_id):
        require(snowflake(channel_id), 'Invalid staging channel ID')
        self.tick()
        with self.transaction():
            m = self._open_check(match_id)
            require(m['channel_id'] in (None, channel_id), 'Staging channel already bound')
            self.db.execute('UPDATE matches SET channel_id=? WHERE id=?', (channel_id, match_id))

    def accept(self, match_id, discord_id):
        self.tick()
        with self.transaction():
            m = self._open_check(match_id)
            if self.size == 8: require(m['status']=='ready_check' or self._qualified(m),'This ready check has closed')
            member = self.db.execute('SELECT 1 FROM members WHERE match_id=? AND discord_id=?',
                                     (match_id, discord_id)).fetchone()
            require(member, 'Only assigned players can accept')
            a = self.db.execute('SELECT eligible FROM accounts WHERE discord_id=?', (discord_id,)).fetchone()
            require(a[0], 'Membership required')
            self.db.execute('UPDATE members SET accepted=1 WHERE match_id=? AND discord_id=?',
                            (match_id, discord_id))
            self._advance(match_id)

    def decline(self, match_id, discord_id):
        self.tick()
        with self.transaction():
            self._open_check(match_id)
            require(self.db.execute('SELECT 1 FROM members WHERE match_id=? AND discord_id=?',
                                   (match_id, discord_id)).fetchone(), 'Only assigned players can decline')
            if self.size==8 and ranked_queues.target(self,match_id)>8 and self._match(match_id)['status']=='ready_check':
                ranked_queues.release(self,match_id,discord_id,drop_format=True)
                self.db.execute('DELETE FROM members WHERE match_id=? AND discord_id=?',(match_id,discord_id))
            else:self._cancel(match_id, 'declined', remove={discord_id})
            self._pump()

    def voice_snapshot(self, match_id, channel_id, discord_ids):
        """Complete current channel membership from a synchronized Gateway cache.

        Adapter must stop publishing snapshots when disconnected and call
        voice_sync_lost. REST/browser bodies must not call this trusted API.
        Out-of-order Gateway events must be handled by the adapter, not replayed.
        """
        require(isinstance(discord_ids, (list, set, tuple)) and len(discord_ids) <= 1000
                and all(snowflake(i) for i in discord_ids), 'Invalid voice snapshot')
        self.tick()
        with self.transaction():
            m = self._open_check(match_id)
            require(m['channel_id'] is not None and m['channel_id'] == channel_id, 'Wrong staging channel')
            self.db.execute('UPDATE members SET in_voice=0 WHERE match_id=?', (match_id,))
            self.db.executemany('UPDATE members SET in_voice=1 WHERE match_id=? AND discord_id=?',
                                [(match_id, d) for d in set(discord_ids)])
            self.db.execute('UPDATE matches SET voice_epoch=?,voice_at=? WHERE id=?',
                            (self.voice_epoch, self.now(), match_id))
            self._advance(match_id)

    def voice_sync_lost(self):
        self.voice_epoch = uuid.uuid4().hex
        with self.transaction():
            self.db.execute("UPDATE matches SET voice_epoch=NULL WHERE status IN ('ready_check','start_pending')")

    def _fresh(self, match):
        return (match['voice_epoch'] == self.voice_epoch and match['voice_at'] is not None
                and 0 <= self.now() - match['voice_at'] <= VOICE_FRESH_SECONDS)

    def _qualified(self, match):
        if self.size == 8:
            count = ranked_queues.target(self,match['id'])
            row = self.db.execute('''SELECT count(*),coalesce(sum(m.accepted=1 AND a.eligible=1),0)
                FROM members m JOIN accounts a USING(discord_id) WHERE m.match_id=?''',(match['id'],)).fetchone()
            return row[0] == row[1] == count
        count = self.db.execute('''SELECT count(*) FROM members m JOIN accounts a USING(discord_id)
          WHERE match_id=? AND accepted=1 AND in_voice=1 AND eligible=1''', (match['id'],)).fetchone()[0]
        return count == self.size and self._fresh(match)

    def _advance(self, match_id):
        m = self._match(match_id)
        if m['status'] not in ('ready_check', 'start_pending') or not self._qualified(m):
            return
        if m['status'] == 'start_pending':
            return
        players = self.db.execute('''SELECT a.player_id,m.rating,m.discord_id FROM members m
          JOIN accounts a USING(discord_id) JOIN entries e USING(discord_id)
          WHERE m.match_id=? ORDER BY e.ticket''', (match_id,)).fetchall()
        roster = balanced_roster(players)
        side = self.db.execute("SELECT value FROM meta WHERE key='side'").fetchone()[0] % 2
        self.db.execute("UPDATE meta SET value=value+1 WHERE key='side'")
        for p, r in zip(players, roster):
            r['team'] ^= side
            self.db.execute('UPDATE members SET team=? WHERE match_id=? AND discord_id=?',
                            (r['team'], match_id, p['discord_id']))
        mode = 'diagnostic' if self.size == 2 else ('ranked_2v2' if ranked_queues.mode_of(self, match_id)=='2v2' else ('ranked' if len(players)==8 else f'ranked_{len(players)//2}v{len(players)//2}'))
        native = {'schema': 'shadowrun.rg3.roster.v1', 'mode': mode, 'players': roster}
        native_hash = hashlib.sha256(canonical(native).encode()).hexdigest()
        assignment = {'schema': 'shadowrun.rg3.launch-assignment.v1', 'run_id': match_id,
                      'owner_tag': f'{0x70000000 | (int(match_id[:8],16)&0x0fffffff):08X}',
                      'roster': native, 'roster_sha256': native_hash}
        raw = canonical(assignment)
        self.db.execute('INSERT INTO launches VALUES(?,?,?,?)',
                        (match_id, 'pending', raw, hashlib.sha256(raw.encode()).hexdigest()))
        self.db.execute("UPDATE matches SET status='start_pending' WHERE id=?", (match_id,))
        self.event('server_start_requested', match_id, {'assignment_sha256': hashlib.sha256(raw.encode()).hexdigest(),
                   'requires_in_game_manual_ready': True, 'native_gate_seconds': 5, 'rank_updates': False})

    def pending_launches(self):
        # Read is not a claim: workers MUST use claim_launch before any side effect.
        return [dict(r) for r in self.db.execute("SELECT * FROM launches WHERE state='pending'")]

    def claim_launch(self, match_id):
        """Atomic handoff. Recheck voice and eligibility immediately before start.

        Once claimed, never automatically reissue after a crash: the future
        worker must reconcile by stable run_id before spawning or releasing it.
        """
        self.tick()
        with self.transaction():
            m = self._open_check(match_id)
            require(m['status'] == 'start_pending' and self._qualified(m), 'All assigned players must still qualify for this match')
            request = self.db.execute('SELECT * FROM launches WHERE match_id=?', (match_id,)).fetchone()
            require(request and request['state'] == 'pending', 'Launch already claimed or cancelled')
            require(hashlib.sha256(request['assignment'].encode()).hexdigest() == request['digest'], 'Assignment digest mismatch')
            self.db.execute("UPDATE launches SET state='claimed' WHERE match_id=?", (match_id,))
            self.db.execute("UPDATE matches SET status='starting' WHERE id=?", (match_id,))
            self.event('server_start_claimed', match_id, {'run_id': match_id})
            return json.loads(request['assignment'])

    def resolve_failed_start(self, match_id, *, confirmed_no_game):
        """Trusted controller only: must reconcile/stop its exact run first.

        RQ1 cannot itself establish confirmed_no_game. A False/absent proof
        cannot release accounts, and no automated retry can spawn two games.
        """
        require(confirmed_no_game is True, 'Controller must confirm no game remains')
        with self.transaction():
            m = self._match(match_id)
            require(m['status'] == 'starting', 'No claimed start to reconcile')
            self._cancel(match_id, 'start_failed', remove=set(), allow_claimed=True)
            self._pump()

    def complete_preview(self, match_id):
        """RQ2 pilot only: consume an UNCLAIMED intent, never a running match.

        No game worker is connected to the pilot DB. Completion means only
        Discord acceptance + attendance passed, never a completed game/result.
        """
        self.tick()
        with self.transaction():
            m = self._open_check(match_id)
            require(m['status'] == 'start_pending' and self._qualified(m), 'Preview readiness is incomplete')
            launch = self.db.execute('SELECT state FROM launches WHERE match_id=?', (match_id,)).fetchone()
            require(launch and launch[0] == 'pending', 'Preview cannot release a claimed launch')
            self.db.execute("UPDATE launches SET state='preview_only' WHERE match_id=?", (match_id,))
            self.db.execute("UPDATE matches SET status='preview_complete' WHERE id=?", (match_id,))
            self.db.execute('DELETE FROM entries WHERE match_id=?', (match_id,))
            self.event('preview_complete', match_id, {'game_started': False, 'rank_updates': False})
            self._pump()

    def cancel_preview(self, match_id):
        """Operator aborts an unclaimed pilot check; no penalties or auto-requeue."""
        with self.transaction():
            self._open_check(match_id)
            ids = {r[0] for r in self.db.execute('SELECT discord_id FROM members WHERE match_id=?', (match_id,))}
            self._cancel(match_id, 'operator_cancelled_preview', ids)
            self._pump()

    def _cancel(self, match_id, reason, remove, allow_claimed=False):
        m = self._match(match_id)
        require(m['status'] in ('ready_check', 'start_pending') or
                (allow_claimed and m['status'] == 'starting'), 'Match cannot be cancelled here')
        self.db.execute('UPDATE matches SET status=?,reason=? WHERE id=?', ('cancelled', reason, match_id))
        self.db.execute("UPDATE launches SET state='cancelled' WHERE match_id=?", (match_id,))
        ids = [r[0] for r in self.db.execute('SELECT discord_id FROM members WHERE match_id=?', (match_id,))]
        removed = set(remove)
        for did in ids:
            eligible = self.db.execute('SELECT eligible FROM accounts WHERE discord_id=?', (did,)).fetchone()[0]
            if self.size==8 and eligible and not (did in removed and reason=='left_queue'):
                ranked_queues.release(self,match_id,did,drop_format=did in removed)
            elif did in removed or not eligible:
                removed.add(did)
                self.db.execute('DELETE FROM entries WHERE discord_id=?', (did,))
            else:
                self.db.execute('UPDATE entries SET match_id=NULL WHERE discord_id=?', (did,))
        self.event('ready_check_cancelled', match_id,
                   {'reason': reason, 'removed': sorted(removed), 'retained_priority': sorted(set(ids)-removed),
                    'rating_penalty': 0})

    def tick(self):
        """Future coordinator calls at least once a second, including after restart."""
        with self.transaction():
            expired = self.db.execute("SELECT * FROM matches WHERE status IN ('ready_check','start_pending') AND deadline<=?",
                                      (self.now(),)).fetchall()
            for m in expired:
                members = self.db.execute('SELECT * FROM members WHERE match_id=?', (m['id'],)).fetchall()
                if self.size == 8 and m['status']=='start_pending': continue
                if self.size==8 and getattr(self,'gateway_available',True) and ranked_queues.fallback(self,m['id']):continue
                if self.size == 8 and getattr(self, 'gateway_available', True):
                    remove = {p['discord_id'] for p in members if not p['accepted']}
                    reason = 'ready_timeout'
                elif self.size == 8 or not self._fresh(m):
                    # Cannot distinguish absence from lost Discord state. Requeue
                    # everybody, suspend pairing until explicit recovery, and
                    # impose no no-show classification.
                    remove = set()
                    reason = 'discord_unavailable' if self.size == 8 else 'voice_state_unavailable'
                    self.db.execute("UPDATE meta SET value=1 WHERE key='pairing_paused'")
                else:
                    remove = {p['discord_id'] for p in members if not (p['accepted'] and p['in_voice'])}
                    reason = 'ready_timeout' if remove else 'coordinator_start_timeout'
                self._cancel(m['id'], reason, remove)
            self._pump()

    def retry_pairing(self):
        """Trusted coordinator after connectivity recovery, not a user timeout bypass."""
        self.tick()
        with self.transaction():
            self.db.execute("UPDATE meta SET value=0 WHERE key='pairing_paused'")
            self._pump()

    def state(self):
        # A coherent read snapshot; views never trigger timers or server actions.
        self.db.execute('BEGIN')
        try:
            queue = [dict(r) for r in self.db.execute('''SELECT e.*,a.name FROM entries e JOIN accounts a USING(discord_id)
              ORDER BY ticket''')]
            matches = []
            for row in self.db.execute("SELECT * FROM matches WHERE status!='cancelled' ORDER BY created,id"):
                m = dict(row)
                m['members'] = [dict(p) for p in self.db.execute('SELECT * FROM members WHERE match_id=? ORDER BY discord_id', (m['id'],))]
                m['voice_fresh'] = self._fresh(m)
                matches.append(m)
            return {'schema': 'shadowrun.rq1.state.v1', 'rank_updates': False,
                    'pairing_paused': bool(self.db.execute("SELECT value FROM meta WHERE key='pairing_paused'").fetchone()[0]),
                    'live_discord_connected': False, 'live_server_worker_connected': False,
                    'queue': queue, 'matches': matches}
        finally:
            self.db.execute('COMMIT')

    def events_after(self, sequence=0):
        require(type(sequence) is int and sequence >= 0, 'Invalid event sequence')
        return [{**dict(r), 'payload': json.loads(r['payload'])} for r in
                self.db.execute('SELECT * FROM events WHERE id>? ORDER BY id LIMIT 1000', (sequence,))]
