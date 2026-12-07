"""Curated ranked rotations and the immutable choice sent to each game server."""
import json
import secrets
from pathlib import Path

import map_catalog
import ranked_queues
from queue_core import canonical, require
from series_map_identity import rotation_key

POOL_TABLES = {'4v4': 'rl2_map_pool', '2v2': 'ranked_duos_map_pool'}


def pool_table(mode):
    require(mode in POOL_TABLES, 'Choose 2v2 or 4v4.')
    return POOL_TABLES[mode]


def initialize(q, seed=None):
    with q.transaction():
        for table in POOL_TABLES.values():
            q.db.execute(f'''CREATE TABLE IF NOT EXISTS {table}(
                id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL, entries TEXT NOT NULL)''')
        q.db.execute('CREATE TABLE IF NOT EXISTS rl2_match_settings(match_id TEXT PRIMARY KEY,settings TEXT NOT NULL)')
        q.db.execute('''CREATE TABLE IF NOT EXISTS rl2_map_edits(
            interaction_id TEXT PRIMARY KEY,actor TEXT NOT NULL,entries TEXT NOT NULL,revision INTEGER NOT NULL)''')
        import series_queue
        series_queue.initialize(q)
        # Receipts without a format marker were created by the original 4v4 command.
        q.db.execute('''CREATE TABLE IF NOT EXISTS ranked_duos_map_edits(
            interaction_id TEXT PRIMARY KEY REFERENCES rl2_map_edits(interaction_id))''')
        if not q.db.execute('SELECT 1 FROM rl2_map_pool WHERE id=1').fetchone():
            if seed is None:
                seed = json.loads(Path('/etc/shadowrun-ranked-live/map-pool-seed.json').read_text())
            q.db.execute('INSERT INTO rl2_map_pool VALUES(1,1,?)', (canonical(map_catalog.pool(seed)),))
        first_start = q.db.execute(
            "INSERT OR IGNORE INTO meta(key,value) VALUES('ranked_duos_small_pool_v1',1)"
        ).rowcount
        if first_start:
            small = map_catalog.parse('Poco Small | Attrition\nLobby Small | Attrition\nNerve Center Small | Attrition')
            encoded = canonical(small)
            if not q.db.execute('SELECT 1 FROM ranked_duos_map_pool WHERE id=1').fetchone():
                q.db.execute('INSERT INTO ranked_duos_map_pool VALUES(1,1,?)', (encoded,))
            else:
                revision, previous = current(q, '2v2')
                if previous != small:
                    require(revision < 2**31-1, 'Pool revision limit reached')
                    q.db.execute('UPDATE ranked_duos_map_pool SET revision=?,entries=? WHERE id=1',
                                 (revision + 1, encoded))
                    q.event('ranked_map_pool_updated', None, {'format': '2v2', 'actor': 'small-map update',
                                                              'revision': revision + 1, 'before': previous,
                                                              'after': small})


def current(q, mode='4v4'):
    row = q.db.execute(f'SELECT revision,entries FROM {pool_table(mode)} WHERE id=1').fetchone()
    require(row is not None, f'{mode} map pool is not initialized.')
    return row[0], map_catalog.pool(json.loads(row[1]))


def update(q, text, expected_revision, actor, interaction_id, mode='4v4'):
    table = pool_table(mode)
    ids = map_catalog.parse(text)
    if mode=='2v2':
        require(all(map_catalog.item(i)['map'].endswith(' (Small)') for i in ids),'Choose small maps for 2v2.')
    encoded = canonical(ids)
    with q.transaction():
        old = q.db.execute('''SELECT actor,entries,revision,d.interaction_id IS NOT NULL
            FROM rl2_map_edits e LEFT JOIN ranked_duos_map_edits d USING(interaction_id)
            WHERE e.interaction_id=?''', (interaction_id,)).fetchone()
        if old:
            require(old[0] == actor and old[1] == encoded and bool(old[3]) == (mode == '2v2'),
                    'Repeated map edit differs.')
            return old[2]
        if mode == '4v4':
            for fmt, count in q.db.execute("""SELECT DISTINCT f.format, coalesce(s.target,8)
                    FROM matches m JOIN ranked_match_formats f ON f.match_id=m.id
                    LEFT JOIN ranked_check_sizes s ON s.match_id=m.id
                    WHERE (s.target=10 OR (coalesce(s.target,8)=8 AND f.format='4v4-bo3')) AND m.status IN
                    ('ready_check','start_pending','starting') AND NOT EXISTS
                    (SELECT 1 FROM rl2_match_settings g WHERE g.match_id=m.id)"""):
                names = {map_catalog.item(i)['map'] for i in ids}
                if count == 10:
                    names = {name for name in names if not name.endswith(' (Small)')}
                require(len({rotation_key(name) for name in names}) >= (3 if fmt == '4v4-bo3' else 1),
                        'This edit would leave an open match with too few eligible maps.')
        revision, before = current(q, mode)
        require(revision == expected_revision, f'Another administrator edited {mode}. Reopen /ranked-map-list.')
        require(revision < 2**31-1, 'Pool revision limit reached')
        revision += 1
        q.db.execute(f'UPDATE {table} SET revision=?,entries=? WHERE id=1', (revision, encoded))
        q.db.execute('INSERT INTO rl2_map_edits VALUES(?,?,?,?)', (interaction_id, actor, encoded, revision))
        if mode == '2v2':
            q.db.execute('INSERT INTO ranked_duos_map_edits VALUES(?)', (interaction_id,))
        q.event('ranked_map_pool_updated', None, {'format': mode, 'actor': actor, 'revision': revision,
                                                  'before': before, 'after': ids})
    return revision


def size_pool(q, mode, count):
    revision, ids = current(q, '4v4' if mode == '4v4-bo3' else mode)
    if count >= 12:
        ids = list(range(len(map_catalog.ROWS)))
    if count >= 10:
        ids = [i for i in ids if not map_catalog.item(i)['map'].endswith(' (Small)')]
    return revision, ids


def can_schedule(q, mode, count):
    _, ids = size_pool(q, mode, count)
    names = {rotation_key(map_catalog.item(i)['map']) for i in ids}
    return len(names) >= (3 if mode == '4v4-bo3' else 1)


def frozen(q, mid, code):
    with q.transaction():
        row = q.db.execute('SELECT settings FROM rl2_match_settings WHERE match_id=?', (mid,)).fetchone()
        if row:
            return map_catalog.settings(json.loads(row[0]))
        mode = ranked_queues.mode_of(q, mid) if q.size == 8 else '4v4'
        import series_queue
        revision, ids = size_pool(q, mode, ranked_queues.target(q,mid) if q.size == 8 else q.size)
        maps=series_queue.choose(q,mid,ids,mode)
        extra={}
        if mode=='4v4-bo3':
            extra={'series':{'root':mid,'leg':1,'maps':maps}}
            q.db.execute('INSERT INTO ranked_series_legs VALUES(?,?,1)',(mid,mid))
        value = map_catalog.settings({'code': int(code), 'map_index': maps[0], **extra,
                                      'pool_revision': revision, 'pool': ids})
        q.db.execute('INSERT INTO rl2_match_settings VALUES(?,?)', (mid, canonical(value)))
    return value


def get(q, mid):
    row = q.db.execute('SELECT settings FROM rl2_match_settings WHERE match_id=?', (mid,)).fetchone()
    require(row is not None, 'Frozen match selection missing; inspect before launching')
    return map_catalog.settings(json.loads(row[0]))


def model(q):
    return {'title': 'Ranked Map Lists', 'description': '5v5 uses full-size maps from the 4v4 list. 6v6–8v8 uses every full-size map and its supported modes. Small and full-size versions count as one map for recent play and Best of 3 rotation.', 'buttons': [],
            'fields': [{'name': mode, 'value': map_catalog.formatted(current(q, mode)[1])}
                       for mode in ('2v2', '4v4')]}
