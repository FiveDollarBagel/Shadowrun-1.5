"""Ranked format membership and reservations. Mutations run in the queue's transaction."""
import starter_elo
import uuid

MODES = {'4v4': 8, '4v4-bo3': 8, '2v2': 4}
FORMATS = {'4v4': 'Best of 1', '4v4-bo3': 'Best of 3'}
LABELS = {'2v2': '2v2', **{mode: f'{name} · 4v4–8v8' for mode, name in FORMATS.items()}}
MAX_PLAYERS = 16

def label(q, mid):
    mode = mode_of(q, mid)
    if mode == '2v2':
        return '2v2'
    side = target(q, mid) // 2
    return f'{FORMATS[mode]} · {side}v{side}'

def target(q,mid):
    row=q.db.execute('SELECT target FROM ranked_check_sizes WHERE match_id=?',(mid,)).fetchone()
    return row[0] if row else MODES[mode_of(q,mid)]


def setup(q):
    # A maintenance pause survives restarts and is independent of recovery holds.
    q.db.execute("INSERT OR IGNORE INTO meta(key,value) VALUES('maintenance_paused',0)")
    # Copy the two original tables atomically to widen their format constraints.
    for table in ('ranked_queue_choices','ranked_match_formats'):
        row=q.db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?",(table,)).fetchone()
        if row and "'4v4-bo3'" not in row[0]:
            q.db.execute(f'ALTER TABLE {table} RENAME TO {table}_old')
    old = q.db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='ranked_check_sizes'").fetchone()
    migrate = old and '8,10,12,14,16' not in ''.join(old[0].split())
    if migrate:
        q.db.execute('ALTER TABLE ranked_check_sizes RENAME TO ranked_check_sizes_previous')
    q.db.execute("CREATE TABLE IF NOT EXISTS ranked_check_sizes(match_id TEXT PRIMARY KEY REFERENCES matches(id),target INTEGER NOT NULL CHECK(target IN (8,10,12,14,16)))")
    if migrate:
        q.db.execute('INSERT INTO ranked_check_sizes(match_id,target) SELECT match_id,target FROM ranked_check_sizes_previous')
        q.db.execute('DROP TABLE ranked_check_sizes_previous')
    q.db.execute("""CREATE TABLE IF NOT EXISTS ranked_queue_choices(
        discord_id TEXT NOT NULL REFERENCES entries(discord_id) ON DELETE CASCADE,
        format TEXT NOT NULL CHECK(format IN ('4v4','2v2','4v4-bo3')),
        ticket INTEGER NOT NULL UNIQUE, joined REAL NOT NULL, rating REAL NOT NULL,
        PRIMARY KEY(discord_id,format))""")
    q.db.execute("""CREATE TABLE IF NOT EXISTS ranked_match_formats(
        match_id TEXT PRIMARY KEY REFERENCES matches(id), format TEXT NOT NULL CHECK(format IN ('4v4','2v2','4v4-bo3')))""")
    for table in ('ranked_queue_choices','ranked_match_formats'):
        if q.db.execute("SELECT 1 FROM sqlite_master WHERE name=?",(table+'_old',)).fetchone():
            q.db.execute(f'INSERT INTO {table} SELECT * FROM {table}_old')
            q.db.execute(f'DROP TABLE {table}_old')
    # Carry forward existing 4v4 tickets and queue priority on first upgrade.
    q.db.execute("""INSERT INTO ranked_queue_choices
        SELECT e.discord_id,'4v4',e.ticket,e.joined,a.rating FROM entries e JOIN accounts a USING(discord_id)
        WHERE e.match_id IS NULL AND NOT EXISTS(SELECT 1 FROM ranked_queue_choices c WHERE c.discord_id=e.discord_id)""")

def mode_of(q, mid):
    row=q.db.execute('SELECT format FROM ranked_match_formats WHERE match_id=?',(mid,)).fetchone()
    return row[0] if row else '4v4'


def maintenance_paused(q):
    return bool(q.db.execute("SELECT value FROM meta WHERE key='maintenance_paused'").fetchone()[0])


PAUSE_MESSAGE = 'Ranked queues are paused for maintenance. Try again when the board reopens.'

def join(q, did, mode, rating=None):
    from queue_core import require
    import math
    require(mode in MODES, 'Unknown ranked queue')
    q.tick()
    with q.transaction():
        account=q.db.execute('SELECT eligible,rating FROM accounts WHERE discord_id=?',(did,)).fetchone()
        require(account and account['eligible'], 'Linked eligible account required')
        entry=q.db.execute('SELECT * FROM entries WHERE discord_id=?',(did,)).fetchone()
        if entry and entry['match_id']:
            require(mode_of(q,entry['match_id'])==mode,'Already reserved for another ranked match')
            return dict(entry)
        choice=q.db.execute('SELECT 1 FROM ranked_queue_choices WHERE discord_id=? AND format=?',(did,mode)).fetchone()
        if not choice:
            require(not maintenance_paused(q), PAUSE_MESSAGE)
            now=q.now()
            rating=rating if rating is not None else (starter_elo.START if mode=='2v2' else account['rating'])
            require(type(rating) in (float,int) and math.isfinite(rating) and 0<=rating<=10000, 'Invalid ranked rating')
            q.db.execute("UPDATE meta SET value=value+1 WHERE key='ticket'")
            ticket=q.db.execute("SELECT value FROM meta WHERE key='ticket'").fetchone()[0]
            if not entry:q.db.execute('INSERT INTO entries(discord_id,ticket,joined,match_id) VALUES(?,?,?,NULL)',(did,ticket,now))
            q.db.execute('INSERT INTO ranked_queue_choices VALUES(?,?,?,?,?)',(did,mode,ticket,now,rating))
            q.event('queue_joined',None,{'discord_id':did,'format':mode})
            q._pump()
        return dict(q.db.execute('SELECT * FROM entries WHERE discord_id=?',(did,)).fetchone())

def next_group(q):
    groups=[]
    for mode in MODES:
        count = opening_count(q, mode)
        if count is None:
            continue
        group=q.db.execute("""SELECT c.discord_id,c.ticket,c.joined,c.rating
            FROM ranked_queue_choices c JOIN entries e USING(discord_id) JOIN accounts a USING(discord_id)
            WHERE c.format=? AND e.match_id IS NULL AND a.eligible=1 ORDER BY c.ticket LIMIT ?""",(mode,count)).fetchall()
        if len(group)==count:groups.append((group[-1]['ticket'],mode,group))
    return min(groups) if groups else None

def pump(q,ready_seconds):
    if maintenance_paused(q):return
    if q.db.execute("SELECT value FROM meta WHERE key='pairing_paused'").fetchone()[0]:return
    for check in q.db.execute("SELECT id FROM matches WHERE status='ready_check' AND deadline>? ORDER BY created,id",(q.now(),)).fetchall():
        expand(q, check[0])
    while q.db.execute("SELECT count(*) FROM matches WHERE status IN ('ready_check','start_pending','starting')").fetchone()[0]<q.max_active_matches:
        ready=next_group(q)
        if not ready:return
        _,mode,group=ready
        mid=uuid.uuid4().hex
        now=q.now();deadline=now+ready_seconds
        q.db.execute("INSERT INTO matches(id,status,created,deadline) VALUES(?,'ready_check',?,?)",(mid,now,deadline))
        q.db.execute("INSERT INTO ranked_match_formats VALUES(?,?)",(mid,mode))
        if len(group) > MODES[mode]:
            q.db.execute('INSERT INTO ranked_check_sizes VALUES(?,?)', (mid, len(group)))
        for p in group:
            did=p['discord_id']
            q.db.execute("UPDATE entries SET ticket=?,joined=?,match_id=? WHERE discord_id=?",(p['ticket'],p['joined'],mid,did))
            # Other tickets stay suspended while this player is reserved.
            q.db.execute("INSERT INTO members(match_id,discord_id,rating) VALUES(?,?,?)",(mid,did,p['rating']))
        q.event('ready_check_created',mid,{'discord_ids':[p['discord_id'] for p in group],'format':mode,
          'deadline':deadline,'notification_intent':'dm_accept_decline_and_match_channel_fallback'})
        expand(q,mid)


def expand(q, mid):
    mode=mode_of(q,mid)
    if mode=='2v2':return
    count=q.db.execute('SELECT count(*) FROM members WHERE match_id=?',(mid,)).fetchone()[0]
    wanted=target(q,mid)
    if count >= MAX_PLAYERS:
        return
    rows=q.db.execute("""SELECT c.* FROM ranked_queue_choices c JOIN entries e USING(discord_id)
        JOIN accounts a USING(discord_id) WHERE c.format=? AND e.match_id IS NULL AND a.eligible=1
        ORDER BY c.ticket LIMIT ?""",(mode,MAX_PLAYERS-count)).fetchall()
    total = count + len(rows)
    possible = total - total % 2
    if possible == 10 and wanted == 8:
        from queue_maps import can_schedule
        if not can_schedule(q, mode, possible):
            possible = 8
    new_target = max(wanted, possible)
    rows = rows[:new_target-count]
    if not rows:
        return
    q.db.execute('INSERT OR REPLACE INTO ranked_check_sizes VALUES(?,?)',(mid,new_target))
    for row in rows:
        q.db.execute('UPDATE entries SET ticket=?,joined=?,match_id=? WHERE discord_id=?',
                     (row['ticket'],row['joined'],mid,row['discord_id']))
        q.db.execute('INSERT INTO members(match_id,discord_id,rating) VALUES(?,?,?)',
                     (mid,row['discord_id'],row['rating']))
    q.event('ready_check_expanded',mid,{'invited':[r['discord_id'] for r in rows]})

def release(q,mid,did,*,drop_format):
    if drop_format:
        q.db.execute('DELETE FROM ranked_queue_choices WHERE discord_id=? AND format=?',(did,mode_of(q,mid)))
    choice=q.db.execute('SELECT ticket,joined FROM ranked_queue_choices WHERE discord_id=? ORDER BY ticket LIMIT 1',(did,)).fetchone()
    if choice:
        q.db.execute('UPDATE entries SET ticket=?,joined=?,match_id=NULL WHERE discord_id=? AND match_id=?',
                     (choice[0],choice[1],did,mid))
    else:q.db.execute('DELETE FROM entries WHERE discord_id=? AND match_id=?',(did,mid))

def fallback(q,mid):
    if target(q,mid)<=8:return False
    rows=q.db.execute("""SELECT m.discord_id,m.accepted FROM members m JOIN entries e USING(discord_id)
        JOIN accounts a USING(discord_id) WHERE m.match_id=? AND a.eligible=1 ORDER BY e.ticket""",(mid,)).fetchall()
    accepted=[r[0] for r in rows if r[1]]
    if len(accepted)<8:return False
    keep = len(accepted) - len(accepted) % 2
    from queue_maps import can_schedule
    mode = mode_of(q, mid)
    if keep == 10 and not can_schedule(q, mode, keep):
        keep = 8
    if keep == 8 and mode == '4v4-bo3' and not can_schedule(q, mode, keep):
        return False
    for did,ok in rows:
        if did not in accepted[:keep]:
            release(q,mid,did,drop_format=not ok)
            q.db.execute('DELETE FROM members WHERE match_id=? AND discord_id=?',(mid,did))
    q.db.execute('UPDATE ranked_check_sizes SET target=? WHERE match_id=?',(keep,mid))
    q.event('ready_check_reduced',mid,{'target':keep,'players':accepted[:keep]})
    q._advance(mid)
    return True

def started(q,mid):
    mode=mode_of(q,mid)
    q.db.execute("""DELETE FROM ranked_queue_choices WHERE format<>? AND discord_id IN
        (SELECT discord_id FROM entries WHERE match_id=?)""",(mode,mid))


def opening_count(q, mode):
    if mode != '4v4-bo3':
        return MODES[mode]
    if not q.db.execute("SELECT 1 FROM sqlite_master WHERE name='rl2_map_pool'").fetchone():
        return None
    if not q.db.execute('SELECT 1 FROM rl2_map_pool WHERE id=1').fetchone():
        return None
    from queue_maps import can_schedule
    return MODES[mode] if can_schedule(q, mode, MODES[mode]) else 12


def series_available(q):
    return opening_count(q, '4v4-bo3') == MODES['4v4-bo3']
