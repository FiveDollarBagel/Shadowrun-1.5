"""Map history and continuation inside the queue's SQLite transaction."""
import hashlib
import json
import secrets
import map_catalog
import ranked_queues
from queue_core import require, canonical
from series_map_identity import rotation_key

def initialize(q):
    q.db.execute('''CREATE TABLE IF NOT EXISTS ranked_played_maps(
        match_id TEXT NOT NULL,discord_id TEXT NOT NULL,ladder TEXT NOT NULL,map_name TEXT NOT NULL,
        played REAL NOT NULL,PRIMARY KEY(match_id,discord_id))''')
    q.db.execute('CREATE INDEX IF NOT EXISTS ranked_last_map ON ranked_played_maps(discord_id,ladder,played DESC)')
    q.db.execute('''CREATE TABLE IF NOT EXISTS ranked_series_legs(
        match_id TEXT PRIMARY KEY,root TEXT NOT NULL,leg INTEGER NOT NULL, UNIQUE(root,leg))''')
    if q.db.execute("SELECT 1 FROM sqlite_master WHERE name='live_runs'").fetchone() and q.db.execute(
        "INSERT OR IGNORE INTO meta VALUES('series_history_seeded',1)").rowcount:
        for mid,stamp in q.db.execute("SELECT match_id,updated FROM live_runs WHERE phase='completed' ORDER BY updated").fetchall():
            remember(q,mid,stamp)

def remember(q, mid, when=None):
    if q.db.execute('SELECT 1 FROM ranked_played_maps WHERE match_id=? LIMIT 1',(mid,)).fetchone():return
    row=q.db.execute('SELECT settings FROM rl2_match_settings WHERE match_id=?',(mid,)).fetchone()
    if row is None:return
    settings=map_catalog.settings(json.loads(row[0]))
    ladder='2v2' if ranked_queues.mode_of(q,mid)=='2v2' else '4v4'
    q.db.execute('''INSERT OR IGNORE INTO ranked_played_maps SELECT match_id,discord_id,?,?,?
                    FROM members WHERE match_id=?''',
                 (ladder,map_catalog.ROWS[settings['map_index']][0],q.now() if when is None else when,mid))
    ranked_queues.started(q,mid)

def choose(q, mid, pool, mode):
    grouped={}
    for i in pool:
        name = map_catalog.item(i)['map']
        variants = grouped.setdefault(rotation_key(name), {})
        variants.setdefault(name, []).append(i)
    count=3 if mode=='4v4-bo3' else 1
    require(len(grouped)>=count,'Best of 3 needs three distinct maps in the 4v4 rotation.')
    ladder='2v2' if mode=='2v2' else '4v4'
    last=q.db.execute('''SELECT (SELECT map_name FROM ranked_played_maps h WHERE h.discord_id=m.discord_id
                       AND h.ladder=? ORDER BY h.played DESC,h.match_id DESC LIMIT 1)
                       FROM members m WHERE m.match_id=?''',(ladder,mid))
    votes = dict.fromkeys(grouped, 0)
    for (name,) in last:
        if name:
            key = rotation_key(name)
            if key in votes:
                votes[key] += 1
    result = []
    for _ in range(count):
        fewest = min(votes.values())
        key = secrets.choice([k for k, n in votes.items() if n == fewest])
        del votes[key]
        variants = grouped.pop(key)
        entries = secrets.choice(list(variants.values()))
        result.append(secrets.choice(entries))
    return result

def continuation(q, mid, award, assignment):
    from rq8_voice import code_for
    from queue_maps import get
    settings=get(q,mid)
    plan=settings['series']
    require(plan==award['series'],'Confirmed series map differs from queue')
    leg=plan['leg']+1
    child=map_catalog.leg_id(plan['root'],leg)
    now=q.now()
    q.db.execute("INSERT INTO matches(id,status,created,deadline) VALUES(?,'start_pending',?,?)",(child,now,now+180))
    q.db.execute("INSERT INTO ranked_match_formats VALUES(?,'4v4-bo3')",(child,))
    size=len(assignment['roster']['players'])
    q.db.execute('INSERT INTO ranked_check_sizes VALUES(?,?)',(child,size))
    q.db.execute('''INSERT INTO members(match_id,discord_id,accepted,in_voice,team,rating)
        SELECT ?,discord_id,1,0,team,rating FROM members WHERE match_id=?''',(child,mid))
    require(q.db.execute('UPDATE entries SET match_id=? WHERE match_id=?',(child,mid)).rowcount==size,'Series reservations missing')
    next_assignment={**assignment,'run_id':child,'owner_tag':f'{0x70000000|(int(child[:8],16)&0x0fffffff):08X}'}
    raw=canonical(next_assignment)
    q.db.execute("INSERT INTO launches VALUES(?,'pending',?,?)",(child,raw,hashlib.sha256(raw.encode()).hexdigest()))
    new_settings={**settings,'code':int(code_for(q,child)),'map_index':plan['maps'][leg-1],'series':{**plan,'leg':leg}}
    q.db.execute('INSERT INTO rl2_match_settings VALUES(?,?)',(child,canonical(map_catalog.settings(new_settings))))
    q.db.execute('INSERT INTO ranked_series_legs VALUES(?,?,?)',(child,plan['root'],leg))
    q.event('series_continued',child,{'completed_map':mid,'series_score':award['series_score']})
    return child

def active_leg(q, mid):
    if not q.db.execute("SELECT 1 FROM sqlite_master WHERE name='ranked_series_legs'").fetchone():return mid
    row=q.db.execute('''SELECT l.match_id FROM ranked_series_legs original JOIN ranked_series_legs l USING(root)
        WHERE original.match_id=? ORDER BY l.leg DESC LIMIT 1''',(mid,)).fetchone()
    return row[0] if row else mid

def remember_series_maps(q, mid, started):
    from queue_maps import get
    settings=get(q,mid)
    plan=settings['series']
    require(plan['root']==mid and plan['leg']==1 and type(started) is int and 0<=started<=3,'Invalid BO3 map history')
    if started:remember(q,mid)
    for leg in range(2,started+1):
        key=map_catalog.leg_id(mid,leg)
        stamp=q.db.execute('SELECT max(played) FROM ranked_played_maps WHERE match_id=?',(map_catalog.leg_id(mid,leg-1),)).fetchone()[0]
        q.db.execute("""INSERT OR IGNORE INTO ranked_played_maps SELECT ?,discord_id,'4v4',?,?
                     FROM members WHERE match_id=?""",(key,map_catalog.item(plan['maps'][leg-1])['map'],max(q.now(),stamp+0.001),mid))
