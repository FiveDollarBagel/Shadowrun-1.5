"""One-time legacy starting ratings, indexed by verified Discord identity."""
import starter_elo
import hashlib
import json
import math
import re
import time
from collections import defaultdict
from contextlib import closing
from decimal import Decimal

VERSION = "rosters-20261123-v2"
FILE_HASH = "1253ec8a242447ac7b59987ddee999f1e2e3ae8e2af80edfa9da81eab4477545"
CATALOG_HASH = "00603e78e83aa62cfb0a72d021543b328a6bc2dc10fa5d1eb978b159159278af"
CATALOG = "sr_legacy_elo_catalog"
EVENTS = "sr_legacy_elo_events"

def require(condition, message):
    if not condition:
        raise ValueError(message)

def valid_game(g):
    return isinstance(g, str) and re.fullmatch(r'53485255[0-9a-f]{8}', g) and 0x20000000 <= int(g[8:], 16) < 0x60000000

def catalog_digest(rows):
    return hashlib.sha256(json.dumps(sorted(rows), separators=(',', ':')).encode()).hexdigest()

def read_manifest(file):
    data = file.read_bytes()
    require(hashlib.sha256(data).hexdigest() == FILE_HASH, 'The approved seed file differs.')
    doc = json.loads(data, parse_float=Decimal)
    require(doc['simulation_id'] == VERSION and doc['starting_rating'] == 1500 and doc['count'] == 369, 'Unexpected seed version.')
    rows = []
    for item in doc['players']:
        scaled = item['legacy_seed'] * 10000
        require(int(scaled) == scaled, 'Invalid seed precision.')
        rows.append((item['discord_id'], item['linked_game_id_at_snapshot'], int(scaled)))
    require(catalog_digest(rows) == CATALOG_HASH, 'The approved player list differs.')
    return rows

def installed(db):
    found = db.execute("SELECT name FROM sqlite_master WHERE name IN (?,?)", (CATALOG, EVENTS)).fetchall()
    if not found:
        return False
    require(len(found) == 2, 'The legacy Elo tables are incomplete.')
    return True

def checked_catalog(db):
    rows = db.execute('SELECT discord_id,pinned_game,seed_units FROM sr_legacy_elo_catalog').fetchall()
    require(catalog_digest(rows) == CATALOG_HASH, 'The installed legacy seed list differs from the approved list.')
    return {d:(p,u) for d,p,u in rows}

def create_catalog(db, rows):
    db.execute('CREATE TABLE sr_legacy_elo_catalog(discord_id TEXT PRIMARY KEY NOT NULL, pinned_game TEXT UNIQUE, seed_units INTEGER NOT NULL)')
    db.execute('''CREATE TABLE sr_legacy_elo_events(discord_id TEXT PRIMARY KEY NOT NULL REFERENCES sr_legacy_elo_catalog(discord_id),
               player_id TEXT NOT NULL UNIQUE REFERENCES accounts(player_id), after_sequence INTEGER NOT NULL,
               rating_before REAL NOT NULL, rating_after REAL NOT NULL, applied_utc REAL NOT NULL)''')
    db.executemany('INSERT INTO sr_legacy_elo_catalog VALUES(?,?,?)', rows)

def resolve_links(db, links):
    catalog = checked_catalog(db)
    require(isinstance(links,dict) and all(isinstance(d,str) and d.isdecimal() and valid_game(p) for d,p in links.items())
            and len(links) == len(set(links.values())), 'Verified linked accounts are missing or ambiguous.')
    owners = {p:d for d,(p,_) in catalog.items() if p}
    applied = dict(db.execute('SELECT discord_id,player_id FROM sr_legacy_elo_events'))
    owners.update({p:d for d,p in applied.items()})
    ready, held = [], []
    for d,(p,units) in catalog.items():
        live = links.get(d)
        if live is None:
            continue
        if (p and p != live) or owners.get(live,d) != d or applied.get(d,live) != live:
            held.append(d)
        elif d not in applied:
            ready.append((d,live,units))
    return ready, sorted(held)

def adjust(before,units):
    return (before - 1500.0) + units / 10000.0

def apply_verified_links(path, links, manifest=None):
    from live_ledger import connect
    with closing(connect(path)) as db:
        db.execute('BEGIN IMMEDIATE')
        if not installed(db):
            if manifest is None:
                db.rollback()
                return
            create_catalog(db,manifest)
        ready, held = resolve_links(db,links)
        seq, = db.execute('SELECT COALESCE(MAX(sequence),0) FROM matches').fetchone()
        ready = starter_elo.legacy_candidates(db, ready)
        for discord,game,units in ready:
            row = db.execute('SELECT rating FROM accounts WHERE player_id=?',(game,)).fetchone()
            before = row[0] if row else 1500.0
            net, = db.execute('SELECT COALESCE(SUM(delta),0) FROM changes WHERE player_id=?',(game,)).fetchone()
            require(math.isclose(before, 1500.0+net, rel_tol=0, abs_tol=1e-7),
                    'Existing balance includes an unrecognized adjustment for '+discord+'.')
            after = adjust(before,units)
            require(0<=before<=10000 and 0<=after<=10000, 'Proposed rating out of range.')
            db.execute('INSERT INTO accounts(player_id,rating) VALUES(?,?) ON CONFLICT(player_id) DO UPDATE SET rating=excluded.rating',(game,after))
            db.execute('INSERT INTO sr_legacy_elo_events VALUES(?,?,?,?,?,?)',(discord,game,seq,before,after,time.time()))
        db.commit()
        return {'applied_now':len(ready),'held_identity_ids':held}

def replay_events(db):
    events = defaultdict(list)
    if installed(db):
        catalog = checked_catalog(db)
        owners = {p:d for d,(p,_) in catalog.items() if p}
        for d,p,seq,before,after in db.execute('SELECT discord_id,player_id,after_sequence,rating_before,rating_after FROM sr_legacy_elo_events'):
            pin,units = catalog[d]
            require(valid_game(p) and (not pin or p == pin) and owners.get(p,d)==d and seq>=0, 'Invalid recorded legacy identity or sequence.')
            require(0<=before<=10000 and 0<=after<=10000 and after==adjust(before,units),'Invalid legacy Elo adjustment.')
            events[seq].append((p,before,after))
    return events

def replay_at(events,seq,balances):
    for p,before,after in events.pop(seq,()):
        require(balances.get(p,1500.0)==before,'Legacy adjustment disagrees with match receipt history.')
        balances[p] = after
