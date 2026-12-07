"""Separate per-format ratings for matchmaking."""
import starter_elo
import math
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from queue_core import require

SCHEMA = 'shadowrun.ranked.duos-ratings.v1'

def snapshot(bus):
    ledger = Path(bus) / 'private/elo-2v2.sqlite3'
    with closing(sqlite3.connect(ledger.as_uri()+'?mode=ro',uri=True)) as db:
        db.execute('BEGIN')
        metadata = dict(db.execute('SELECT * FROM metadata'))
        require('shadowrun.ranked.duos-ledger.v1' in metadata.values(),'Wrong 2v2 ledger')
        ratings = dict(db.execute('SELECT player_id,rating FROM accounts'))
    return {'schema':SCHEMA,'updated':time.time(),'ratings':ratings}

def read_ratings(bus=Path('/var/lib/shadowrun-ranked-live')):
    from account_links import read_json
    obj=read_json(bus/'responses/ratings-2v2.json',owner=0,limit=8*1024*1024)
    require(obj.get('schema')==SCHEMA and 0<=time.time()-obj.get('updated',0)<30,'2v2 ratings unavailable')
    ratings=obj['ratings']
    require(isinstance(ratings,dict),'Invalid 2v2 ratings')
    return ratings

def rating_for(player_id,bus=Path('/var/lib/shadowrun-ranked-live')):
    value=read_ratings(bus).get(player_id,starter_elo.START)
    require(type(value) in (int,float) and math.isfinite(value) and 0<=value<=10000,'Invalid 2v2 rating')
    return value
