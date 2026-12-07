import hashlib
import hmac
import json
import sqlite3
from contextlib import closing
from pathlib import Path
from starter_elo import START, activate, load

SCHEMAS = {"team":"shadowrun.rl1.live-ledger.v1", "duos":"shadowrun.ranked.duos-ledger.v1"}

def connect(path, write=False):
    return sqlite3.connect(Path(path).resolve().as_uri() + ("?mode=rw" if write else "?mode=ro"),
                           uri=True, timeout=30, isolation_level=None)

def resolve(queue, ledgers, key, targets):
    """Match the same HMAC player IDs the web publisher exposes, with no name fallback."""
    pool = set()
    for path in [queue, *ledgers.values()]:
        with closing(connect(path)) as db:
            pool.update(p for p, in db.execute("SELECT player_id FROM accounts"))
    resolved = {}
    for player in pool:
        public = hmac.new(key, ("player/" + player).encode(), hashlib.sha256).hexdigest()[:24]
        if public in targets:
            if public in resolved:
                raise ValueError("Ambiguous public player ID for " + targets[public])
            resolved[public] = player
    missing = [name for uid,name in targets.items() if uid not in resolved]
    if missing:
        raise ValueError("Could not resolve leaderboard ID for " + ", ".join(missing))
    return resolved

def switch(path, ladder, players):
    with closing(connect(path, True)) as db:
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT value FROM metadata WHERE key='schema'").fetchone()
        if row != (SCHEMAS[ladder],):
            raise ValueError("Wrong ledger for " + ladder)
        entry = activate(db, players)
        db.commit()
        return entry

def balances(path):
    with closing(connect(path)) as db:
        return dict(db.execute("SELECT player_id,rating FROM accounts"))

def refresh_queue(queue, ledgers, players):
    """Update provisional and reset IDs' queue snapshots while retaining FIFO tickets and member history."""
    ratings = {ladder:balances(path) for ladder,path in ledgers.items()}
    refresh_queue_from_balances(queue,ratings,players)

def refresh_queue_from_balances(queue, ratings, players):
    with closing(connect(queue, True)) as db:
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        accounts = db.execute("SELECT discord_id,player_id,rating FROM accounts").fetchall()
        for did, player, value in accounts:
            team = ratings["team"]
            if player in players or player not in team:
                target = team.get(player, START)
                if value != target:
                    db.execute("UPDATE accounts SET rating=? WHERE discord_id=?", (target,did))
        choices = db.execute("SELECT a.player_id,c.discord_id,c.format,c.rating FROM ranked_queue_choices c "
                             "JOIN accounts a USING(discord_id)").fetchall()
        for player, did, fmt, value in choices:
            ladder = ratings["duos" if fmt == "2v2" else "team"]
            if player in players or player not in ladder:
                target = ladder.get(player, START)
                if value != target:
                    db.execute("UPDATE ranked_queue_choices SET rating=? WHERE discord_id=? AND format=?", (target,did,fmt))
        db.commit()
