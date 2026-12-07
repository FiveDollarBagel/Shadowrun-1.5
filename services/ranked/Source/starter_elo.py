"""Starting ratings and the one-time reset point in each ranked ledger."""
import json
import math

START = 1000
KEY = "ranked.starter-1000.dec-2026.v1"

def load(db):
    row = db.execute("SELECT value FROM metadata WHERE key=?", (KEY,)).fetchone()
    if row is None:
        return None
    event = json.loads(row[0])
    if type(event["after_sequence"]) is not int or event["after_sequence"] < 0:
        raise ValueError("Invalid Elo cutover sequence")
    for player, before in event["before"].items():
        if not isinstance(player, str) or (before is not None and
                (type(before) not in (int, float) or not math.isfinite(before) or not 0 <= before <= 10000)):
            raise ValueError("Invalid Elo reset record")
    return event

def activate(db, player_ids):
    """Call inside the ledger writer transaction, with normal awards drained."""
    if not db.in_transaction:
        raise RuntimeError("The Elo switch requires a write transaction")
    existing = load(db)
    if existing is not None:
        if set(existing["before"]) != set(player_ids):
            raise ValueError("An Elo cutover with different player IDs already exists")
        return existing
    sequence, = db.execute("SELECT COALESCE(MAX(sequence),0) FROM matches").fetchone()
    before = {}
    for player in sorted(set(player_ids)):
        old = db.execute("SELECT rating FROM accounts WHERE player_id=?", (player,)).fetchone()
        before[player] = None if old is None else old[0]
        db.execute("INSERT INTO accounts(player_id,rating) VALUES(?,?) ON CONFLICT(player_id) "
                   "DO UPDATE SET rating=excluded.rating", (player, START))
    event = {"after_sequence": sequence, "before": before}
    db.execute("INSERT INTO metadata(key,value) VALUES(?,?)", (KEY, json.dumps(event, sort_keys=True)))
    return event

def policy_for(base, event, sequence):
    if event is not None and sequence > event["after_sequence"]:
        return dict(base, initial_rating=START, starting_rating_policy=KEY)
    return base

def replay(event, sequence, balances):
    if event is not None and sequence == event["after_sequence"]:
        for player, before in event["before"].items():
            if balances.get(player) != before:
                raise ValueError("Pre-reset balance differs from ranked history for " + player)
            balances[player] = float(START)

def legacy_candidates(db, ready):
    """Already established, unreset players retain their legacy import eligibility."""
    if not ready:
        return ready
    event = load(db)
    if event is None:
        return ready
    retained = []
    for item in ready:
        player = item[1]
        if player in event["before"]:
            continue
        prior = db.execute("SELECT 1 FROM changes c JOIN matches m USING(match_id) "
                           "WHERE c.player_id=? AND m.sequence<=? LIMIT 1",
                           (player, event["after_sequence"])).fetchone()
        if prior:
            retained.append(item)
    return retained
