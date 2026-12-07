"""Use the approved historical catalog and the verified 4v4 identity bindings."""
from contextlib import closing
from pathlib import Path
import sqlite3

import duos_seed_events as seeds

def historical_rows(source):
    uri = Path(source).resolve().as_uri() + '?mode=ro'
    with closing(sqlite3.connect(uri, uri=True)) as db:
        db.execute('BEGIN')
        schema = db.execute("SELECT value FROM metadata WHERE key='schema'").fetchone()
        seeds.require(schema == ('shadowrun.rl1.live-ledger.v1',), 'Expected the existing 4v4 ledger')
        catalog = seeds.checked_catalog(db)
        bindings = dict(db.execute('SELECT discord_id,player_id FROM sr_legacy_elo_events'))
        rows = [(discord, game, units) for discord, (game, units) in catalog.items()]
        return rows, bindings

def sync(ledger, source, verified_links):
    rows, bindings = historical_rows(source)
    # Join on both identifiers. Never transfer a seed to a replacement account.
    matched = {d: game for d, game in bindings.items() if verified_links.get(d) == game}
    return seeds.apply_verified_links(ledger, matched, manifest=rows)
