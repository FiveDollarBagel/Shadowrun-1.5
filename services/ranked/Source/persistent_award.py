"""Replay all independently delivered maps against the one registered series process."""
import datetime as dt
import json
from pathlib import Path

import live_ledger
import map_catalog
import series_score
from live_result import read_committed, verified_envelope
from queue_core import require


def commit(private, assignment, links, settings, verdict, delivery_root, fault=None):
    mid = assignment['run_id']
    plan = settings['series']
    receipts = verdict.get('same_server_receipts')
    require(plan['root'] == mid and plan['leg'] == 1 and isinstance(receipts,list)
            and len(receipts) in (2,3) and receipts[-1] == verdict['receipt'], 'Incomplete single-server series')
    values, lines = [], []
    first_binding = None
    previous_time = (private/(mid+'.json')).stat().st_mtime - 5
    for leg, receipt in enumerate(receipts,1):
        base = Path(delivery_root)
        folder = (base if leg == 1 else base / str(leg)) / mid
        binding = json.loads((folder/'PREMATCH-BINDING.json').read_bytes())
        require(leg == 1 or binding == first_binding, 'Series changed process or roster')
        if leg == 1:
            first_binding = binding
            require(binding['binding']['pid'] == verdict.get('series_pid') and
                    binding['binding']['process_start_ticks'] == verdict.get('series_ticks'), 'Wrong series process')
        value = verified_envelope(read_committed(folder/'receiver.sqlite3', mid), binding, mid)
        match = value['match']
        ended = dt.datetime.fromisoformat(match['finished_utc'])
        require(ended.tzinfo is not None and ended.timestamp() > previous_time
                and match['assignment'] == assignment and match['source']['delivery_receipt'] == receipt,
                'Out-of-order or conflicting series map')
        previous_time = ended.timestamp()
        match.update(discord_links=links, series_session_map=leg)
        values.append(value)
        a,b = match['score']
        lines.append(f"{map_catalog.item(plan['maps'][leg-1])['map']} · RNA {a} – {b} Lineage")
    aggregate = series_score.assemble(plan['maps'], values)
    score = aggregate['match']['score']
    saved = json.loads(live_ledger.submit(private/'elo.sqlite3', aggregate, fault=fault))
    return dict(schema='shadowrun.rl1.award.v1', match_id=mid, rank_updates=True, receipt=saved,
                map_path=match['map_path'], map_name='Best of 3', game_type='Best of 3',
                timestamp=int(ended.timestamp()), discord_links=links, archive_sha256=verdict['archive_sha256'],
                series_score=score,series_lines=lines,series=plan)
