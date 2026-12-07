"""Root worker award boundary. Only its registered live runs may enter the ledger."""
import datetime as dt
import json
import math
from pathlib import Path
import time
import live_ledger as ledger
from live_bridge import checked_assignment
from queue_core import require,canonical

DELIVERY_ROOT=Path('/var/lib/shadowrun-ranked-live-delivery')


def commit(bus,assignment,verdict,*,delivery_root=DELIVERY_ROOT,fault=None):
    from live_result import read_committed,verified_envelope
    checked_assignment(assignment)
    bus=Path(bus);private=bus/'private';mid=assignment['run_id']
    require(json.loads((private/(mid+'.json')).read_text())==assignment,'Live registration missing or changed')
    enrollment=json.loads((private/(mid+'.accounts')).read_text())
    from account_envelope import checked_envelope
    a,links=checked_envelope(enrollment);require(a==assignment,'Registered account binding changed')
    if (private/(mid+'.single-series')).is_file():
        import slot_config
        from persistent_award import commit as commit_series
        settings=slot_config.load(private/(mid+'.lease'),mid)['match_settings']
        return commit_series(private,assignment,links,settings,verdict,delivery_root,fault)
    folder=Path(delivery_root)/mid
    binding=json.loads((folder/'PREMATCH-BINDING.json').read_text())
    value=verified_envelope(read_committed(folder/'receiver.sqlite3',mid),binding,mid)
    match=value['match']
    observed_mode=match.pop('game_type') # Display evidence; preserve existing ledger payload format.
    require(match['assignment']==assignment,'Result differs from registered live roster')
    require(match['source']['delivery_receipt']==verdict['receipt'],'Final report and committed receiver differ')
    ended=dt.datetime.fromisoformat(match['finished_utc'])
    require(ended.tzinfo is not None and math.isfinite(ended.timestamp()),'Invalid completion timestamp')
    require(ended.timestamp() >= (private/(mid+'.json')).stat().st_mtime-5,'Result predates live registration')
    lease_path=private/(mid+'.lease')
    # Legacy completed RL1 matches retain their original results; new RL2 leases
    # bind the observed map and mode before any rating transaction.
    settings={}
    if lease_path.exists():
        import slot_config,map_catalog
        lease=slot_config.load(lease_path,mid)
        if 'match_settings' in lease:
            settings=lease['match_settings']
            selected=map_catalog.item(settings['map_index'])
            from results_post import map_name
            from series_map_identity import matches_selection
            require(matches_selection(selected, match['map_path'], match.get('map_name'), observed_mode, map_name),
                    'Played map/mode differs from the assigned ranked selection')
    match['discord_links']=links
    # Full validated evidence is immutable; submit is one atomic transaction.
    from ranked_ladders import select
    selected,filename=select(assignment)
    summary={}
    if 'series' in settings:
        import series_score
        match['game_type']=observed_mode
        score,lines,aggregate=series_score.record(private,assignment,settings,links,value)
        summary=dict(series_score=score,series_lines=lines,series=settings['series'])
        if aggregate is None:
            return dict(schema='shadowrun.ranked.series-map.v1',match_id=mid,rank_updates=False,
                        archive_sha256=verdict['archive_sha256'], **summary)
        value=aggregate
    receipt=selected.submit(private/filename,value,fault=fault)
    result=json.loads(receipt)
    return {**summary,**({'ranked_format':'2v2'} if filename=='elo-2v2.sqlite3' else {}),'schema':'shadowrun.rl1.award.v1','match_id':mid,'rank_updates':True,
            'receipt':result,'map_path':match['map_path'],'map_name':match.get('map_name'),'game_type':observed_mode,'timestamp':int(ended.timestamp()),
            'discord_links':links,'archive_sha256':verdict['archive_sha256']}


def balances(bus):
    db=ledger.connect(Path(bus)/'private/elo.sqlite3')
    try:return dict(db.execute('SELECT player_id,rating FROM accounts'))
    finally:db.close()


def read_ratings(bus):
    from account_links import read_json
    obj=read_json(Path(bus)/'responses/ratings.json',owner=0,limit=8*1024*1024)
    require(obj.get('schema')=='shadowrun.rl1.ratings.v1' and 0<=time.time()-obj.get('updated',0)<30,'Live ratings unavailable')
    values=obj['ratings'];require(isinstance(values,dict) and all(type(v) in (int,float) and math.isfinite(v) and 0<=v<=10000 for v in values.values()),'Invalid ratings snapshot')
    return values


def read_award(bus,assignment,verdict):
    from account_links import read_json
    obj=read_json(Path(bus)/'responses'/(assignment['run_id']+'.award.json'),owner=0,limit=2*1024*1024)
    if obj.get('schema')=='shadowrun.ranked.series-map.v1':
        import map_catalog
        plan=obj['series']
        require(map_catalog.leg_id(plan['root'],plan['leg'])==assignment['run_id']==obj['match_id']
                and obj['archive_sha256']==verdict['archive_sha256'] and obj['rank_updates'] is False
                and len(obj['series_score'])==2 and max(obj['series_score'])==1
                and sum(obj['series_score'])==plan['leg'],'Invalid series progress')
        return obj
    require(obj.get('schema')=='shadowrun.rl1.award.v1' and obj.get('match_id')==assignment['run_id']
            and obj.get('rank_updates') is True and obj.get('archive_sha256')==verdict['archive_sha256'],'Award/report mismatch')
    receipt=obj['receipt'];rows=receipt['result']['players'];expected={p['player_id_hex']:p['team'] for p in assignment['roster']['players']}
    duo=checked_assignment(assignment)['roster']['mode']=='ranked_2v2'
    require(obj.get('ranked_format','4v4')==('2v2' if duo else '4v4'),'Award ladder mismatch')
    require(receipt['schema']==('shadowrun.ranked.duos-receipt.v1' if duo else 'shadowrun.rl1.live-receipt.v1') and receipt['rank_updates'] is True
            and receipt['delivery_id']==assignment['run_id'] and receipt['native_id']==verdict['receipt']['native_game_id'], 'Invalid award receipt')
    require(len(rows)==len(expected) and {p['id']:p['team'] for p in rows}==expected
            and len(obj['discord_links'])==len(expected) and set(obj['discord_links'].values())==set(expected),'Award roster mismatch')
    return obj
