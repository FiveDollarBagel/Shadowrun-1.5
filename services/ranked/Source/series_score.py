"""Accumulate only receiver-verified map results. The win that closes a series creates one ledger entry."""
import json
from pathlib import Path
import live_ledger
import map_catalog
from series_map_identity import matches_selection
from live_formula import TEAM_SIZES
from queue_core import require
from live_bridge import checked_assignment

def wins(maps):
    score = [0, 0]
    for record in maps:
        rounds = record['match']['score']
        require(len(rounds)==2 and all(type(n) is int and n>=0 for n in rounds) and rounds[0]!=rounds[1], 'Invalid map score')
        require(max(score)<2, 'Series already decided')
        score[int(rounds[1]>rounds[0])] += 1
    return score

def combine_stats(rows):
    if any(not isinstance(row.get('stats'),dict) for row in rows):
        return None
    result = {}
    tabs = set.intersection(*(set(row['stats']) for row in rows))
    for tab in sorted(tabs):
        parts = [row['stats'][tab] for row in rows]
        if not all(isinstance(part,dict) for part in parts):
            continue
        totals = {}
        for field in sorted(set.intersection(*(set(part) for part in parts))):
            values = [part[field] for part in parts]
            if 'percent' not in field and all(type(n) is int for n in values):
                totals[field] = sum(values)
        result[tab] = totals
    accuracy = result.get('accuracy',{})
    if accuracy.get('shots_fired',0)>0 and 'shots_hit' in accuracy:
        accuracy['hit_percent'] = round(100*accuracy['shots_hit']/accuracy['shots_fired'])
    return result

def verify_maps(plan, maps):
    require(1<=len(maps)<=3 and len(plan)==3 and len({map_catalog.item(i)['map'] for i in plan})==3,'Invalid series length or rotation')
    first=maps[0]['match']
    root=first['match_id']
    require(len({r['native_id'] for r in maps})==len(maps),'Duplicate native game')
    for leg, record in enumerate(maps,1):
        m=record['match']
        require('series_maps' not in m,'Nested series')
        live_ledger.validate(record)
        assignment=checked_assignment(m['assignment'])
        require(assignment['roster']==first['assignment']['roster'] and m['discord_links']==first['discord_links']
                and assignment['roster']['mode'] in TEAM_SIZES,'Series participants changed')
        expected={p['player_id_hex']:p['team'] for p in assignment['roster']['players']}
        require({p['id']:p['team'] for p in m['players']}==expected and len(m['players'])==len(expected),'Map participants changed')
        if first.get('series_session_map') == 1:
            require(type(m.get('series_session_map')) is int and m['series_session_map']==leg
                    and root==m['match_id']==record['delivery_id']==assignment['run_id']
                    and assignment==first['assignment'],'Map outside series session or out of order')
        else:
            require('series_session_map' not in m and map_catalog.leg_id(root,leg)==m['match_id']==record['delivery_id']==assignment['run_id'],'Map out of sequence')
        from results_post import map_name
        selected=map_catalog.item(plan[leg-1])
        require(matches_selection(selected, m['map_path'], m.get('map_name'), m['game_type'], map_name),
                'Map differs from series schedule')
    return wins(maps)

def assemble(plan, maps):
    score=verify_maps(plan,maps)
    require(max(score)==2,'Series still in progress')
    from copy import deepcopy
    value=deepcopy(maps[-1])
    match=value['match']
    match.pop('rating_mode',None)
    by_id = [{p['id']:p for p in leg['match']['players']} for leg in maps]
    for p in match['players']:
        rows=[index[p['id']] for index in by_id]
        p.update(stats=combine_stats(rows), money=None, source_words_u32=None)
    match.update(score=score, series_plan=plan, series_maps=maps, map_name='Best of 3', game_type='Best of 3',
                 source={'authority':'registered_local_live_controller','series_root':maps[0]['delivery_id']})
    return value

def validate_series(value):
    m=value['match']
    require(assemble(m['series_plan'],m['series_maps'])==value,'Series aggregate differs from the verified maps')

def prefix(private, assignment, settings, links):
    plan=settings['series']
    mid=assignment['run_id']
    require(map_catalog.leg_id(plan['root'],plan['leg'])==mid,'Wrong series map identity')
    folder=Path(private)/'series'/plan['root']
    prior=[]
    for n in range(1,plan['leg']):
        record=json.loads((folder/f'{n}.json').read_bytes())
        require(record['plan']==plan['maps'],'Series rotation changed')
        prior.append(record['value'])
        previous=map_catalog.leg_id(plan['root'],n)
        require((Path(private)/(previous+'.released')).is_file() and not (Path(private)/(previous+'.cancelled')).exists(),'Previous map was not released')
    if prior:
        require(max(verify_maps(plan['maps'],prior))<2 and assignment['roster']==prior[0]['match']['assignment']['roster']
                and links==prior[0]['match']['discord_links'],'Series already complete or roster changed')
    return folder,prior

def record(private, assignment, settings, links, value):
    from host_worker import write_json
    folder,maps=prefix(private,assignment,settings,links)
    plan=settings['series']
    maps.append(value)
    score=verify_maps(plan['maps'],maps)
    folder.mkdir(parents=True,exist_ok=True,mode=0o700)
    path=folder/f"{plan['leg']}.json"
    record={'plan':plan['maps'],'value':value}
    if path.exists():
        require(json.loads(path.read_bytes())==record,'Series map result changed')
    else:
        write_json(path,record)
    lines=[]
    for index,game in zip(plan['maps'],maps):
        a,b=game['match']['score']
        lines.append(f"{map_catalog.item(index)['map']} · RNA {a} – {b} Lineage")
    return score,lines,assemble(plan['maps'],maps) if max(score)==2 else None
