"""Read-only public projection of ranked ledgers, closed queue records and map observations."""
import datetime as dt
import json
import hashlib
import math
import re
from collections import defaultdict
from contextlib import closing
from feed import atomic, dump, COUNTERS, SIGNED, display, label_for_map, public_id, require, ro, scoreboard
from race_capture import RACES

MAIN_SCHEMA = 'shadowrun.rl1.live-ledger.v1'
DUO_SCHEMA = 'shadowrun.ranked.duos-ledger.v1'
ID = re.compile(r'[0-9a-f]{32}')
TERMINAL = {'cancelled','diagnostic_complete','preview_complete','completed','closed','failed'}
LADDER = 'shadowrun.ranked.leaderboard.v2'
HISTORY = 'shadowrun.ranked.matches.v2'


def iso(seconds):
    return dt.datetime.fromtimestamp(seconds, dt.timezone.utc).isoformat() if seconds is not None else None


def stats_line(stats):
    if not isinstance(stats, dict):
        return None
    row = {}
    for name,(tab,col) in COUNTERS.items():
        value = stats.get(tab,{}).get(col)
        row[name] = value if type(value) is int and (value>=0 or name in SIGNED) else None
    return row


def player(p, key, names):
    pid = public_id(key,'player',p['id'])
    return dict(id=pid,name=display(p.get('name')) or names.get(pid),team=p['team'],
                stats=stats_line(p.get('stats')),scoreboard=scoreboard(p.get('stats'),p.get('money')))


def races_for(races, run, native):
    if not isinstance(run,str) or not ID.fullmatch(run) or not isinstance(native,str) or not ID.fullmatch(native):
        return {}
    path = races/run/(native+'.json')
    if not path.is_file():
        return {}
    obj=json.loads(path.read_bytes())
    require(obj['run']==run and obj['native']==native,'Wrong race observation identity')
    return obj['players']


def with_races(p, observed):
    names=[]
    ids=[]
    if observed and observed.get('team')==p['team']:
        for r in observed['selections']:
            if type(r.get('id')) is int and r['id'] not in ids:
                ids.append(r['id'])
            if r.get('race') in RACES and r['race'] not in names:
                names.append(r['race'])
    p.update(race=names[0] if len(names)==1 else None, racesPlayed=names, raceSelectionIds=ids)
    return p


def map_row(env, key, names, races):
    m=env['match']
    score=m['score']
    require(isinstance(score,list) and len(score)==2 and all(type(x) is int and x>=0 for x in score) and score[0]!=score[1], 'Invalid map score')
    observations=races_for(races,m['match_id'],env.get('native_id'))
    players=[with_races(player(p,key,names),observations.get(p['id'])) for p in m['players']]
    return dict(mapId=public_id(key,'map',m['match_id']+'/'+str(env.get('native_id') or '')),map=label_for_map(m),mode=display(m.get('game_type')),finishedAt=m.get('finished_utc'),
                score=score,winningTeam=int(score[1]>score[0]),players=players)


def result_row(mid, env, receipt, key, names, races, ladder, awards):
    m=env['match']
    r=receipt['result']
    require(env.get('live_ranked') is True and receipt.get('rank_updates') is True and
            m['match_id']==mid==r['match_id'],'Wrong ranked receipt')
    moves={p['id']:p for p in r['players']}
    ids={p['id']:p['team'] for p in m['players']}
    require(len(ids)==len(moves)==len(m['players'])==len(r['players']) and set(moves)==set(ids)
            and len(ids) in ((4,) if ladder=='2v2' else (8,10,12,14,16)), 'Invalid awarded roster')
    series=m.get('series_maps')
    require(series is None or len(series) in (2,3),'Incomplete awarded series')
    games=series or [env]
    maps=[]
    for leg in games:
        people=leg['match']['players']
        require(len(people)==len(ids) and {p['id']:p['team'] for p in people}==ids,'Series roster differs')
        maps.append(map_row(leg,key,names,races))
    winner=r['winner']
    score=m['score']
    require(winner in (0,1) and len(score)==2 and score[winner]>score[1-winner],'Invalid awarded winner')
    if series:
        require(score==[sum(g['winningTeam']==t for g in maps) for t in (0,1)] and max(score)==2,'Invalid series score')
    if maps[0]['mode'] is None and not series and ID.fullmatch(mid):
        file=awards/(mid+'.award.json')
        if file.is_file():
            data=json.loads(file.read_bytes())
            if data.get('match_id')==mid and data.get('rank_updates') is True:
                maps[0]['mode']=display(data.get('game_type'))
    players=[]
    for raw in m['players']:
        p=player(raw,key,names)
        a=moves[raw['id']]
        require(p['team']==a['team'] and p['team'] in (0,1),'Wrong awarded team')
        played=list(dict.fromkeys(race for g in maps for u in g['players'] if u['id']==p['id'] for race in u['racesPlayed']))
        p.update(race=played[0] if len(played)==1 else None,racesPlayed=played,performanceUsed=a['performance_used'],
                 eloBefore=round(a['rating_before'],4),eloAfter=round(a['rating_after'],4),eloChange=round(a['delta'],4))
        players.append(p)
    return dict(id=public_id(key,'match',mid),ladder=ladder,format='bo3' if series else 'bo1',status='completed',
                eloAwarded=True,map=label_for_map(m),mode=display(m.get('game_type')) or maps[0]['mode'],
                finishedAt=m.get('finished_utc'),score=score,winningTeam=winner,players=players,maps=maps)


def queue_view(db,key):
    tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    names={public_id(key,'player',i):display(n) for i,n in db.execute('SELECT player_id,name FROM accounts')}
    codes=dict(db.execute('SELECT match_id,code FROM rq8_voice_matches'))
    formats=dict(db.execute('SELECT match_id,format FROM ranked_match_formats')) if 'ranked_match_formats' in tables else {}
    legs={i:(root,n) for i,root,n in db.execute('SELECT match_id,root,leg FROM ranked_series_legs')} if 'ranked_series_legs' in tables else {}
    runs={}
    if 'live_runs' in tables:
        for mid,phase,stamp,outcome in db.execute('SELECT match_id,phase,updated,outcome FROM live_runs'):
            score=None
            if phase=='completed' and outcome:
                saved=json.loads(outcome)
                value=saved.get('terminal_score') if isinstance(saved,dict) else None
                if isinstance(value,list) and len(value)==2 and all(type(x) is int and x>=0 for x in value) and value[0]!=value[1]:
                    score=value
            runs[mid]=(phase,stamp,score)
    ended=dict(db.execute("SELECT match_id,max(created) FROM events WHERE kind IN ('ready_check_cancelled','match_cancelled','match_closed','match_complete') GROUP BY match_id")) if 'events' in tables else {}
    matches={i:(s,t) for i,s,t in db.execute('SELECT id,status,created FROM matches')}
    rosters=defaultdict(list)
    for mid,uid,name,team in db.execute('SELECT m.match_id,a.player_id,a.name,m.team FROM members m JOIN accounts a USING(discord_id) ORDER BY m.match_id,a.player_id'):
        rosters[mid].append(dict(id=uid,name=name,team=team))
    return names,codes,formats,legs,runs,ended,matches,rosters


def partial_maps(run, native_ids, key, names, races):
    folder=races/run
    if not ID.fullmatch(run) or not folder.is_dir():
        return []
    found=[]
    for path in folder.glob('*.json'):
        if not ID.fullmatch(path.stem) or path.stem in native_ids:
            continue
        obj=json.loads(path.read_bytes())
        require(obj['run']==run and obj['native']==path.stem,'Wrong partial map observation')
        players=[]
        for uid,observed in sorted(obj['players'].items()):
            raw=dict(id=uid,team=observed['team'])
            players.append(with_races(player(raw,key,names),observed))
        mode={'CTF':'Raid','Extraction':'Extraction','DeathMatch':'Attrition'}.get(obj.get('mode'))
        found.append((obj.get('firstObserved',0),dict(mapId=public_id(key,'map',run+'/'+path.stem),map=label_for_map(obj),mode=mode,finishedAt=None,
                     score=None,winningTeam=None,players=players)))
    return [row for _,row in sorted(found,key=lambda v:v[0])]


def diagnostic_maps(run, delivery, key, names, races):
    """A committed receiver export can describe a map even when the series never awarded Elo."""
    if not ID.fullmatch(run):
        return []
    output=[]
    native_ids=set()
    for base in (delivery,delivery/'2',delivery/'3'):
        path=base/run/'receiver.sqlite3'
        if not path.is_file():
            continue
        with closing(ro(path)) as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='deliveries'").fetchone():
                continue
            row=db.execute('SELECT native_id,export,receipt FROM deliveries WHERE delivery_id=?',(run,)).fetchone()
        if not row:
            continue
        native,raw,proof=row
        receipt=json.loads(proof)
        export=json.loads(raw)
        if receipt.get('delivery_id')!=run or receipt.get('native_game_id')!=native or len(export.get('matches',[]))!=1:
            continue
        m=export['matches'][0]
        score=m.get('terminal_score')
        if m.get('native_game_id')!=native or score!=receipt.get('terminal_score') or not isinstance(score,list) or len(score)!=2 or score[0]==score[1]:
            continue
        people=[]
        for p in m.get('humans',[]):
            if p.get('bot') or p.get('team_index') not in (0,1):
                continue
            board=p.get('scoreboard_values') or {}
            people.append(dict(id=p['player_id_hex'],team=p['team_index'],name=p.get('name'),stats=board.get('stats_view'),money=board.get('money_view_columns_in_ui_order')))
        out=map_row(dict(native_id=native,match=dict(match_id=run,score=score,players=people,map_path=m.get('map_path'),
                    game_type=m.get('mode_display'),finished_utc=m.get('selected_stats_utc'))),key,names,races)
        output.append(out)
        native_ids.add(native)
    return output+partial_maps(run,native_ids,key,names,races)


def board_rows(ratings, matches, names, ladder):
    rows={}
    for uid,rating in ratings.items():
        require(type(rating) in (float,int) and math.isfinite(rating),'Invalid current Elo')
        rows[uid]=dict(id=uid,name=names.get(uid),elo=round(rating,4),matches=0,wins=0,losses=0,statsMatches=0,
                       totals=dict.fromkeys(COUNTERS,None),statMatches=dict.fromkeys(COUNTERS,0),
                       raceMaps=dict.fromkeys(RACES,0),mapsWithKnownRace=0)
    for m in matches:
        if not m['eloAwarded'] or m['ladder']!=ladder:
            continue
        for p in m['players']:
            b=rows[p['id']]
            b['name']=names.get(p['id']) or p['name'] or b['name']
            b['matches']+=1
            b['wins' if p['team']==m['winningTeam'] else 'losses']+=1
        coverage=defaultdict(set)
        complete=set()
        for game in m['maps']:
            for p in game['players']:
                b=rows[p['id']]
                b['mapsWithKnownRace']+=int(bool(p['racesPlayed']))
                for race in p['racesPlayed']:
                    b['raceMaps'][race]+=1
                if p['stats'] is None:
                    continue
                if all(p['stats'][n] is not None for n in ('kills','deaths','resurrects')):
                    complete.add(p['id'])
                for field,value in p['stats'].items():
                    if value is not None:
                        b['totals'][field]=(b['totals'][field] or 0)+value
                        coverage[p['id']].add(field)
        for uid in complete:
            rows[uid]['statsMatches']+=1
        for uid,fields in coverage.items():
            for field in fields:
                rows[uid]['statMatches'][field]+=1
    for b in rows.values():
        b['name']=b['name'] or 'Player '+b['id'][:8]
    values=sorted(rows.values(),key=lambda p:(-p['elo'],p['name'].casefold(),p['id']))
    for i,p in enumerate(values):
        p['rank']=values[i-1]['rank'] if i and values[i-1]['elo']==p['elo'] else i+1
    return values


def build(main,duos,queue,awards,state,delivery):
    key=(state/'id.key').read_bytes()
    require(len(key)==32,'Expected the existing public ID key')
    with closing(ro(queue)) as db:
        names,codes,formats,legs,runs,ended,queued,rosters=queue_view(db,key)
    cachefile=state/'split-map-cache-v2.json'
    salt=public_id(key,'cache','split-schema-1')
    old=json.loads(cachefile.read_bytes()) if cachefile.exists() else {}
    cache=old if old.get('salt')==salt else {'salt':salt,'rated':{},'unrated':{}}
    names_digest=hashlib.sha256(dump(names)).hexdigest()
    matches=[]
    covered=set()
    ratings={}
    races=state/'races'
    for ladder,path,schema in [('team',main,MAIN_SCHEMA),('2v2',duos,DUO_SCHEMA)]:
        ratings[ladder]={}
        if ladder=='2v2' and not path.exists():
            require(not (state/'duos-present').exists(),'Previously published 2v2 ledger is missing')
            continue
        with closing(ro(path)) as db:
            require(dict(db.execute('SELECT key,value FROM metadata')).get('schema')==schema,'Unexpected '+ladder+' ledger schema')
            ratings[ladder]={public_id(key,'player',u):v for u,v in db.execute('SELECT player_id,rating FROM accounts')}
            for mid,fingerprint in db.execute('SELECT match_id,payload_hash FROM matches ORDER BY sequence'):
                slot=cache['rated'].get(ladder+'/'+mid) or {}
                def tag(leg_ids):
                    markers=[]
                    for run in sorted(set(leg_ids+[mid])):
                        if not ID.fullmatch(run):
                            continue
                        sources=[awards/(run+'.award.json'),*(races/run).glob('*.json')]
                        for path in sorted(sources):
                            if path.is_file():
                                st=path.stat()
                                markers.append([path.name,st.st_mtime_ns,st.st_size])
                    return [fingerprint,names_digest,markers]
                leg_ids=slot.get('legs',[mid])
                if slot.get('tag')!=tag(leg_ids):
                    raw,receipt=db.execute('SELECT payload,receipt FROM matches WHERE match_id=?',(mid,)).fetchone()
                    env=json.loads(raw)
                    record=result_row(mid,env,json.loads(receipt),key,names,races,ladder,awards)
                    leg_ids=[leg['match']['match_id'] for leg in env['match'].get('series_maps',[])] or [mid]
                    slot=dict(legs=leg_ids,tag=tag(leg_ids),record=record)
                    cache['rated'][ladder+'/'+mid]=slot
                record=dict(slot['record'])
                root=legs.get(mid,(leg_ids[0],1))[0]
                covered.update([mid,root,*leg_ids])
                record.update(number=codes.get(root,codes.get(mid)),createdAt=iso(queued.get(root,(None,None))[1]))
                matches.append(record)
    groups=defaultdict(list)
    for mid in queued:
        groups[legs.get(mid,(mid,1))[0]].append(mid)
    for root,group in groups.items():
        if root in covered or any(mid in covered for mid in group):
            continue
        group.sort(key=lambda i:(legs.get(i,(i,1))[1],queued[i][1]))
        last=group[-1]
        status=queued[last][0]
        phase,updated,queue_score=runs.get(last,(None,None,None))
        if status not in TERMINAL and phase not in ('completed','closed_review','failed','cancelled'):
            continue
        fmt=formats.get(root,formats.get(last,''))
        maps=[]
        retained={}
        if ID.fullmatch(root):
            for leg in (1,2,3):
                record=main.parent/'series'/root/(str(leg)+'.json')
                if record.is_file():
                    value=json.loads(record.read_bytes())['value']
                    run=value['match']['match_id']
                    if value.get('live_ranked') is True and run in group:
                        retained.setdefault(run,[]).append(map_row(value,key,names,races))
        for mid in group:
            snapshots=retained.get(mid,[])+diagnostic_maps(mid,delivery,key,names,races)
            previous=cache['unrated'].get(mid,[])
            indexed={row['mapId']:row for row in previous}
            for row in snapshots:
                prior=indexed.get(row['mapId'])
                if prior is None or row['score'] is not None or prior['score'] is None:
                    indexed[row['mapId']]=row
            if indexed:
                cache['unrated'][mid]=list(indexed.values())
                maps.extend(indexed.values())
        people=[]
        for raw in rosters.get(root,rosters[last]):
            p=player(raw,key,names)
            played=list(dict.fromkeys(r for g in maps for u in g['players'] if u['id']==p['id'] for r in u['racesPlayed']))
            p.update(race=played[0] if len(played)==1 else None,racesPlayed=played,eloBefore=None,eloAfter=None,eloChange=None,performanceUsed=None)
            people.append(p)
        bo3='bo3' in fmt or len(group)>1 or len(maps)>1
        single=maps[0] if len(maps)==1 and not bo3 else {}
        score=single.get('score') or (queue_score if not bo3 else None)
        matches.append(dict(id=public_id(key,'match',root),number=codes.get(root),ladder='2v2' if fmt=='2v2' else 'team',
                        format='bo3' if bo3 else 'bo1',status='cancelled' if status=='cancelled' else 'closed_unrated',
                        eloAwarded=False,createdAt=iso(queued[group[0]][1]),finishedAt=iso(ended.get(last) or updated),
                        map=single.get('map'),mode=single.get('mode'),score=score,winningTeam=(int(score[1]>score[0]) if score else None),
                        players=people,maps=maps))
    board=dict(schema=LADDER,players=board_rows(ratings['team'],matches,names,'team'),duos=board_rows(ratings['2v2'],matches,names,'2v2'))
    matches.sort(key=lambda m:(m['finishedAt'] or m['createdAt'] or '',int(m.get('number') or 0),m['id']),reverse=True)
    data=dump(cache)
    if not cachefile.exists() or cachefile.read_bytes()!=data:
        atomic(cachefile,data)
    return board,dict(schema=HISTORY,matches=matches)
