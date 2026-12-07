"""RL1 live rating ledger. Called only by the root worker after trusted result replay.

One SQLite transaction owns receipt, player deltas and balances. A caller must
retry the same envelope after an uncertain outcome. Changed results require a
future explicit correction workflow; they can never overwrite a saved receipt.
"""
import starter_elo
import hashlib
import json
import math
import re
import sqlite3
from pathlib import Path
from live_formula import POLICY, TEAM_SIZES, calculate

SCHEMA = 'shadowrun.rl1.live-ledger.v1'
POLICY_VERSION = 'shadowrun-performance-v1'

class Rejected(ValueError):
    pass

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False)

def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()

def policy():
    return dict(POLICY, version=POLICY_VERSION)

def identifier(value):
    return isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9_-]{1,128}', value) is not None

def envelope(match, delivery_id=None, native_id=None):
    return {'schema':'shadowrun.rl1.live-result.v1', 'live_ranked':True,
            'delivery_id':delivery_id or match['match_id'],
            'native_id':native_id, 'match':match}

def validate_retained_mode(value):
    """Check persisted RDE3 proof consistency, without importing payload code.

    Only the root receiver replay authorizes these native rows. These checks
    keep later ledger audits tied to the exact proof and rated inputs. They do
    not treat a client-supplied proof or a hash alone as trusted evidence.
    """
    try:
        # Preserve the previous contract and historical audit behavior exactly.
        # Its proof checks also bind the actual smaller, active final roster.
        legacy=json.loads(canonical(value))
        legacy['match']['rating_mode']='team_result_only_disconnect'
        legacy['match']['source'].pop('retained_stats_proof',None)
        legacy['match']['source'].pop('retained_stats_policy',None)
        for player in legacy['match']['players']:
            player.update(stats=None,money=None,source_words_u32=None)
        validate_disconnect_mode(legacy)
        match=value['match'];source=match['source'];proof=source['retained_stats_proof']
        outcome=source['disconnect_outcome_proof'];assignment=match['assignment']
        expected={p['player_id_hex']:p['team'] for p in assignment['roster']['players']}
        rows=proof['players'];provenance=proof['provenance'];rated=match['players']
        policy_name='shadowrun.rde3.retained-stats.v1'
        sha=lambda s:isinstance(s,str) and re.fullmatch('[0-9a-f]{64}',s) is not None
        native_word=lambda s:isinstance(s,str) and re.fullmatch('[0-9a-f]{8}',s) is not None and s not in ('00000000','ffffffff')
        ok=(proof['schema']==policy_name and proof['capture_policy']==policy_name
            and source['retained_stats_policy']==policy_name and proof['valid'] is True
            and proof['native_game_id']==value['native_id']
            and proof['assigned_roster_sha256']==assignment['roster_sha256']
            and proof['terminal_score']==match['score']
            and type(proof['winner_team_raw']) is int and proof['winner_team_raw']==outcome['winner_team_raw']
            and sha(source['source_archive_sha256']) and proof['source_archive_sha256']==source['source_archive_sha256']
            and isinstance(rows,list) and isinstance(provenance,list) and len(rows)==len(provenance)==len(expected)
            and len({p['player_id_hex'] for p in rows})==len(expected) and {p['player_id_hex'] for p in rows}==set(expected)
            and len({p['player_id_hex'] for p in provenance})==len(expected) and {p['player_id_hex'] for p in provenance}==set(expected))
        first,last,selected=proof['stable_first_sequence'],proof['stable_last_sequence'],proof['selected_stats_sequence']
        span=proof['stable_seconds']
        ok=ok and all(type(n) is int for n in (first,last,selected)) and 0<first<=selected==last
        ok=ok and outcome['terminal_first_sequence']<=first<=last<=outcome['terminal_last_sequence']
        ok=ok and selected==source['selected_stats_sequence']
        ok=ok and type(span) in (int,float) and math.isfinite(span) and span>=5
        by_id={p['player_id_hex']:p for p in rows}
        origins={p['player_id_hex']:p for p in provenance}
        ratings={p['id']:p for p in rated}
        present=set(outcome['final_present_ids']);missing=set(outcome['disconnected_ids'])
        departures={p['player_id_hex']:p for p in outcome['departures']}
        active={p['player_id_hex']:p for p in source['available_final_scoreboard_rows']}
        ok=ok and len({p['entity_handle_hex'] for p in rows})==len(expected) and len({p['entity_address_hex'] for p in rows})==len(expected)
        for uid,row in by_id.items():
            origin=origins[uid];player=ratings[uid];team=expected[uid]
            raw=row['source_words_u32'];board=row['scoreboard_values'];stats=board['stats_view']
            ok=ok and row['native_type']=='humanPlayer' and row['bot'] is False
            ok=ok and type(row['team_index']) is int and type(row['team_id_raw']) is int and row['team_index']==row['team_id_raw']==team
            ok=ok and native_word(row['entity_handle_hex']) and native_word(row['entity_address_hex']) and int(row['entity_address_hex'],16)%4==0
            ok=ok and isinstance(raw,dict) and bool(raw) and all(isinstance(k,str) and re.fullmatch('[0-9a-f]{3}',k) and type(v) is int and 0<=v<=0xffffffff for k,v in raw.items())
            ok=ok and isinstance(row['native_row_values'],dict) and bool(row['native_row_values'])
            ok=ok and isinstance(board['money_view_columns_in_ui_order'],dict)
            ok=ok and player['stats']==stats and player['money']==board['money_view_columns_in_ui_order'] and player['source_words_u32']==raw
            summary=stats['stat_summary'];end=stats['round_end']
            ok=ok and all(type(summary[k]) is int and 0<=summary[k]<=0x7fffffff for k in ('kills','deaths','resurrects'))
            ok=ok and all(type(n) is int and -0x80000000<=n<=0x7fffffff for n in (summary['bonus_total'],end['round_end_total']))
            ok=ok and type(origin['team_index']) is int and origin['team_index']==team
            ok=ok and origin['entity_handle_hex']==row['entity_handle_hex'] and origin['entity_address_hex']==row['entity_address_hex']
            ok=ok and type(origin['first_identity_sequence']) is int and 0<origin['first_identity_sequence']<=first
            ok=ok and type(origin['selected_sequence']) is int and origin['selected_sequence']==selected
            ok=ok and origin['row_sha256']==digest(row)
            if uid in present:
                # RX1 deliberately exports this stable subset. The complete
                # native row (including address/derived raw values) lives in the
                # opt-in proof; changing RX1 would rewrite historical replay.
                exported={key:row.get(key) for key in ('player_id_hex','entity_handle_hex','native_type','bot',
                    'team_index','team_id_raw','roster_match','name','source_words_u32','scoreboard_values')}
                exported['rating_ready']=False
                ok=ok and origin['source_kind']=='active_final' and row['roster_match']=='matched' and exported==active[uid]
                ok=ok and type(origin['last_present_sequence']) is int and origin['last_present_sequence']==selected and 'first_absent_sequence' not in origin
            elif uid in missing:
                departure=departures[uid]
                ok=ok and origin['source_kind']=='excluded_final' and row['roster_match']=='absent_from_roster'
                ok=ok and row['reason']=='native_21a_flag' and type(row['native_21a_flag_raw']) is int and row['native_21a_flag_raw']==1
                ok=ok and type(row['retirement_round_raw']) is int and 0<=row['retirement_round_raw']<=0xffffffff
                ok=ok and type(origin['last_present_sequence']) is int and type(origin['first_absent_sequence']) is int
                ok=ok and origin['last_present_sequence']==departure['last_present_sequence'] and origin['first_absent_sequence']==departure['first_absent_sequence']
                ok=ok and origin['first_identity_sequence']<=origin['last_present_sequence']<origin['first_absent_sequence']<=first
                ok=ok and row['entity_handle_hex']==departure['entity_handle_hex']
            else:
                ok=False
        if not ok:raise Rejected('Retained final-stat proof is inconsistent')
    except (KeyError,TypeError,IndexError,AttributeError,ValueError,OverflowError) as exc:
        if isinstance(exc,Rejected):raise
        raise Rejected('Incomplete retained final-stat proof') from exc

def validate_early_rejoin_mode(value):
    """Persisted proof consistency; authorization remains trusted raw replay."""
    try:
        match=value['match'];source=match['source'];proof=source['early_rejoin_proof']
        assignment=match['assignment'];roster=assignment['roster']
        expected={p['player_id_hex']:p['team'] for p in roster['players']}
        rows=proof['players'];origins=proof['provenance'];rated=match['players']
        sha=lambda s:isinstance(s,str) and re.fullmatch('[0-9a-f]{64}',s) is not None
        word=lambda s:isinstance(s,str) and re.fullmatch('[0-9a-f]{8}',s) is not None and s not in ('00000000','ffffffff')
        ok=(assignment['schema']=='shadowrun.rg3.launch-assignment.v1'
            and roster['schema']=='shadowrun.rg3.roster.v1' and roster['mode'] in TEAM_SIZES
            and assignment['run_id']==match['match_id']==value['delivery_id']
            and len(roster['players'])==len(expected) and sorted(expected.values())==[0]*TEAM_SIZES[roster['mode']]+[1]*TEAM_SIZES[roster['mode']]
            and all(isinstance(uid,str) and re.fullmatch('[0-9a-f]{16}',uid) and type(team) is int for uid,team in expected.items())
            and assignment['roster_sha256']==digest(roster)==proof['assigned_roster_sha256']
            and proof['schema']=='shadowrun.rde4.early-rejoin.v1' and proof['valid'] is True
            and proof['capture_policy']=='shadowrun.rde3.retained-stats.v1'
            and proof['native_game_id']==value['native_id'] and proof['terminal_score']==match['score']
            and type(proof['winner_team_raw']) is int and proof['winner_team_raw'] in (0,1)
            and match['score'][proof['winner_team_raw']]==6 and 0<=match['score'][1-proof['winner_team_raw']]<6
            and sha(source['source_archive_sha256']) and proof['source_archive_sha256']==source['source_archive_sha256']
            and source['authority']=='registered_local_live_controller' and source['assigned_review_flags']==[]
            and source['controller_binding']['run_id']==value['delivery_id']
            and source['controller_binding']['assignment_digest']==digest(assignment)
            and source['delivery_receipt']['delivery_id']==value['delivery_id']
            and source['delivery_receipt']['native_game_id']==value['native_id']
            and source['delivery_receipt']['terminal_score']==match['score']
            and not any(k in source for k in ('disconnect_outcome_proof','retained_stats_proof','retained_stats_policy'))
            and {p['id']:p['team'] for p in rated}==expected)
        ready,base,start,edge,rejoin=(proof[k] for k in ('ready_sequence','baseline_sequence','play_start_sequence','first_score_sequence','last_rejoin_sequence'))
        first,last,selected=(proof[k] for k in ('stable_first_sequence','stable_last_sequence','selected_stats_sequence'))
        span=proof['stable_seconds']
        ok=ok and all(type(n) is int for n in (ready,base,start,edge,rejoin,first,last,selected))
        ok=ok and 0<ready<base<start<=rejoin<edge<=first<last==selected==source['selected_stats_sequence']
        ok=ok and type(span) in (int,float) and math.isfinite(span) and span>=5
        ok=ok and type(proof['reconnect_grace_seconds']) is int and proof['reconnect_grace_seconds']==30
        ok=ok and type(proof['max_simultaneously_absent']) is int and proof['max_simultaneously_absent']==2
        reconnects=proof['reconnections'];seen_tokens={};last_return={};old_by_uid={}
        ok=ok and isinstance(reconnects,list) and bool(reconnects)
        for item in reconnects:
            uid=item['player_id_hex'];a=item['first_absent_sequence'];b=item['rejoined_sequence']
            old=item['old_connection'];new=item['new_connection']
            ok=ok and uid in expected and type(item['team']) is int and item['team']==expected[uid]
            ok=ok and type(a) is int and type(b) is int and base<a<b<=rejoin<edge
            ok=ok and (uid not in last_return or last_return[uid]<a)
            for connection in (old,new):
                ok=ok and isinstance(connection,list) and len(connection)==4
                ok=ok and connection[0]==uid and type(connection[1]) is int and connection[1]==expected[uid]
                ok=ok and type(connection[2]) is int and connection[2]>=0
                token=connection[3]
                ok=ok and isinstance(token,str) and re.fullmatch('[0-9a-f]{16}',token) is not None and int(token,16)!=0
                ok=ok and seen_tokens.setdefault(token,uid)==uid
            ok=ok and old[3]!=new[3] and (uid not in old_by_uid or old==old_by_uid[uid])
            last_return[uid]=b;old_by_uid[uid]=new
        ok=ok and max(last_return.values())==rejoin and proof['rejoined_ids']==sorted(last_return)
        ok=ok and isinstance(rows,list) and isinstance(origins,list) and len(rows)==len(origins)==len(expected)
        ok=ok and len({p['player_id_hex'] for p in rows})==len({p['player_id_hex'] for p in origins})==len(expected)
        ok=ok and {p['player_id_hex'] for p in rows}=={p['player_id_hex'] for p in origins}==set(expected)
        ok=ok and len({p['entity_handle_hex'] for p in rows})==len({p['entity_address_hex'] for p in rows})==len(expected)
        provenance={p['player_id_hex']:p for p in origins};ratings={p['id']:p for p in rated}
        active=source['available_final_scoreboard_rows']
        ok=ok and isinstance(active,list) and len(active)==len(expected) and {p['player_id_hex'] for p in active}==set(expected)
        active={p['player_id_hex']:p for p in active}
        for row in rows:
            uid=row['player_id_hex'];origin=provenance[uid];player=ratings[uid];team=expected[uid]
            raw=row['source_words_u32'];board=row['scoreboard_values'];stats=board['stats_view']
            ok=ok and row['native_type']=='humanPlayer' and row['bot'] is False and row['roster_match']=='matched'
            ok=ok and type(row['team_index']) is int and type(row['team_id_raw']) is int and row['team_index']==row['team_id_raw']==team
            ok=ok and word(row['entity_handle_hex']) and word(row['entity_address_hex']) and int(row['entity_address_hex'],16)%4==0
            ok=ok and isinstance(raw,dict) and bool(raw) and all(isinstance(k,str) and re.fullmatch('[0-9a-f]{3}',k) and type(v) is int and 0<=v<=0xffffffff for k,v in raw.items())
            ok=ok and isinstance(row['native_row_values'],dict) and bool(row['native_row_values'])
            ok=ok and player['stats']==stats and player['money']==board['money_view_columns_in_ui_order'] and player['source_words_u32']==raw
            summary=stats['stat_summary'];end=stats['round_end']
            ok=ok and all(type(summary[k]) is int and 0<=summary[k]<=0x7fffffff for k in ('kills','deaths','resurrects'))
            ok=ok and all(type(n) is int and -0x80000000<=n<=0x7fffffff for n in (summary['bonus_total'],end['round_end_total']))
            ok=ok and origin['source_kind']=='active_final' and type(origin['team_index']) is int and origin['team_index']==team
            ok=ok and origin['entity_handle_hex']==row['entity_handle_hex'] and origin['entity_address_hex']==row['entity_address_hex']
            ok=ok and type(origin['first_identity_sequence']) is int and origin['first_identity_sequence']==base
            ok=ok and type(origin['selected_sequence']) is int and origin['selected_sequence']==selected and origin['row_sha256']==digest(row)
            exported={key:row.get(key) for key in ('player_id_hex','entity_handle_hex','native_type','bot','team_index','team_id_raw','roster_match','name','source_words_u32','scoreboard_values')}
            exported['rating_ready']=False
            ok=ok and exported==active[uid]
        if not ok:raise Rejected('Early reconnect proof is inconsistent')
    except (KeyError,TypeError,IndexError,AttributeError,ValueError,OverflowError) as exc:
        if isinstance(exc,Rejected):raise
        raise Rejected('Incomplete early reconnect proof') from exc

def validate_midround_rejoin_mode(value):
    """Persisted proof consistency; authorization remains trusted raw replay."""
    try:
        match=value['match'];source=match['source'];proof=source['midround_rejoin_proof']
        assignment=match['assignment'];roster=assignment['roster']
        expected={p['player_id_hex']:p['team'] for p in roster['players']}
        rows=proof['players'];origins=proof['provenance'];rated=match['players']
        sha=lambda s:isinstance(s,str) and re.fullmatch('[0-9a-f]{64}',s) is not None
        word=lambda s:isinstance(s,str) and re.fullmatch('[0-9a-f]{8}',s) is not None and s not in ('00000000','ffffffff')
        ok=(assignment['schema']=='shadowrun.rg3.launch-assignment.v1'
            and roster['schema']=='shadowrun.rg3.roster.v1' and roster['mode'] in TEAM_SIZES
            and assignment['run_id']==match['match_id']==value['delivery_id']
            and len(roster['players'])==len(expected) and sorted(expected.values())==[0]*TEAM_SIZES[roster['mode']]+[1]*TEAM_SIZES[roster['mode']]
            and all(isinstance(uid,str) and re.fullmatch('[0-9a-f]{16}',uid) and type(team) is int for uid,team in expected.items())
            and assignment['roster_sha256']==digest(roster)==proof['assigned_roster_sha256']
            and proof['schema']=='shadowrun.rde5.midround-rejoin.v1' and proof['valid'] is True
            and proof['capture_policy']=='shadowrun.rde3.retained-stats.v1'
            and proof['native_game_id']==value['native_id'] and proof['terminal_score']==match['score']
            and type(proof['winner_team_raw']) is int and proof['winner_team_raw'] in (0,1)
            and match['score'][proof['winner_team_raw']]==6 and 0<=match['score'][1-proof['winner_team_raw']]<6
            and sha(source['source_archive_sha256']) and proof['source_archive_sha256']==source['source_archive_sha256']
            and source['authority']=='registered_local_live_controller' and source['assigned_review_flags']==[]
            and source['controller_binding']['run_id']==value['delivery_id']
            and source['controller_binding']['assignment_digest']==digest(assignment)
            and source['delivery_receipt']['delivery_id']==value['delivery_id']
            and source['delivery_receipt']['native_game_id']==value['native_id']
            and source['delivery_receipt']['terminal_score']==match['score']
            and not any(k in source for k in ('disconnect_outcome_proof','retained_stats_proof','retained_stats_policy','early_rejoin_proof'))
            and {p['id']:p['team'] for p in rated}==expected)
        ready,base,start,edge,rejoin=(proof[k] for k in ('ready_sequence','baseline_sequence','play_start_sequence','first_score_sequence','last_rejoin_sequence'))
        first,last,selected=(proof[k] for k in ('stable_first_sequence','stable_last_sequence','selected_stats_sequence'))
        span=proof['stable_seconds']
        ok=ok and all(type(n) is int for n in (ready,base,start,edge,rejoin,first,last,selected))
        ok=ok and 0<ready<base<start<edge<rejoin<first<last==selected==source['selected_stats_sequence']
        ok=ok and type(span) in (int,float) and math.isfinite(span) and span>=5
        ok=ok and type(proof['reconnect_grace_seconds']) is int and proof['reconnect_grace_seconds']==30
        ok=ok and type(proof['max_simultaneously_absent']) is int and proof['max_simultaneously_absent']==2
        reconnects=proof['reconnections'];seen_tokens={};last_return={};old_by_uid={}
        ok=ok and isinstance(reconnects,list) and bool(reconnects)
        for item in reconnects:
            uid=item['player_id_hex'];a=item['first_absent_sequence'];b=item['rejoined_sequence']
            old=item['old_connection'];new=item['new_connection']
            begin,end=item['first_absent_elapsed'],item['rejoined_elapsed']
            ok=ok and all(type(t) in (int,float) and math.isfinite(t) for t in (begin,end))
            ok=ok and 0 < end-begin <= 30
            round_number,score=item['round'],item['score']
            ok=ok and type(round_number) is int and 1<=round_number<=10
            ok=ok and isinstance(score,list) and len(score)==2 and all(type(v) is int and 0<=v<6 for v in score) and sum(score)==round_number
            ok=ok and uid in expected and type(item['team']) is int and item['team']==expected[uid]
            ok=ok and type(a) is int and type(b) is int and edge<a<b<=rejoin<first
            ok=ok and (uid not in last_return or last_return[uid]<a)
            for connection in (old,new):
                ok=ok and isinstance(connection,list) and len(connection)==4
                ok=ok and connection[0]==uid and type(connection[1]) is int and connection[1]==expected[uid]
                ok=ok and type(connection[2]) is int and connection[2]>=0
                token=connection[3]
                ok=ok and isinstance(token,str) and re.fullmatch('[0-9a-f]{16}',token) is not None and int(token,16)!=0
                ok=ok and seen_tokens.setdefault(token,uid)==uid
            ok=ok and old[3]!=new[3] and (uid not in old_by_uid or old==old_by_uid[uid])
            last_return[uid]=b;old_by_uid[uid]=new
        ok=ok and max(last_return.values())==rejoin and proof['rejoined_ids']==sorted(last_return)
        ok=ok and isinstance(rows,list) and isinstance(origins,list) and len(rows)==len(origins)==len(expected)
        ok=ok and len({p['player_id_hex'] for p in rows})==len({p['player_id_hex'] for p in origins})==len(expected)
        ok=ok and {p['player_id_hex'] for p in rows}=={p['player_id_hex'] for p in origins}==set(expected)
        ok=ok and len({p['entity_handle_hex'] for p in rows})==len({p['entity_address_hex'] for p in rows})==len(expected)
        provenance={p['player_id_hex']:p for p in origins};ratings={p['id']:p for p in rated}
        active=source['available_final_scoreboard_rows']
        ok=ok and isinstance(active,list) and len(active)==len(expected) and {p['player_id_hex'] for p in active}==set(expected)
        active={p['player_id_hex']:p for p in active}
        for row in rows:
            uid=row['player_id_hex'];origin=provenance[uid];player=ratings[uid];team=expected[uid]
            raw=row['source_words_u32'];board=row['scoreboard_values'];stats=board['stats_view']
            ok=ok and row['native_type']=='humanPlayer' and row['bot'] is False and row['roster_match']=='matched'
            ok=ok and type(row['team_index']) is int and type(row['team_id_raw']) is int and row['team_index']==row['team_id_raw']==team
            ok=ok and word(row['entity_handle_hex']) and word(row['entity_address_hex']) and int(row['entity_address_hex'],16)%4==0
            ok=ok and isinstance(raw,dict) and bool(raw) and all(isinstance(k,str) and re.fullmatch('[0-9a-f]{3}',k) and type(v) is int and 0<=v<=0xffffffff for k,v in raw.items())
            ok=ok and isinstance(row['native_row_values'],dict) and bool(row['native_row_values'])
            ok=ok and player['stats']==stats and player['money']==board['money_view_columns_in_ui_order'] and player['source_words_u32']==raw
            summary=stats['stat_summary'];end=stats['round_end']
            ok=ok and all(type(summary[k]) is int and 0<=summary[k]<=0x7fffffff for k in ('kills','deaths','resurrects'))
            ok=ok and all(type(n) is int and -0x80000000<=n<=0x7fffffff for n in (summary['bonus_total'],end['round_end_total']))
            ok=ok and origin['source_kind']=='active_final' and type(origin['team_index']) is int and origin['team_index']==team
            ok=ok and origin['entity_handle_hex']==row['entity_handle_hex'] and origin['entity_address_hex']==row['entity_address_hex']
            ok=ok and type(origin['first_identity_sequence']) is int and origin['first_identity_sequence']==base
            ok=ok and type(origin['selected_sequence']) is int and origin['selected_sequence']==selected and origin['row_sha256']==digest(row)
            exported={key:row.get(key) for key in ('player_id_hex','entity_handle_hex','native_type','bot','team_index','team_id_raw','roster_match','name','source_words_u32','scoreboard_values')}
            exported['rating_ready']=False
            ok=ok and exported==active[uid]
        if not ok:raise Rejected('Mid-round reconnect proof is inconsistent')
    except (KeyError,TypeError,IndexError,AttributeError,ValueError,OverflowError) as exc:
        if isinstance(exc,Rejected):raise
        raise Rejected('Incomplete mid-round reconnect proof') from exc

def validate_disconnect_mode(value):
    """Check the recorded outcome-only contract after trusted raw replay.

    This is a consistency check, not an alternative result authorization path.
    live_result still replays the assigned process, roster and terminal evidence.
    No historical match without this explicit mode changes interpretation.
    """
    match=value['match'];mode=match.get('rating_mode')
    if mode in ('match_rejoin_stats_v1','match_result_only_rejoin'):
        from match_result_contract import validate as validate_match_result
        try: validate_match_result(value)
        except (ValueError,KeyError,TypeError,IndexError,AttributeError,OverflowError) as exc:
            raise Rejected('Inconsistent match-wide result proof: '+str(exc)) from exc
        return
    if any(k in match.get('source',{}) for k in ('match_rejoin_proof','match_outcome_proof')):
        raise Rejected('Match-wide result proof requires explicit mode')
    if mode=='midround_rejoin_stats_v1':
        validate_midround_rejoin_mode(value)
        return
    if 'midround_rejoin_proof' in match.get('source',{}):
        raise Rejected('Mid-round reconnect proof requires explicit mode')
    if mode=='early_rejoin_stats_v1':
        validate_early_rejoin_mode(value)
        return
    if 'early_rejoin_proof' in match.get('source',{}):
        raise Rejected('Early reconnect proof requires explicit mode')
    if mode=='retained_stats_disconnect_v1':
        validate_retained_mode(value)
        return
    if 'retained_stats_proof' in match.get('source',{}) or 'retained_stats_policy' in match.get('source',{}):
        raise Rejected('Retained final stats require explicit retained mode')
    if mode is None:
        if 'disconnect_outcome_proof' in match.get('source',{}):
            raise Rejected('Disconnect proof requires explicit outcome-only mode')
        return
    if mode!='team_result_only_disconnect':raise Rejected('Unsupported rating mode')
    try:
        assignment=match['assignment'];source=match['source'];proof=source['disconnect_outcome_proof']
        roster=assignment['roster'];expected={p['player_id_hex']:p['team'] for p in roster['players']}
        players=match['players'];present=proof['final_present_ids'];missing=proof['disconnected_ids']
        ok=(assignment['schema']=='shadowrun.rg3.launch-assignment.v1'
            and roster['schema']=='shadowrun.rg3.roster.v1' and roster['mode'] in TEAM_SIZES
            and assignment['run_id']==match['match_id']==value['delivery_id']
            and len(roster['players'])==len(expected) and sorted(expected.values())==[0]*TEAM_SIZES[roster['mode']]+[1]*TEAM_SIZES[roster['mode']]
            and all(isinstance(p,str) and re.fullmatch('[0-9a-f]{16}',p) and type(t) is int for p,t in expected.items())
            and assignment['roster_sha256']==digest(roster)==proof['assigned_roster_sha256']
            and proof['schema']=='shadowrun.rd3.disconnect-outcome.v1' and proof['valid'] is True
            and proof['reason']=='verified_team_result_incomplete_final_stats'
            and proof['native_game_id']==value['native_id']
            and proof['terminal_score']==match['score']
            and proof['winner_team_raw']==(0 if match['score'][0]>match['score'][1] else 1)
            and type(proof['winner_team_raw']) is int and match['score'][0]!=match['score'][1]
            and isinstance(present,list) and isinstance(missing,list) and 0<len(missing)<len(expected)
            and len(set(present))==len(present) and len(set(missing))==len(missing)
            and set(present).isdisjoint(missing) and set(present)|set(missing)==set(expected)
            and {p['id']:p['team'] for p in players}==expected
            and all(p.get('stats') is None and p.get('money') is None and p.get('source_words_u32') is None for p in players)
            and source['authority']=='registered_local_live_controller' and source['assigned_review_flags']==[]
            and source['controller_binding']['run_id']==value['delivery_id']
            and source['controller_binding']['assignment_digest']==digest(assignment)
            and source['delivery_receipt']['delivery_id']==value['delivery_id']
            and source['delivery_receipt']['native_game_id']==value['native_id']
            and source['delivery_receipt']['terminal_score']==match['score'])
        first,last=proof['terminal_first_sequence'],proof['terminal_last_sequence']
        span=proof['stable_outcome_seconds']
        ok=ok and type(first) is int and type(last) is int and 0<first<=last
        ok=ok and type(span) in (int,float) and math.isfinite(span) and span>=5
        ok=ok and type(source['selected_stats_sequence']) is int and first<=source['selected_stats_sequence']<=last
        departures=proof['departures']
        ok=ok and isinstance(departures,list) and len(departures)==len(missing)
        ok=ok and {p['player_id_hex'] for p in departures}==set(missing)
        for row in departures:
            a,b=row['last_present_sequence'],row['first_absent_sequence']
            ok=ok and type(a) is int and type(b) is int and 0<a<b<=last
            ok=ok and row['team']==expected[row['player_id_hex']]
        native=source['available_final_scoreboard_rows']
        ok=ok and isinstance(native,list) and len(native)==len(present)
        ok=ok and {p['player_id_hex'] for p in native}==set(present)
        ok=ok and all(type(p['team_index']) is int and type(p['team_id_raw']) is int
                      and p['team_index']==expected[p['player_id_hex']] and p['team_id_raw']==p['team_index']
                      and p['bot'] is False and p['roster_match']=='matched' for p in native)
        if not ok:raise Rejected('Outcome-only result proof is inconsistent')
    except (KeyError,TypeError,IndexError,AttributeError,ValueError) as exc:
        if isinstance(exc,Rejected):raise
        raise Rejected('Incomplete outcome-only result proof') from exc

def validate(value):
    if not isinstance(value, dict) or set(value) != {'schema','live_ranked','delivery_id','native_id','match'}:
        raise Rejected('Invalid envelope')
    if value['schema'] != 'shadowrun.rl1.live-result.v1' or value['live_ranked'] is not True:
        raise Rejected('Only live result inputs accepted')
    match = value['match']
    if not isinstance(match, dict) or match.get('live_ranked') is not True or match.get('kind') not in ('validated_live_match',):
        raise Rejected('Missing live match label')
    if not all(identifier(x) for x in (value['delivery_id'], value['native_id'], match.get('match_id'))):
        raise Rejected('Invalid result identity')
    players = match.get('players')
    if not isinstance(players,list) or len(players) not in (8,10,12,14,16) or any(not isinstance(p,dict) or not identifier(p.get('id')) for p in players):
        raise Rejected('Invalid roster')
    if len(players)>8:
        from live_bridge import checked_assignment
        assignment = checked_assignment(match['assignment'])
        expected = {p['player_id_hex']:p['team'] for p in assignment['roster']['players']}
        if assignment['roster']['mode']!=f'ranked_{len(players)//2}v{len(players)//2}' or {p['id']:p['team'] for p in players}!=expected:
            raise Rejected('Result differs from the assigned teams')
    if 'series_maps' in match:
        from series_score import validate_series
        validate_series(value)
    else:
        validate_disconnect_mode(value)
    # Bound all integers before calculation, including otherwise unused stats.
    def bounded(x):
        if isinstance(x,dict):
            for v in x.values(): bounded(v)
        elif isinstance(x,list):
            for v in x: bounded(v)
        # Evidence includes unsigned 32-bit native words and process start ticks.
        # These are audit metadata, not Elo inputs. Keep a finite signed-64-bit
        # bound without rejecting valid raw representations of negative money.
        elif type(x) is int and not -(2**63)<=x<2**63:
            raise Rejected('Numeric value outside diagnostic limit')
    bounded(value)
    canonical(value)  # Reject NaN/Infinity before entering any write transaction.

def create(path):
    """Explicitly create a new isolated file; never replace an existing ledger."""
    path=Path(path)
    with path.open('xb'):
        pass
    db=sqlite3.connect(path, isolation_level=None)
    try:
        db.execute('PRAGMA journal_mode=WAL')
        db.execute('PRAGMA synchronous=FULL')
        db.executescript('''BEGIN IMMEDIATE;
        CREATE TABLE metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE accounts(player_id TEXT PRIMARY KEY, rating REAL NOT NULL);
        CREATE TABLE matches(sequence INTEGER PRIMARY KEY AUTOINCREMENT,
          match_id TEXT UNIQUE NOT NULL, native_id TEXT UNIQUE NOT NULL,
          delivery_id TEXT UNIQUE NOT NULL, payload_hash TEXT NOT NULL,
          payload TEXT NOT NULL, receipt TEXT NOT NULL);
        CREATE TABLE changes(match_id TEXT NOT NULL REFERENCES matches(match_id),
          player_id TEXT NOT NULL REFERENCES accounts(player_id),
          before REAL NOT NULL, delta REAL NOT NULL, after REAL NOT NULL,
          PRIMARY KEY(match_id,player_id));''')
        db.executemany('INSERT INTO metadata VALUES (?,?)', [('schema',SCHEMA),('policy',canonical(policy()))])
        starter_elo.activate(db, ())
        db.execute('COMMIT')
    finally:
        db.close()

def connect(path):
    db=sqlite3.connect(Path(path).resolve().as_uri()+'?mode=rw', uri=True, isolation_level=None, timeout=15)
    try:
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('PRAGMA foreign_keys=ON')
        db.execute('PRAGMA synchronous=FULL')
        if dict(db.execute('SELECT key,value FROM metadata')).get('schema') != SCHEMA:
            raise Rejected('Not an RL1 live ledger')
        return db
    except BaseException:
        db.close()
        raise

def submit(path, value, fault=None):
    """fault is a test-only callback. The only live caller is the root worker."""
    # Detach caller-owned structures before validation and hashing.
    value=json.loads(canonical(value))
    validate(value)
    match=value['match']; payload=canonical(value); fingerprint=digest(value)
    db=connect(path)
    try:
        db.execute('BEGIN IMMEDIATE')
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='rcm1_cancellations'").fetchone():
            if db.execute('SELECT 1 FROM rcm1_cancellations WHERE match_id IN (?,?)',(match['match_id'],value['delivery_id'])).fetchone():
                raise Rejected('Match cancelled by an administrator; no Elo can be awarded')
        existing=db.execute('SELECT payload_hash,receipt FROM matches WHERE match_id=? OR native_id=? OR delivery_id=?',
                            (match['match_id'],value['native_id'],value['delivery_id'])).fetchall()
        if existing:
            if len(existing)!=1 or existing[0][0]!=fingerprint:
                raise Rejected('Result identity already used with different content; review required')
            receipt=existing[0][1]
            db.execute('COMMIT')
            return receipt
        pinned=dict(db.execute('SELECT key,value FROM metadata'))['policy']
        if pinned != canonical(policy()):
            raise Rejected('Policy changed; explicit migration required')
        seq=db.execute('SELECT COALESCE(MAX(sequence),0)+1 FROM matches').fetchone()[0]
        award_policy = starter_elo.policy_for(policy(), starter_elo.load(db), seq)
        ratings={p['id']:award_policy['initial_rating'] for p in match['players']}
        for identity in ratings:
            row=db.execute('SELECT rating FROM accounts WHERE player_id=?',(identity,)).fetchone()
            if row:ratings[identity]=row[0]
        result=calculate(match,ratings)
        result['policy']=award_policy
        for row in result['players']:
            if not 0<=row['rating_after']<=10000:
                raise Rejected('Rating outside supported range; no partial award')
        receipt=canonical({'schema':'shadowrun.rl1.live-receipt.v1', 'live_ranked':True,
            'rank_updates':True, 'sequence':seq,'delivery_id':value['delivery_id'],
            'native_id':value['native_id'],'payload_sha256':fingerprint,'result':result})
        db.execute('INSERT INTO matches(sequence,match_id,native_id,delivery_id,payload_hash,payload,receipt) VALUES (?,?,?,?,?,?,?)',
                   (seq,match['match_id'],value['native_id'],value['delivery_id'],fingerprint,payload,receipt))
        for index,row in enumerate(result['players']):
            db.execute('INSERT INTO accounts VALUES (?,?) ON CONFLICT(player_id) DO UPDATE SET rating=excluded.rating',
                       (row['id'],row['rating_after']))
            db.execute('INSERT INTO changes VALUES (?,?,?,?,?)',
                       (match['match_id'],row['id'],row['rating_before'],row['delta'],row['rating_after']))
            if fault:fault('after_player_'+str(index))
        if fault:fault('before_commit')
        db.execute('COMMIT')
        if fault:fault('after_commit')
        return receipt
    except BaseException:
        if db.in_transaction:db.execute('ROLLBACK')
        raise
    finally:
        db.close()

def audit(path):
    """Check receipt arithmetic and reconstruct balances in committed order."""
    db=connect(path)
    try:
        db.execute('BEGIN')
        assert db.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
        assert not db.execute('PRAGMA foreign_key_check').fetchall()
        pinned=dict(db.execute('SELECT key,value FROM metadata'))['policy']
        assert pinned == canonical(policy())
        cutover = starter_elo.load(db)
        last_sequence = 0
        balances={};count=0;changes=0
        from ranked_legacy_seeds import replay_events, replay_at
        seed_events=replay_events(db)
        replay_at(seed_events,0,balances)
        starter_elo.replay(cutover,0,balances)
        for sequence,mid,native,delivery,sha,payload,receipt in db.execute('SELECT * FROM matches ORDER BY sequence'):
            value=json.loads(payload);validate(value);r=json.loads(receipt)
            assert digest(value)==sha==r['payload_sha256']
            assert (value['match']['match_id'],value['native_id'],value['delivery_id'])==(mid,native,delivery)
            assert (r['sequence'],r['native_id'],r['delivery_id'])==(sequence,native,delivery)
            assert r['schema']=='shadowrun.rl1.live-receipt.v1' and r['live_ranked'] is True and r['rank_updates'] is True
            award_policy = starter_elo.policy_for(policy(), cutover, sequence)
            assert canonical(r['result']['policy']) == canonical(award_policy)
            starting={p['id']:balances.get(p['id'],award_policy['initial_rating']) for p in value['match']['players']}
            expected=calculate(value['match'],starting);expected['policy']=award_policy
            assert canonical(expected)==canonical(r['result'])
            stored={row[0]:row[1:] for row in db.execute('SELECT player_id,before,delta,after FROM changes WHERE match_id=?',(mid,))}
            assert set(stored)==set(starting)
            for row in r['result']['players']:
                assert stored[row['id']]==(row['rating_before'],row['delta'],row['rating_after'])
                balances[row['id']]=row['rating_after'];changes+=1
            count+=1
            replay_at(seed_events,sequence,balances)
            starter_elo.replay(cutover,sequence,balances)
            last_sequence = sequence
        assert cutover is None or cutover['after_sequence'] <= last_sequence
        if seed_events: raise ValueError('Legacy Elo adjustment references an unknown match sequence.')
        assert dict(db.execute('SELECT * FROM accounts'))==balances
        assert db.execute('SELECT count(*) FROM changes').fetchone()[0]==changes
        db.execute('COMMIT')
        return {'integrity':'ok','committed_matches':count,'player_changes':changes,
                'balances':balances,'live_ranked':True,'rank_updates':True}
    finally:
        db.close()
