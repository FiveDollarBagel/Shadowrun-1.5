"""RDE6 persisted proof consistency; authorization still requires raw receiver replay.

Source-only: ledger audits never import game capture modules or modify evidence.
"""
import hashlib,json,math,re
from live_formula import TEAM_SIZES

def require(ok,why):
    if not ok:raise ValueError(why)
def digest(v):return hashlib.sha256(json.dumps(v,sort_keys=True,ensure_ascii=True,allow_nan=False,separators=(',',':')).encode()).hexdigest()
def integer(v):return type(v) is int
def number(v):return type(v) in (int,float) and math.isfinite(v)
def connection(row,uid,team):
    require(isinstance(row,list) and len(row)==4 and row[0]==uid and integer(row[1]) and row[1]==team
            and integer(row[2]) and row[2]>=0 and isinstance(row[3],str)
            and re.fullmatch('[0-9a-f]{16}',row[3]) and int(row[3],16)!=0,'Invalid connection identity')

def history(transitions,expected,start,last,present,absent):
    require(isinstance(transitions,list) and bool(transitions),'Missing roster history')
    connected=set(expected);pending={};last_seq=start;last_time=None;tokens={};current={};departed=set();rejoined=set();event_state=None
    for t in transitions:
        uid=t['player_id_hex'];n=t['sequence'];c=t['connection'];kind=t['kind'];elapsed=t['elapsed_seconds']
        require(uid in expected and integer(t['team']) and t['team']==expected[uid] and integer(n) and start<n<=last and n>=last_seq,'Invalid roster transition')
        require(number(elapsed) and elapsed>=0 and (last_time is None or (elapsed==last_time if n==last_seq else elapsed>last_time)),'Invalid transition time/order')
        connection(c,uid,expected[uid])
        phase,rnd,score=t['phase'],t['round'],t['score']
        require(integer(phase) and phase in (1,2,3,5,6,7,9) and integer(rnd) and 0<=rnd<=11
                and isinstance(score,list) and len(score)==2 and all(integer(v) and 0<=v<=6 for v in score),'Invalid transition state')
        require((rnd+1==sum(score) if phase==5 else rnd==sum(score)) and (max(score)<6 if phase in (1,2,3) else True)
                and (max(score)==6 if phase==9 else True),'Inconsistent transition state')
        state=(elapsed,phase,rnd,score)
        require(n!=last_seq or event_state==state,'One snapshot has conflicting transitions')
        if kind=='departure':
            require(uid in connected and uid not in pending and (uid not in current or current[uid]==c),'Duplicate departure or changed connection')
            require(tokens.setdefault(c[3],uid)==uid,'Shared connection token')
            current[uid]=c;connected.remove(uid);pending[uid]=(n,elapsed,c);departed.add(uid)
        elif kind=='rejoin':
            require(uid not in connected and uid in pending and integer(t['departure_sequence']) and t['departure_sequence']==pending[uid][0]
                    and n>pending[uid][0] and elapsed>pending[uid][1] and c[3] not in tokens,'Unobserved or reused reconnect')
            tokens[c[3]]=uid;current[uid]=c;connected.add(uid);del pending[uid];rejoined.add(uid)
        else:raise ValueError('Unknown roster transition')
        last_seq,last_time,event_state=n,elapsed,state
    require(connected==set(present) and set(pending)==set(absent),'Roster history differs from final roster')
    return departed,rejoined

def validate(value):
    m=value['match'];s=m['source'];mode=m['rating_mode'];perf=mode=='match_rejoin_stats_v1'
    require(mode in ('match_rejoin_stats_v1','match_result_only_rejoin'),'Unknown mode')
    key='match_rejoin_proof' if perf else 'match_outcome_proof';p=s[key]
    require(p['schema']==('shadowrun.rde6.match-rejoin.v1' if perf else 'shadowrun.rde6.match-outcome.v1') and p['valid'] is True,'Wrong proof schema')
    a=m['assignment'];roster=a['roster'];expected={x['player_id_hex']:x['team'] for x in roster['players']}
    require(a['schema']=='shadowrun.rg3.launch-assignment.v1' and roster['schema']=='shadowrun.rg3.roster.v1' and roster['mode'] in TEAM_SIZES,'Wrong assignment')
    require(len(expected)==len(roster['players']) and sorted(expected.values())==[0]*TEAM_SIZES[roster['mode']]+[1]*TEAM_SIZES[roster['mode']],'Wrong assigned teams')
    require(all(re.fullmatch('[0-9a-f]{16}',uid) and integer(team) for uid,team in expected.items()),'Invalid identity/team')
    require(a['run_id']==m['match_id']==value['delivery_id'] and a['roster_sha256']==digest(roster)==p['assigned_roster_sha256'],'Assignment binding differs')
    require(s['authority']=='registered_local_live_controller' and s['assigned_review_flags']==[],'Unverified result')
    require(s['controller_binding']['run_id']==value['delivery_id'] and s['controller_binding']['assignment_digest']==digest(a),'Controller binding differs')
    receipt=s['delivery_receipt'];score=m['score'];winner=p['winner_team_raw']
    require(receipt['delivery_id']==value['delivery_id'] and receipt['native_game_id']==value['native_id']==p['native_game_id'],'Receipt identity differs')
    require(p['terminal_score']==receipt['terminal_score']==score and integer(winner) and winner in (0,1) and score[winner]==6 and 0<=score[1-winner]<6,'Terminal score differs')
    require(re.fullmatch('[0-9a-f]{64}',s['source_archive_sha256']) and p['source_archive_sha256']==s['source_archive_sha256'],'Archive binding differs')
    other={'disconnect_outcome_proof','retained_stats_proof','retained_stats_policy','early_rejoin_proof','midround_rejoin_proof','match_rejoin_proof','match_outcome_proof'}-{key}
    require(not any(k in s for k in other),'Ambiguous policy')
    players=m['players'];rated={x['id']:x for x in players}
    require(len(players)==len(rated)==len(expected) and {uid:x['team'] for uid,x in rated.items()}==expected,'Rating roster differs')
    present=p['final_present_ids'];absent=p['disconnected_ids']
    require(isinstance(present,list) and isinstance(absent,list) and present==sorted(set(present)) and absent==sorted(set(absent)) and set(present).isdisjoint(absent) and set(present)|set(absent)==set(expected),'Final roster partition differs')
    ready,start=p['ready_sequence'],p['play_start_sequence']
    require(integer(ready) and integer(start) and 0<ready<start,'Invalid ready/start sequence')
    if not perf:
        first,last,span=p['terminal_first_sequence'],p['terminal_last_sequence'],p['stable_outcome_seconds']
        require(all(integer(x) for x in (first,last)) and start<first<last==s['selected_stats_sequence'] and number(span) and span>=5,'Invalid stable outcome')
        require(isinstance(p['roster_transitions'],list) and bool(p['roster_transitions']),'Missing roster history')
        departed,_=history(p['roster_transitions'],expected,start,last,present,absent)
        require(p['departed_ids']==sorted(departed),'Departed identity summary differs')
        require(isinstance(p['score_edges'],list) and bool(p['score_edges']),'Missing score history')
        score_now=[0,0];last_edge=start-1
        for edge in p['score_edges']:
            n=edge['sequence'];v=edge['score'];w=edge['winner_team_raw']
            require(integer(n) and last_edge<n<=first and integer(w) and w in (0,1) and isinstance(v,list) and len(v)==2 and all(integer(x) for x in v),'Invalid score edge')
            delta=[v[i]-score_now[i] for i in (0,1)]
            require(delta in ([1,0],[0,1]) and delta[w]==1 and max(score_now)<6,'Unvalidated score change')
            score_now=v;last_edge=n
        require(score_now==score,'Score history differs')
        for t in p['roster_transitions']:
            observed=[0,0]
            for edge in p['score_edges']:
                if edge['sequence']>t['sequence']:break
                observed=edge['score']
            require(t['score']==observed,'Roster transition score differs from score history')
        require(all(x['stats'] is None and x['money'] is None and x['source_words_u32'] is None for x in players),'Partial stats used for outcome award')
        return
    require(p['capture_policy']=='shadowrun.rde3.retained-stats.v1','Missing retained capture policy')
    base,first,last,selected=p['baseline_sequence'],p['stable_first_sequence'],p['stable_last_sequence'],p['selected_stats_sequence']
    require(all(integer(x) for x in (base,first,last,selected)) and ready<base<start<first<last==selected==s['selected_stats_sequence'] and number(p['stable_seconds']) and p['stable_seconds']>=5,'Invalid stats sequence')
    require(integer(p['observed_sample_count']) and p['observed_sample_count']>0,'No native observations')
    require(isinstance(p['departures'],list) and bool(p['departures']),'No departure evidence')
    require(isinstance(p['reconnections'],list),'Invalid reconnect history')
    departures={};transitions=[]
    for d in p['departures']:
        uid,n=d['player_id_hex'],d['first_absent_sequence'];key=(uid,n)
        require(key not in departures,'Duplicate departure evidence');departures[key]=d
        require(integer(d['last_present_sequence']) and start<=d['last_present_sequence']<n,'Invalid last present sequence')
        transitions.append({'kind':'departure','player_id_hex':uid,'team':d['team'],'sequence':n,
            'elapsed_seconds':d['first_absent_elapsed'],'connection':d['old_connection'],
            'phase':d['phase'],'round':d['round'],'score':d['score']})
    returns=set()
    for r in p['reconnections']:
        key=(r['player_id_hex'],r['first_absent_sequence'])
        require(key in departures and key not in returns,'Reconnect has no unique departure');returns.add(key)
        require(all(r[k]==v for k,v in departures[key].items()),'Reconnect departure evidence differs')
        transitions.append({'kind':'rejoin','player_id_hex':r['player_id_hex'],'team':r['team'],
            'sequence':r['rejoined_sequence'],'elapsed_seconds':r['rejoined_elapsed'],
            'connection':r['new_connection'],'departure_sequence':r['first_absent_sequence'],
            'phase':r['rejoined_phase'],'round':r['rejoined_round'],'score':r['rejoined_score']})
    transitions.sort(key=lambda t:(t['sequence'],0 if t['kind']=='departure' else 1,t['player_id_hex']))
    _,rejoined=history(transitions,expected,start,selected,present,absent)
    require(p['rejoined_ids']==sorted(rejoined),'Rejoined identity summary differs')
    rows=p['players'];origins=p['provenance'];rd={r['player_id_hex']:r for r in rows};od={r['player_id_hex']:r for r in origins}
    require(len(rows)==len(origins)==len(rd)==len(od)==len(expected) and set(rd)==set(od)==set(expected),'Incomplete final stats')
    require(len({r['entity_handle_hex'] for r in rows})==len({r['entity_address_hex'] for r in rows})==len(expected),'Duplicate native identities')
    for uid,r in rd.items():
        x=rated[uid];o=od[uid]
        require(r['native_type']=='humanPlayer' and r['bot'] is False and r['team_index']==r['team_id_raw']==expected[uid],'Invalid final native player')
        require(r['roster_match']==('matched' if uid in present else 'absent_from_roster'),'Final roster annotation differs')
        for field in ('entity_handle_hex','entity_address_hex'):
            require(re.fullmatch('[0-9a-f]{8}',r[field]) and int(r[field],16) not in (0,0xffffffff) and o[field]==r[field],'Native identity differs')
        require(int(r['entity_address_hex'],16)%4==0,'Unaligned native object')
        require(o['row_sha256']==digest(r) and o['selected_sequence']==selected and o['first_identity_sequence']==base and o['team_index']==expected[uid] and o['source_kind'] in ('active_final','retained_final'),'Final row provenance differs')
        if o['source_kind']=='retained_final':
            require(r.get('reason')=='native_21a_flag' and integer(r.get('native_21a_flag_raw')) and r['native_21a_flag_raw']==1
                    and integer(r.get('retirement_round_raw')) and 0<=r['retirement_round_raw']<=sum(score),'Invalid retained row provenance')
        else:require(r.get('reason')!='native_21a_flag','Active provenance identifies retained row')
        raw=r['source_words_u32'];board=r['scoreboard_values'];stats=board['stats_view']
        require(isinstance(raw,dict) and bool(raw) and all(re.fullmatch('[0-9a-f]{3}',k) and integer(v) and 0<=v<=0xffffffff for k,v in raw.items()),'Invalid native words')
        require(x['source_words_u32']==raw and x['stats']==stats and x['money']==board['money_view_columns_in_ui_order'],'Rating inputs differ from final row')
        require(all(integer(stats['stat_summary'][k]) and stats['stat_summary'][k]>=0 for k in ('kills','deaths','resurrects')),'Invalid counters')
