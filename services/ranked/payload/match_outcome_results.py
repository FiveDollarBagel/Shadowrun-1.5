"""RDE6: prove an assigned match outcome despite arbitrary round-spanning rejoins.

This proof supplies no performance statistics and grants no submission authority.
The caller still verifies native readiness, controller/process and archive binding.
"""
import math
import re

POLICY = 'shadowrun.rde6.match-outcome.v1'
MODE = 'match_result_only_rejoin'


def require(ok):
    if not ok:
        raise ValueError('Unproven assigned match outcome')


def prove(meta, events, match, expected, roster_sha256, source_hash, ready, native_commit, certified_intervals=()):
    import assigned_results as ar
    rx = ar.rx
    try:
        require(native_commit is True and ready and len(expected) in (4,8,10,12,14,16)
                and sorted(expected.values()) == [0]*(len(expected)//2) + [1]*(len(expected)//2))
        require(all(isinstance(k,str) and re.fullmatch('[0-9a-f]{16}',k)
                    and type(v) is int for k,v in expected.items()))
        require(isinstance(source_hash,str) and re.fullmatch('[0-9a-f]{64}',source_hash))
        start,last=match['play_start_sequence'],match['last_sequence']
        require(type(start) is int and type(last) is int and 1<start<last<=len(events))
        require(all(e.get('sequence')==i+1 for i,e in enumerate(events)))
        ready_sequence=max(ready);require(type(ready_sequence) is int and 0<ready_sequence<start)
        ready_event=events[ready_sequence-1];initial=events[start-1]
        require(ar.ready_matches(ready_event['snapshot'],expected))
        initial_signature=ar.connection_signature(ready_event['snapshot'],expected)
        require(initial_signature is not None and len({r[3] for r in initial_signature})== len(expected))
        require(0<initial['elapsed_seconds']-ready_event['elapsed_seconds']<=180)
        prefix=events[ready_sequence-1:start]
        require(all(0<b['elapsed_seconds']-a['elapsed_seconds']<=6 for a,b in zip(prefix,prefix[1:])))
        require(all(ar.connection_signature(e['snapshot'],expected)==initial_signature for e in prefix))
        first=initial['snapshot']['game'];game_key=rx.key(first)
        require(first.get('status')=='observed' and first.get('phase_raw')==3
                and rx.score(first)==[0,0] and rx.roster(first)==expected
                and first.get('round_counter_raw')==first.get('session_round_counter_raw')==0)
        converted=[dict(e,snapshot=e['snapshot'].get('game',{})) for e in events]
        certified=rx.round_transition_gaps(converted)
        supplied={g['sequence']:g for g in match.get('round_transition_read_gaps',[])}
        require(all(certified.get(k)==v for k,v in supplied.items()))
        current_ids=set(expected);signatures={r[0]:r for r in initial_signature}
        tokens={r[3]:r[0] for r in initial_signature};pending={};transitions=[]
        known_handles={};departed_ids=set();score_edges=[];terminal=[]
        previous=None;previous_time=None;last_winner=None
        allowed={1:{1,2},2:{2,3},3:{3,5},5:{5,6,7},6:{6,7,9},7:{7,1,2,9},9:{9}}
        for event in events[start-1:last]:
            sequence=event['sequence'];elapsed=event['elapsed_seconds'];outer=event['snapshot'];g=outer.get('game',{})
            require(type(elapsed) in (int,float) and math.isfinite(elapsed))
            if previous_time is not None:
                limit = 6.25 if sequence - 1 in certified_intervals else 6
                require(0 < elapsed - previous_time <= limit)
            previous_time=elapsed
            if g.get('status')!='observed':
                require(sequence in supplied)
                subset={uid:expected[uid] for uid in current_ids}
                require(ar.gap_connections_match(events,supplied[sequence],subset))
                require(ar.connection_signature(outer,subset)==sorted(signatures[uid] for uid in current_ids))
                continue
            require(outer.get('network_state')==7 and g.get('manager_state_raw')==7 and rx.key(g)==game_key)
            current=rx.roster(g);ids=set(current)
            require(ids<=set(expected) and all(current[uid]==expected[uid] for uid in ids))
            require(ar.roster_matches(outer.get('players'),current,'team_raw'))
            sig=ar.connection_signature(outer,current);require(sig is not None)
            phase=g.get('phase_raw');values=rx.score(g);rounds=g.get('round_counter_raw')
            require(type(phase) is int and phase in allowed and type(rounds) is int and 0<=rounds<=11
                    and g.get('session_round_counter_raw')==rounds and max(values)<=6)
            # An empty running match is not an automatic forfeit. Every score
            # edge through six must already have been witnessed with participants.
            require(ids or previous is not None and max(previous[1])==6)
            if previous is not None:
                old_phase,old_values=previous
                bridge=(old_phase==5 and phase==9 and last_winner in (0,1)
                        and values==old_values and values[last_winner]==6
                        and values[1-last_winner]<6 and g.get('winner_team_raw')==last_winner)
                require(phase in allowed[old_phase] or bridge)
                if values!=old_values:
                    delta=[values[i]-old_values[i] for i in (0,1)]
                    require(old_phase==3 and phase==5 and delta in ([1,0],[0,1]) and max(old_values)<6)
                    last_winner=delta.index(1)
                    score_edges.append({'sequence':sequence,'score':list(values),'winner_team_raw':last_winner})
            if phase in (1,2,3):require(rounds==sum(values) and g.get('winner_team_raw')==255 and max(values)<6)
            elif phase==5:require(rounds+1==sum(values) and g.get('winner_team_raw')==last_winner)
            else:require(rounds==sum(values) and g.get('winner_team_raw')==last_winner)
            removed,added=current_ids-ids,ids-current_ids
            for uid in sorted(removed):
                require(uid not in pending)
                change={'kind':'departure','player_id_hex':uid,'team':expected[uid],'sequence':sequence,
                        'elapsed_seconds':elapsed,'phase':phase,'round':rounds,'score':list(values),
                        'connection':list(signatures[uid])}
                transitions.append(change);pending[uid]=change;departed_ids.add(uid)
            for uid in sorted(added):
                require(uid in pending)
                row=next(r for r in sig if r[0]==uid)
                require(row[3] not in tokens)
                transitions.append({'kind':'rejoin','player_id_hex':uid,'team':expected[uid],
                    'sequence':sequence,'elapsed_seconds':elapsed,'phase':phase,'round':rounds,'score':list(values),
                    'connection':list(row),'departure_sequence':pending.pop(uid)['sequence']})
            for row in sig:
                uid=row[0]
                if uid not in added:require(signatures[uid]==row)
                require(tokens.setdefault(row[3],uid)==uid);signatures[uid]=row
            current_ids=ids
            board=g.get('scoreboard',{})
            require(board.get('schema')=='shadowrun.rs1.scoreboard.v1'
                    and type(board.get('native_producer_enabled')) is bool
                    and board.get('duplicate_native_player_ids')==[])
            # Missing/recreated statistics disable performance Elo, but every
            # observed entity must still belong to an originally assigned human.
            active,retired,excluded=board.get('players'),board.get('retained_players',[]),board.get('excluded')
            require(isinstance(active,list) and isinstance(retired,list) and isinstance(excluded,list))
            for row in active+retired:
                uid=row.get('player_id_hex');handle=row.get('entity_handle_hex')
                require(uid in expected and row.get('native_type')=='humanPlayer' and row.get('bot') is False
                        and type(row.get('team_index')) is int and row['team_index']==expected[uid]
                        and type(row.get('team_id_raw')) is int and row['team_id_raw']==expected[uid]
                        and isinstance(handle,str) and re.fullmatch('[0-9a-f]{8}',handle)
                        and int(handle,16) not in (0,0xffffffff))
                require(known_handles.setdefault(handle,uid)==uid)
            for row in excluded:
                uid=known_handles.get(row.get('entity_handle_hex'))
                require(uid in expected and row.get('native_type')=='humanPlayer'
                        and row.get('reason')=='native_21a_flag'
                        and type(row.get('team_index')) is int and row['team_index']==expected[uid])
            if phase==9:
                require(board['native_producer_enabled'] is True and last_winner in (0,1)
                        and values[last_winner]==6 and 0<=values[1-last_winner]<6)
                terminal.append(event)
            previous=(phase,values)
        require(transitions and len(terminal)>=2 and score_edges)
        first_terminal,last_terminal=terminal[0],terminal[-1]
        span=last_terminal['elapsed_seconds']-first_terminal['elapsed_seconds']
        require(span>=5 and last_terminal['sequence']==last==match['selected_stats_sequence'])
        require(match['terminal_score']==previous[1] and match['winner_team_raw']==last_winner
                and match['native_game_id']==game_key[0])
        return {'schema':POLICY,'valid':True,'source_archive_sha256':source_hash,
            'native_game_id':game_key[0],'assigned_roster_sha256':roster_sha256,
            'terminal_score':list(previous[1]),'winner_team_raw':last_winner,
            'ready_sequence':ready_sequence,'play_start_sequence':start,
            'roster_transitions':transitions,'departed_ids':sorted(departed_ids),
            'disconnected_ids':sorted(pending),'final_present_ids':sorted(current_ids),
            'terminal_first_sequence':first_terminal['sequence'],'terminal_last_sequence':last_terminal['sequence'],
            'stable_outcome_seconds':round(span,3),'score_edges':score_edges,
            'reason':'verified_team_result_unverified_performance_statistics'}
    except (KeyError,TypeError,ValueError,IndexError,OverflowError,ArithmeticError):
        return None
