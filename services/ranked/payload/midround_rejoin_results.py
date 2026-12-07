"""RDE5: bounded mid-round reconnects with continuous native player statistics.

This proof never edits captured observations, substitutes cached statistics, or
authenticates a client submission. The normal receiver binds process, assignment,
ready gate and archive. Only the exact final native rows become performance inputs.
"""
import copy
import hashlib
import math
import re

import retained_results as retained

POLICY = 'shadowrun.rde5.midround-rejoin.v1'
MODE = 'midround_rejoin_stats_v1'
GRACE_SECONDS = 30
MAX_ABSENT = 2


def prove(meta, events, match, expected, roster_sha256, source_hash, ready, native_commit):
    import assigned_results as ar
    rx = ar.rx
    require = retained.require
    if meta.get('retained_stats_policy') != retained.POLICY or not native_commit or not ready:
        return None
    try:
        require(len(expected) in (4,8,10,12,14,16) and sorted(expected.values()) == [0]*(len(expected)//2) + [1]*(len(expected)//2))
        require(isinstance(source_hash, str) and re.fullmatch('[0-9a-f]{64}', source_hash))
        start, last = match['play_start_sequence'], match['last_sequence']
        require(type(start) is int and type(last) is int and 1 < start < last <= len(events))
        first_play = events[start-1]
        game_key = rx.key(first_play['snapshot']['game'])
        ready_sequence = max(ready)
        require(0 < ready_sequence < start)
        ready_event = events[ready_sequence-1]
        require(ar.ready_matches(ready_event['snapshot'], expected))
        require(first_play['elapsed_seconds'] - ready_event['elapsed_seconds'] <= 30)
        initial_connections = ar.connection_signature(ready_event['snapshot'], expected)
        require(initial_connections is not None)

        # Establish all eight native lifetimes before the first departure.
        baseline = None
        for event in events[ready_sequence:start-1]:
            outer = event['snapshot']; game = outer.get('game', {})
            if ar.connection_signature(outer, expected) != initial_connections:
                break
            require(game.get('status') == 'observed' and game.get('phase_raw') in (0,1,2))
            require(rx.score(game) == [0,0] and game.get('round_counter_raw') == 0
                    and game.get('session_round_counter_raw') == 0 and game.get('winner_team_raw') == 255)
            if (baseline is None and game.get('phase_raw') in (1,2) and rx.key(game) == game_key
                    and len(game.get('scoreboard', {}).get('players', [])) == len(expected)
                    and game['scoreboard'].get('retained_players') == []):
                baseline = event['sequence']
        require(baseline is not None and ready_sequence < baseline < start)
        # Check the complete gate-to-start interval, including preparation.
        prefix = events[ready_sequence-1:baseline]
        require(all(0 < b['elapsed_seconds']-a['elapsed_seconds'] <= 6 for a,b in zip(prefix,prefix[1:])))
        require(all(ar.connection_signature(e['snapshot'], expected) == initial_connections for e in prefix))

        gaps = {g['sequence']: g for g in match.get('round_transition_read_gaps', [])}
        require(all(ar.gap_connections_match(events, g, expected) for g in gaps.values()))
        lifetimes = {}; handles = {}; addresses = {}; cumulative = {}; provenance = {}
        connected = set(expected); signatures = {r[0]: r for r in initial_connections}
        tokens = {r[3]: r[0] for r in initial_connections}
        require(len(tokens) == len(expected))
        pending = {}; reconnects = []; departed_ids = set(); retained_before = set(); retirement_rounds = {}
        first_score_sequence = None; last_rejoin_sequence = None; terminal = []
        previous = None; previous_time = None; last_winner = None
        allowed = {1:{1,2},2:{2,3},3:{3,5},5:{5,6,7},6:{6,7,9},7:{7,1,2,9},9:{9}}
        for event in events[baseline-1:last]:
            sequence = event['sequence']; elapsed = event['elapsed_seconds']
            require(type(elapsed) in (int,float) and math.isfinite(elapsed))
            if previous_time is not None: require(0 < elapsed-previous_time <= 6)
            previous_time = elapsed
            outer = event['snapshot']; game = outer.get('game', {})
            if game.get('status') != 'observed':
                require(sequence in gaps and first_score_sequence is not None and not pending)
                require(ar.connection_signature(outer, expected) == sorted(signatures.values()))
                continue
            require(outer.get('network_state') == 7 and game.get('manager_state_raw') == 7
                    and rx.key(game) == game_key)
            current = rx.roster(game); ids = set(current)
            require(ids <= set(expected) and len(expected)-len(ids) <= MAX_ABSENT
                    and all(type(team) is int and expected[uid] == team for uid,team in current.items()))
            require(ar.roster_matches(outer.get('players'), current, 'team_raw'))
            current_signature = ar.connection_signature(outer, current)
            require(current_signature is not None)
            removed, added = connected-ids, ids-connected
            phase, values, rounds = game.get('phase_raw'), rx.score(game), game.get('round_counter_raw')
            if removed or added:
                require(first_score_sequence is not None and phase == 3 and max(values) < 6
                        and type(rounds) is int and rounds == sum(values))
                for uid in sorted(removed):
                    pending[uid] = {'player_id_hex':uid,'team':expected[uid],
                                    'first_absent_sequence':sequence,'old_connection':list(signatures[uid]),
                                    'first_absent_elapsed':elapsed,'round':rounds,'score':list(values)}
                    retirement_rounds[uid] = rounds
                    departed_ids.add(uid)
                for uid in sorted(added):
                    require(uid in pending)
                    row = next(r for r in current_signature if r[0] == uid)
                    require(row[3] not in tokens)
                    item = pending.pop(uid)
                    require(0 < elapsed-item['first_absent_elapsed'] <= GRACE_SECONDS
                            and rounds == item['round'] and values == item['score'])
                    item.update(rejoined_sequence=sequence,new_connection=list(row),rejoined_elapsed=elapsed)
                    reconnects.append(item); last_rejoin_sequence = sequence
            for item in pending.values():
                require(phase == 3 and rounds == item['round'] and values == item['score']
                        and 0 <= elapsed-item['first_absent_elapsed'] <= GRACE_SECONDS)
            for row in current_signature:
                uid = row[0]
                if uid not in added: require(signatures[uid] == row)
                require(tokens.setdefault(row[3],uid) == uid)
                signatures[uid] = row
            connected = ids

            board = game.get('scoreboard', {})
            require(board.get('schema') == 'shadowrun.rs1.scoreboard.v1'
                    and board.get('retained_stats_policy') == retained.POLICY)
            active, retired, excluded = board.get('players'), board.get('retained_players'), board.get('excluded')
            require(isinstance(active,list) and isinstance(retired,list) and isinstance(excluded,list)
                    and len(active)+len(retired) == len(expected)
                    and board.get('duplicate_native_player_ids') == [])
            seen = set(); retired_now = set(); all_rows = []
            for is_retired, rows in ((False,active),(True,retired)):
                for row in rows:
                    # The native retired bit can lag an observed reconnect.
                    # Validate the original row under its actual roster state;
                    # below, independently require the known retirement flags.
                    uid = row.get('player_id_hex')
                    require(row.get('roster_match') == ('matched' if uid in ids else 'absent_from_roster'))
                    uid, lifetime = retained.checked_row(row, expected, rounds, is_retired and uid not in ids)
                    require(uid not in seen); seen.add(uid)
                    handle,address,team = lifetime
                    require(lifetimes.setdefault(uid,lifetime) == lifetime)
                    require(handles.setdefault(handle,uid) == uid and addresses.setdefault(address,uid) == uid)
                    provenance.setdefault(uid, {'player_id_hex':uid,'entity_handle_hex':handle,
                                               'entity_address_hex':address,'team_index':team,
                                               'first_identity_sequence':sequence})
                    stats = row['scoreboard_values']['stats_view']['stat_summary']
                    counts = tuple(stats[k] for k in ('kills','deaths','resurrects'))
                    require(uid not in cumulative or all(a>=b for a,b in zip(counts,cumulative[uid])))
                    cumulative[uid] = counts
                    if is_retired:
                        retired_now.add(uid)
                        require(uid in departed_ids and row.get('reason') == 'native_21a_flag'
                                and type(row.get('native_21a_flag_raw')) is int and row['native_21a_flag_raw'] == 1
                                and type(row.get('retirement_round_raw')) is int and row['retirement_round_raw'] == retirement_rounds[uid])
                        if uid not in retained_before: require(uid in removed or uid in pending)
                    else:
                        require(uid in ids)
                    all_rows.append(row)
            require(seen == set(expected))
            require(set(expected)-ids <= retired_now)
            require(board.get('roster_ids_without_matching_stats') == sorted(ids & retired_now))
            metadata = [{'entity_handle_hex':r['entity_handle_hex'],'reason':'native_21a_flag',
                         'native_type':'humanPlayer','team_index':r['team_index']} for r in retired]
            require(retained.canonical(sorted(excluded,key=lambda r:r['entity_handle_hex'])) ==
                    retained.canonical(sorted(metadata,key=lambda r:r['entity_handle_hex'])))
            retained_before = retired_now

            require(type(phase) is int and phase in allowed and type(rounds) is int and 0<=rounds<=11
                    and game.get('session_round_counter_raw') == rounds and max(values)<=6)
            if previous is not None:
                old_phase,old_values = previous
                bridge = (old_phase==5 and phase==9 and last_winner in (0,1) and values==old_values
                          and values[last_winner]==6 and values[1-last_winner]<6
                          and game.get('winner_team_raw')==last_winner)
                require(phase in allowed[old_phase] or bridge)
                if values != old_values:
                    delta = [values[i]-old_values[i] for i in (0,1)]
                    require(old_phase==3 and phase==5 and delta in ([1,0],[0,1]) and max(old_values)<6)
                    last_winner=delta.index(1)
                    if first_score_sequence is None:
                        require(not pending and ids==set(expected))
                        first_score_sequence=sequence
            if phase in (1,2,3): require(rounds==sum(values) and game.get('winner_team_raw')==255 and max(values)<6)
            elif phase==5: require(rounds+1==sum(values) and game.get('winner_team_raw')==last_winner)
            else: require(rounds==sum(values) and game.get('winner_team_raw')==last_winner)
            if phase != 3: require(ids==set(expected) and not pending)
            if phase==9:
                require(ids==set(expected) and not retired and board.get('native_producer_enabled') is True)
                require(last_winner in (0,1) and values[last_winner]==6 and 0<=values[1-last_winner]<6)
                rows=sorted(all_rows,key=lambda r:r['player_id_hex'])
                terminal.append((event,rows,retained.canonical(rows)))
            previous=(phase,values)
        require(reconnects and not pending and first_score_sequence is not None and len(terminal)>=2)
        require(first_score_sequence < last_rejoin_sequence < terminal[0][0]['sequence'] and len(lifetimes)== len(expected))
        selected,rows,signature=terminal[-1]; stable=[terminal[-1]]
        for item in reversed(terminal[:-1]):
            if item[2]!=signature:break
            stable.append(item)
        span=selected['elapsed_seconds']-stable[-1][0]['elapsed_seconds']
        require(len(stable)>=2 and span>=5 and selected['sequence']==match['selected_stats_sequence'])
        require(rx.score(selected['snapshot']['game'])==match['terminal_score']
                and last_winner==match['winner_team_raw'] and game_key[0]==match['native_game_id'])
        for row in rows:
            provenance[row['player_id_hex']].update(source_kind='active_final',selected_sequence=selected['sequence'],
                row_sha256=hashlib.sha256(retained.canonical(row).encode()).hexdigest())
        return {'schema':POLICY,'valid':True,'capture_policy':retained.POLICY,'source_archive_sha256':source_hash,
                'native_game_id':game_key[0],'assigned_roster_sha256':roster_sha256,
                'terminal_score':list(match['terminal_score']),'winner_team_raw':last_winner,
                'ready_sequence':ready_sequence,'baseline_sequence':baseline,'play_start_sequence':start,
                'first_score_sequence':first_score_sequence,'last_rejoin_sequence':last_rejoin_sequence,
                'reconnect_grace_seconds':GRACE_SECONDS,'max_simultaneously_absent':MAX_ABSENT,
                'reconnections':reconnects,'rejoined_ids':sorted(departed_ids),
                'selected_stats_sequence':selected['sequence'],'stable_first_sequence':stable[-1][0]['sequence'],
                'stable_last_sequence':selected['sequence'],'stable_seconds':round(span,3),
                'players':copy.deepcopy(rows),'provenance':[provenance[uid] for uid in sorted(expected)]}
    except (KeyError,TypeError,ValueError,IndexError,OverflowError,ArithmeticError,retained.scoreboard.InvalidSample):
        return None
