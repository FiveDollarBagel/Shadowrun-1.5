"""RDE6: match-wide reconnects and departures with retained native statistics.

Proofs bind the original eight players to continuous native lifetimes. Final
statistics come only from the last native snapshot; earlier values are never
added, substituted, or used as the result. Connection timing is not a rating rule.
"""
import copy
import hashlib
import math
import re
import retained_results as retained

POLICY = 'shadowrun.rde6.match-rejoin.v1'
MODE = 'match_rejoin_stats_v1'


def stable_row(row):
    """Result-bearing fields, independent of a player leaving the results UI."""
    return {key: row[key] for key in (
        'player_id_hex', 'entity_handle_hex', 'entity_address_hex', 'native_type',
        'bot', 'team_index', 'team_id_raw', 'source_words_u32',
        'native_row_values', 'scoreboard_values')}


def prove(meta, events, match, expected, roster_sha256, source_hash, ready, native_commit, certified_intervals=()):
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
        first_play = events[start-1]; game_key = rx.key(first_play['snapshot']['game'])
        require(first_play['snapshot']['game']['phase_raw'] == 3
                and rx.score(first_play['snapshot']['game']) == [0,0]
                and rx.roster(first_play['snapshot']['game']) == expected)
        ready_sequence = max(ready)
        require(0 < ready_sequence < start)
        ready_event = events[ready_sequence-1]
        require(ar.ready_matches(ready_event['snapshot'], expected))
        require(0 < first_play['elapsed_seconds'] - ready_event['elapsed_seconds'] <= 180)
        initial_connections = ar.connection_signature(ready_event['snapshot'], expected)
        require(initial_connections is not None)
        baseline = None
        for event in events[ready_sequence:start-1]:
            outer = event['snapshot']; game = outer.get('game', {})
            require(ar.connection_signature(outer, expected) == initial_connections)
            require(game.get('status') == 'observed' and game.get('phase_raw') in (0,1,2))
            require(rx.score(game) == [0,0] and game.get('round_counter_raw') == 0
                    and game.get('session_round_counter_raw') == 0 and game.get('winner_team_raw') == 255)
            if (baseline is None and game.get('phase_raw') in (1,2) and rx.key(game) == game_key
                    and len(game.get('scoreboard', {}).get('players', [])) == len(expected)
                    and game['scoreboard'].get('retained_players') == []):
                baseline = event['sequence']
        require(baseline is not None and ready_sequence < baseline < start)
        prefix = events[ready_sequence-1:baseline]
        require(all(0 < b['elapsed_seconds']-a['elapsed_seconds'] <= 6 for a,b in zip(prefix,prefix[1:])))
        require(all(ar.connection_signature(e['snapshot'], expected) == initial_connections for e in prefix))
        gaps = {g['sequence']: g for g in match.get('round_transition_read_gaps', [])}
        lifetimes = {}; handles = {}; addresses = {}; cumulative = {}; provenance = {}
        connected = set(expected); signatures = {r[0]: r for r in initial_connections}
        tokens = {r[3]: r[0] for r in initial_connections}
        require(len(tokens) == len(expected))
        pending = {}; reconnects = []; departures = []; departed_ids = set()
        retired_before = {}; last_present = {}; first_departure_round = {}
        first_score_sequence = None; terminal = []; observed_count = 0
        previous = None; previous_time = None; last_winner = None
        allowed = {1:{1,2},2:{2,3},3:{3,5},5:{5,6,7},6:{6,7,9},7:{7,1,2,8,9},8:{2},9:{9}}
        for offset,event in enumerate(events[baseline-1:last]):
            sequence = event['sequence']; elapsed = event['elapsed_seconds']
            require(type(sequence) is int and sequence == baseline + offset)
            require(type(elapsed) in (int,float) and math.isfinite(elapsed))
            if previous_time is not None:
                limit = 6.25 if sequence - 1 in certified_intervals else 6
                require(0 < elapsed - previous_time <= limit)
            previous_time = elapsed
            outer = event['snapshot']; game = outer.get('game', {})
            if game.get('status') != 'observed':
                require(sequence in gaps and first_score_sequence is not None)
                subset = {uid:expected[uid] for uid in connected}
                require(ar.gap_connections_match(events,gaps[sequence],subset))
                require(ar.connection_signature(outer, subset) == sorted(signatures[uid] for uid in connected))
                continue
            observed_count += 1
            require(outer.get('network_state') == 7 and game.get('manager_state_raw') == 7
                    and rx.key(game) == game_key)
            current = rx.roster(game); ids = set(current)
            require(ids <= set(expected) and all(type(team) is int and expected[uid] == team for uid,team in current.items()))
            require(ar.roster_matches(outer.get('players'), current, 'team_raw'))
            current_signature = ar.connection_signature(outer, current)
            require(current_signature is not None)
            removed, added = connected-ids, ids-connected
            phase, values, rounds = game.get('phase_raw'), rx.score(game), game.get('round_counter_raw')
            require(type(phase) is int and phase in allowed and type(rounds) is int and 0<=rounds<=11
                    and game.get('session_round_counter_raw') == rounds and max(values)<=6)
            # A legitimate completed result survives all players leaving. An
            # empty in-progress server must not turn an auto-finish into Elo.
            require(ids or (previous is not None and max(previous[1]) == 6))
            if sequence <= start: require(not removed and not added and ids == set(expected))
            # One intermediate sample can appear between the scored round and the next countdown.
            if phase == 8:
                require(1 < sequence < last and not removed and not added and ids == set(expected))
                before = events[sequence-2]['snapshot']
                after = events[sequence]['snapshot']
                for outer_edge, edge_phase, winner in ((before, 7, last_winner), (after, 2, 255)):
                    edge = outer_edge.get('game', {})
                    require(edge.get('status') == 'observed' and rx.key(edge) == game_key
                            and edge.get('phase_raw') == edge_phase and rx.score(edge) == values
                            and edge.get('round_counter_raw') == rounds
                            and edge.get('session_round_counter_raw') == rounds
                            and edge.get('winner_team_raw') == winner
                            and ar.connection_signature(outer_edge, expected) == current_signature)
                require(last_winner in (0, 1) and max(values) < 6)

            for uid in sorted(removed):
                require(uid not in pending and uid in last_present)
                item = {'player_id_hex':uid,'team':expected[uid],
                        'first_absent_sequence':sequence,'last_present_sequence':last_present[uid],
                        'old_connection':list(signatures[uid]),'first_absent_elapsed':elapsed,
                        'phase':phase,'round':rounds,'score':list(values)}
                departures.append(item); pending[uid] = item
                departed_ids.add(uid); first_departure_round.setdefault(uid,rounds)
            for uid in sorted(added):
                require(uid in pending)
                row = next(r for r in current_signature if r[0] == uid)
                require(row[3] not in tokens)
                item = copy.deepcopy(pending.pop(uid))
                require(elapsed > item['first_absent_elapsed'])
                item.update(rejoined_sequence=sequence,new_connection=list(row),rejoined_elapsed=elapsed,
                            rejoined_phase=phase,rejoined_round=rounds,rejoined_score=list(values))
                reconnects.append(item)
            for row in current_signature:
                uid = row[0]
                if uid not in added: require(signatures[uid] == row)
                require(tokens.setdefault(row[3],uid) == uid)
                signatures[uid] = row; last_present[uid] = sequence
            connected = ids
            board = game.get('scoreboard', {})
            require(board.get('schema') == 'shadowrun.rs1.scoreboard.v1'
                    and board.get('retained_stats_policy') == retained.POLICY)
            active, retired, excluded = board.get('players'), board.get('retained_players'), board.get('excluded')
            require(isinstance(active,list) and isinstance(retired,list) and isinstance(excluded,list)
                    and len(active)+len(retired) == len(expected) and board.get('duplicate_native_player_ids') == [])
            seen = set(); retired_now = {}; all_rows = []
            for is_retired, rows in ((False,active),(True,retired)):
                for row in rows:
                    uid = row.get('player_id_hex')
                    require(row.get('roster_match') == ('matched' if uid in ids else 'absent_from_roster'))
                    # Validate all original native fields using the common strict
                    # row validator. The one copied metadata field only separates
                    # native lifetime/stat checks from asynchronous roster flags.
                    check = dict(row,roster_match='matched')
                    uid,lifetime = retained.checked_row(check,expected,rounds,False)
                    require(uid not in seen); seen.add(uid)
                    handle,address,team = lifetime
                    require(lifetimes.setdefault(uid,lifetime) == lifetime)
                    require(handles.setdefault(handle,uid) == uid and addresses.setdefault(address,uid) == uid)
                    provenance.setdefault(uid,{'player_id_hex':uid,'entity_handle_hex':handle,
                                               'entity_address_hex':address,'team_index':team,
                                               'first_identity_sequence':sequence})
                    stats = row['scoreboard_values']['stats_view']['stat_summary']
                    counts = tuple(stats[k] for k in ('kills','deaths','resurrects'))
                    require(uid not in cumulative or all(a>=b for a,b in zip(counts,cumulative[uid])))
                    cumulative[uid] = counts
                    if uid not in ids: require(uid in pending)
                    if is_retired:
                        require(uid in departed_ids and row.get('reason') == 'native_21a_flag'
                                and type(row.get('native_21a_flag_raw')) is int and row['native_21a_flag_raw'] == 1
                                and type(row.get('retirement_round_raw')) is int
                                and first_departure_round[uid] <= row['retirement_round_raw'] <= rounds)
                        state=(row['native_21a_flag_raw'],row['retirement_round_raw'])
                        if uid in retired_before: require(state == retired_before[uid])
                        else: require(uid in pending or uid in removed)
                        retired_now[uid] = state
                    all_rows.append(row)
            require(seen == set(expected))
            require(board.get('roster_ids_without_matching_stats') == sorted(ids & set(retired_now)))
            metadata = [{'entity_handle_hex':r['entity_handle_hex'],'reason':'native_21a_flag',
                         'native_type':'humanPlayer','team_index':r['team_index']} for r in retired]
            require(retained.canonical(sorted(excluded,key=lambda r:r['entity_handle_hex'])) ==
                    retained.canonical(sorted(metadata,key=lambda r:r['entity_handle_hex'])))
            retired_before = retired_now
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
                    if first_score_sequence is None: first_score_sequence=sequence
            if phase in (1,2,3): require(rounds==sum(values) and game.get('winner_team_raw')==255 and max(values)<6)
            elif phase==5: require(rounds+1==sum(values) and game.get('winner_team_raw')==last_winner)
            else: require(rounds==sum(values) and game.get('winner_team_raw')==last_winner)
            if phase==9:
                require(board.get('native_producer_enabled') is True)
                require(last_winner in (0,1) and values[last_winner]==6 and 0<=values[1-last_winner]<6)
                rows=sorted(all_rows,key=lambda r:r['player_id_hex'])
                terminal.append((event,rows,retained.canonical([stable_row(r) for r in rows])))
            previous=(phase,values)
        require(departures and first_score_sequence is not None and len(terminal)>=2 and len(lifetimes)== len(expected))
        selected,rows,signature=terminal[-1]; stable=[terminal[-1]]
        for item in reversed(terminal[:-1]):
            if item[2]!=signature:break
            stable.append(item)
        span=selected['elapsed_seconds']-stable[-1][0]['elapsed_seconds']
        require(len(stable)>=2 and span>=5 and selected['sequence']==match['selected_stats_sequence'])
        require(rx.score(selected['snapshot']['game'])==match['terminal_score']
                and last_winner==match['winner_team_raw'] and game_key[0]==match['native_game_id'])
        retired_ids={r['player_id_hex'] for r in selected['snapshot']['game']['scoreboard']['retained_players']}
        for row in rows:
            provenance[row['player_id_hex']].update(source_kind='retained_final' if row['player_id_hex'] in retired_ids else 'active_final',
                selected_sequence=selected['sequence'],row_sha256=hashlib.sha256(retained.canonical(row).encode()).hexdigest())
        return {'schema':POLICY,'valid':True,'capture_policy':retained.POLICY,'source_archive_sha256':source_hash,
                'native_game_id':game_key[0],'assigned_roster_sha256':roster_sha256,
                'terminal_score':list(match['terminal_score']),'winner_team_raw':last_winner,
                'ready_sequence':ready_sequence,'baseline_sequence':baseline,'play_start_sequence':start,
                'first_score_sequence':first_score_sequence,'observed_sample_count':observed_count,
                'departures':departures,'reconnections':reconnects,
                'rejoined_ids':sorted({r['player_id_hex'] for r in reconnects}),
                'final_present_ids':sorted(connected),'disconnected_ids':sorted(pending),
                'selected_stats_sequence':selected['sequence'],'stable_first_sequence':stable[-1][0]['sequence'],
                'stable_last_sequence':selected['sequence'],'stable_seconds':round(span,3),
                'players':copy.deepcopy(rows),'provenance':[provenance[uid] for uid in sorted(expected)]}
    except (KeyError,TypeError,ValueError,IndexError,OverflowError,ArithmeticError,retained.scoreboard.InvalidSample):
        return None
