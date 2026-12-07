"""RDE3 terminal native statistics for assigned players who disconnected.

A row is selected only from the final native snapshot. Earlier rows bind its
identity/lifetime; their cumulative counters are never added or substituted.
Legacy captures without both capability markers retain their previous policy.
"""
import copy
import hashlib
import json
import math
import re

import scoreboard

POLICY = 'shadowrun.rde3.retained-stats.v1'
MODE = 'retained_stats_disconnect_v1'


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


def require(ok):
    if not ok:
        raise ValueError('Incomplete retained native statistics proof')


def hexword(value, *, address=False):
    require(isinstance(value, str) and re.fullmatch('[0-9a-f]{8}', value) is not None)
    number = int(value, 16)
    require(number not in (0, 0xffffffff))
    if address:
        require(number % 4 == 0)
    return value


def checked_row(row, expected, rounds, retained):
    require(isinstance(row, dict))
    uid = row.get('player_id_hex')
    require(isinstance(uid, str) and uid in expected)
    require(row.get('native_type') == 'humanPlayer' and row.get('bot') is False)
    require(type(row.get('team_index')) is int and row['team_index'] == expected[uid])
    require(type(row.get('team_id_raw')) is int and row['team_id_raw'] == expected[uid])
    handle = hexword(row.get('entity_handle_hex'))
    address = hexword(row.get('entity_address_hex'), address=True)
    require(row.get('roster_match') == ('absent_from_roster' if retained else 'matched'))
    if retained:
        require(row.get('reason') == 'native_21a_flag')
        require(type(row.get('native_21a_flag_raw')) is int and row['native_21a_flag_raw'] == 1)
        require(type(row.get('retirement_round_raw')) is int and 0 <= row['retirement_round_raw'] <= 0xffffffff)
    raw = row.get('source_words_u32')
    require(isinstance(raw, dict) and set(raw) == {f'{offset:03x}' for offset in scoreboard.RAW_OFFSETS})
    require(all(type(value) is int and 0 <= value <= 0xffffffff for value in raw.values()))
    native = scoreboard.row_values(raw)
    native_json = {f'{offset:03x}': value for offset, value in sorted(native.items())}
    derived = scoreboard.tabs(native, rounds)
    require(canonical(row.get('native_row_values')) == canonical(native_json))
    require(canonical(row.get('scoreboard_values')) == canonical(derived))
    summary = derived['stats_view']['stat_summary']
    require(all(type(summary[key]) is int and summary[key] >= 0 for key in ('kills', 'deaths', 'resurrects')))
    return uid, (handle, address, expected[uid])


def prove(meta, events, match, expected, roster_sha256, disconnect_proof, source_hash):
    """Return an opt-in, complete terminal proof, or retain outcome-only policy.

    Caller separately establishes the unchanged readiness/process/outcome guards.
    The existing disconnect proof forbids rejoining, substitutions, changed peer
    connections, unknown exclusions, missing score edges, and reused game IDs.
    """
    if meta.get('retained_stats_policy') != POLICY:
        return None
    try:
        require(isinstance(source_hash, str) and re.fullmatch('[0-9a-f]{64}', source_hash) is not None)
        require(isinstance(disconnect_proof, dict) and disconnect_proof.get('valid') is True)
        require(disconnect_proof.get('schema') == 'shadowrun.rd3.disconnect-outcome.v1')
        require(disconnect_proof.get('assigned_roster_sha256') == roster_sha256)
        require(disconnect_proof.get('native_game_id') == match.get('native_game_id'))
        require(disconnect_proof.get('terminal_score') == match.get('terminal_score'))
        require(disconnect_proof.get('winner_team_raw') == match.get('winner_team_raw'))
        require(len(expected) in (4,8,10,12,14,16) and sorted(expected.values()) == [0]*(len(expected)//2) + [1]*(len(expected)//2))
        start, last = match.get('play_start_sequence'), match.get('last_sequence')
        require(type(start) is int and type(last) is int and 1 <= start < last <= len(events))
        segment = events[start - 1:last]
        require(all(type(e.get('sequence')) is int and e['sequence'] == start + i for i, e in enumerate(segment)))
        lifetimes, handles, addresses = {}, {}, {}
        first_seen, last_present, first_absent = {}, {}, {}
        last_active_round, retirement_state, cumulative = {}, {}, {}
        absent = set()
        terminal = []
        previous_time = None
        for event in segment:
            elapsed = event.get('elapsed_seconds')
            require(type(elapsed) in (int, float) and math.isfinite(elapsed))
            if previous_time is not None:
                require(0 < elapsed - previous_time <= 6)
            previous_time = elapsed
            outer = event['snapshot']
            game = outer['game']
            require(outer.get('network_state') == 7 and game.get('status') == 'observed'
                    and game.get('manager_state_raw') == 7
                    and game.get('native_game_id_bytes_hex') == match['native_game_id'])
            board = game['scoreboard']
            require(board.get('retained_stats_policy') == POLICY)
            active, retired, excluded = board.get('players'), board.get('retained_players'), board.get('excluded')
            require(isinstance(active, list) and isinstance(retired, list) and isinstance(excluded, list))
            require(len(active) + len(retired) == len(expected))
            require(board.get('duplicate_native_player_ids') == [] and board.get('roster_ids_without_matching_stats') == [])
            rounds = game.get('round_counter_raw')
            require(type(rounds) is int and 0 <= rounds <= 11)
            seen, current_absent, all_rows = set(), set(), []
            for retained, rows in ((False, active), (True, retired)):
                for row in rows:
                    uid, lifetime = checked_row(row, expected, rounds, retained)
                    require(uid not in seen)
                    seen.add(uid)
                    handle, address, team = lifetime
                    if uid not in lifetimes:
                        require(not retained)
                        lifetimes[uid] = lifetime
                        first_seen[uid] = event['sequence']
                    require(lifetimes[uid] == lifetime)
                    require(handles.setdefault(handle, uid) == uid and addresses.setdefault(address, uid) == uid)
                    # These native counters are cumulative for this verified
                    # game/player lifetime. A decrease means reset/invalid
                    # retention; bonus totals intentionally may decrease.
                    stats = row['scoreboard_values']['stats_view']['stat_summary']
                    counts = (stats['kills'], stats['deaths'], stats['resurrects'])
                    require(uid not in cumulative or all(new >= old for new, old in zip(counts, cumulative[uid])))
                    cumulative[uid] = counts
                    if retained:
                        current_absent.add(uid)
                        if uid not in first_absent:
                            require(uid in last_present)
                            first_absent[uid] = event['sequence']
                            # Native retirement writes the current game round.
                            # The sampler can straddle that edge, hence an
                            # inclusive bracket rather than assumed equality.
                            require(last_active_round[uid] <= row['retirement_round_raw'] <= rounds)
                            retirement_state[uid] = (row['native_21a_flag_raw'], row['retirement_round_raw'])
                        require(retirement_state[uid] == (row['native_21a_flag_raw'], row['retirement_round_raw']))
                    else:
                        require(uid not in absent)
                        last_present[uid] = event['sequence']
                        last_active_round[uid] = rounds
                    all_rows.append(row)
            require(seen == set(expected) and absent <= current_absent)
            active_ids = set(expected) - current_absent
            for roster in (outer.get('players'), game.get('players')):
                require(isinstance(roster, list) and len(roster) == len(active_ids))
                require({p.get('player_id_hex'): p.get('team_raw') for p in roster} == {uid: expected[uid] for uid in active_ids})
            metadata = [{'entity_handle_hex': row['entity_handle_hex'], 'reason': 'native_21a_flag',
                         'native_type': 'humanPlayer', 'team_index': row['team_index']} for row in retired]
            require(canonical(sorted(excluded, key=lambda row: row['entity_handle_hex'])) ==
                    canonical(sorted(metadata, key=lambda row: row['entity_handle_hex'])))
            absent = current_absent
            ordered = sorted(all_rows, key=lambda row: row['player_id_hex'])
            if game.get('phase_raw') == 9:
                require(board.get('native_producer_enabled') is True)
                terminal.append((event, ordered, canonical(ordered)))
        require(absent and absent == set(disconnect_proof['disconnected_ids']))
        require(set(expected) - absent == set(disconnect_proof['final_present_ids']))
        for row in disconnect_proof['departures']:
            uid = row['player_id_hex']
            require(row['last_present_sequence'] == last_present[uid]
                    and row['first_absent_sequence'] == first_absent[uid]
                    and row['entity_handle_hex'] == lifetimes[uid][0]
                    and row['team'] == expected[uid])
        require(len(terminal) >= 2)
        selected, players, signature = terminal[-1]
        require(selected['sequence'] == match.get('selected_stats_sequence') == disconnect_proof['terminal_last_sequence'])
        stable = [terminal[-1]]
        for item in reversed(terminal[:-1]):
            if item[2] != signature:
                break
            stable.append(item)
        raw_span = stable[0][0]['elapsed_seconds'] - stable[-1][0]['elapsed_seconds']
        require(len(stable) >= 2 and raw_span >= 5)
        span = round(raw_span, 3)
        provenance = []
        for row in players:
            uid = row['player_id_hex']
            item = {'player_id_hex': uid, 'source_kind': 'excluded_final' if uid in absent else 'active_final',
                    'entity_handle_hex': lifetimes[uid][0], 'entity_address_hex': lifetimes[uid][1],
                    'team_index': expected[uid], 'first_identity_sequence': first_seen[uid],
                    'row_sha256': hashlib.sha256(canonical(row).encode()).hexdigest(),
                    'last_present_sequence': last_present[uid], 'selected_sequence': selected['sequence']}
            if uid in absent:
                item['first_absent_sequence'] = first_absent[uid]
            provenance.append(item)
        return {'schema': POLICY, 'capture_policy': POLICY, 'source_archive_sha256': source_hash,
                'valid': True, 'native_game_id': match['native_game_id'],
                'assigned_roster_sha256': roster_sha256, 'terminal_score': list(match['terminal_score']),
                'winner_team_raw': match['winner_team_raw'], 'selected_stats_sequence': selected['sequence'],
                'stable_first_sequence': stable[-1][0]['sequence'], 'stable_last_sequence': selected['sequence'],
                'stable_seconds': span, 'players': copy.deepcopy(players), 'provenance': provenance}
    except (KeyError, TypeError, ValueError, IndexError, OverflowError, ArithmeticError, scoreboard.InvalidSample):
        return None
