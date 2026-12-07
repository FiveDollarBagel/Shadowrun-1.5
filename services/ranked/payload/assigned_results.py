"""RG5 diagnostic linkage of the RG4 lobby stream to RX1 final scoreboard data.

No new game reads, memory writes, network calls, result submissions or ratings.
Local evidence linkage does not authenticate an uploaded report for ranked use.
"""
import json
import math
from collections import Counter
from pathlib import Path
import re
import tarfile
import export_results as rx
import instance_results as identity
import match_assignment as ma

MAX_BYTES = 64 * 1024 * 1024
MAX_EVENTS = 8000
ALLOWED_DIAGNOSTIC_FLAGS = {
    'ranked_instance_and_expected_roster_not_bound',
    'source_not_authenticated_ranked_submission',
    'bounded_scoreboard_gap_between_rounds',
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def convert(meta, events):
    require(meta.get('version') in ('RG4', 'RG5', 'RG6', 'RG6a') and meta.get('rank_updates') is False,
            'Unsupported lobby capture')
    require(type(meta.get('events')) is int and meta['events'] == len(events), 'Lobby event count mismatch')
    require(len(events) <= MAX_EVENTS, 'Lobby event limit')
    converted = []
    previous = None
    for e in events:
        require(isinstance(e.get('snapshot'), dict), 'Malformed lobby snapshot')
        game = e['snapshot'].get('game', {'status': 'unavailable', 'reason': 'no_game_snapshot'})
        require(isinstance(game, dict), 'Malformed game snapshot')
        converted.append({**{k: e.get(k) for k in ('sequence', 'utc', 'elapsed_seconds')},
                          'kind': 'heartbeat' if game == previous else 'observation', 'snapshot': game})
        previous = game
    rejected = meta.get('rejected', {})
    require(isinstance(rejected, dict) and all(type(v) is int and v >= 0 for v in rejected.values()),
            'Invalid rejected sample counts')
    md = {k: meta[k] for k in ('run_id', 'pid', 'process_start_ticks', 'boot_id', 'sha256',
                              'started_utc', 'finished_utc', 'stop_reason', 'error') if k in meta}
    md.update(schema='shadowrun.rs1.observation.v1', version='RS1', collector='RG6a',
              platform='linux-wine', capture_scope='controller_assigned_test_process',
              authoritative_results=False, rank_updates=False, events=len(events),
              service=meta.get('unit'), rejected_samples=sum(rejected.values()), rejected_reasons=rejected)
    if 'rejected_events' in meta:md['rejected_events']=meta['rejected_events']
    ranked_mode=ma.checked(meta['assignment'])['roster']['mode']
    if ranked_mode in ('ranked_2v2','ranked_5v5','ranked_6v6','ranked_7v7','ranked_8v8'):md['ranked_format']=ranked_mode.removeprefix('ranked_')
    rx.validate_stream(md, converted)
    return md, converted


def roster_matches(rows, expected, team_key):
    if not isinstance(rows, list) or len(rows) != len(expected):
        return False
    ids = [p.get('player_id_hex') for p in rows if isinstance(p, dict)]
    return (len(ids) == len(rows) and len(set(ids)) == len(ids) and set(ids) == set(expected)
            and all(type(p.get(team_key)) is int and p[team_key] == expected[p['player_id_hex']] for p in rows))


def ready_matches(snapshot, expected):
    if not roster_matches(snapshot.get('players'), expected, 'team_raw'):
        return False
    peers = snapshot.get('peers', [])
    slots = [p.get('slot') for p in peers]
    player_slots = [p.get('peer_slot') for p in snapshot['players']]
    if len(set(slots)) != len(slots) or len(set(player_slots)) != len(player_slots):
        return False
    by_slot = {p['slot']: p for p in peers}
    return all(by_slot.get(s, {}).get('native_ready') is True
               and by_slot.get(s, {}).get('local_raw') == 0 for s in player_slots)


def commit_evidence(log, expected_count, *, witnessed_load=False):
    # RG4's launched flag is latched. Later reason-7 lines repeat STATE,
    # not a new event. Require the observed release -> first commit edge,
    # and reject any later reset rather than counting all latched lines.
    if log.get('truncated') is not False:
        return False
    previous = None
    before_previous = None
    committed = False
    mask = (1 << expected_count) - 1
    fields = ('tick', 'snapshot_valid', 'present_mask', 'ready_mask',
              'assigned_team_mask', 'required_mask', 'reason', 'start_committed')
    def full(v):
        return v['snapshot_valid'] == 1 and all(v[k] == mask for k in
            ('present_mask', 'ready_mask', 'assigned_team_mask', 'required_mask'))
    for line in log.get('lines', []):
        if not line.startswith('RG4 GATE '):
            continue
        pairs = re.findall(r'(\w+)=0x([0-9A-Fa-f]{8})\b', line)
        v = {k: int(value, 16) for k, value in pairs}
        if len(v) != len(pairs) or any(k not in v for k in fields):
            return False
        if v['start_committed'] not in (0, 1):
            return False
        if previous and ((v['tick'] - previous['tick']) & 0xffffffff) >= 0x80000000:
            return False
        if v['start_committed'] == 1:
            if v['reason'] != 7:
                return False
            if not committed:
                if (previous is None or previous['start_committed'] != 0
                        or previous['reason'] != 6 or not full(previous) or not full(v)):
                    return False
                delay = (v['tick'] - previous['tick']) & 0xffffffff
                if delay > 1000:
                    # The barrier can stay released while the game finishes loading.
                    # Two consecutive full releases plus an independently observed
                    # all-ready load distinguish this from an old or interrupted edge.
                    if not witnessed_load or before_previous is None or delay > 5000:
                        return False
                    held = (previous['tick'] - before_previous['tick']) & 0xffffffff
                    evidence = (before_previous, previous, v)
                    if (not 4500 <= held <= 5500 or before_previous['reason'] != 6
                            or before_previous['start_committed'] != 0
                            or not all(full(record) and record.get('remaining_ms') == 0
                                       and record.get('fresh_mask') == mask for record in evidence)
                            or 'unready_events' not in v
                            or any(record.get('unready_events') != v['unready_events'] for record in evidence)):
                        return False
                committed = True
        elif committed:
            return False
        before_previous, previous = previous, v
    return committed


def gap_connections_match(events, gap, expected):
    # Independent outer lobby reads remain available even when the scoreboard
    # handle is stale. Require the same assigned accounts AND peer connections.
    signatures=[]
    for n in (gap['before_sequence'],gap['sequence'],gap['after_sequence']):
        snap=events[n-1]['snapshot']
        if snap.get('network_state')!=7 or not roster_matches(snap.get('players'),expected,'team_raw'):
            return False
        peers=snap.get('peers',[])
        if not isinstance(peers,list) or any(not isinstance(p,dict) for p in peers):return False
        slots=[p.get('slot') for p in peers]
        player_slots=[p.get('peer_slot') for p in snap['players']]
        if len(set(slots))!=len(slots) or len(set(player_slots))!=len(player_slots):return False
        by_slot={p['slot']:p for p in peers};rows=[]
        for p in snap['players']:
            peer=by_slot.get(p['peer_slot'],{})
            token=peer.get('connection_id_hex')
            if (peer.get('local_raw')!=0 or not isinstance(token,str)
                    or not re.fullmatch('[0-9a-f]{16}',token) or int(token,16)==0):return False
            rows.append((p['player_id_hex'],p['team_raw'],p['peer_slot'],token))
        signatures.append(sorted(rows))
    return signatures[0]==signatures[1]==signatures[2]


def connection_signature(snapshot, expected):
    if snapshot.get('network_state')!=7 or not roster_matches(snapshot.get('players'),expected,'team_raw'):
        return None
    peers=snapshot.get('peers',[])
    if not isinstance(peers,list) or any(not isinstance(p,dict) for p in peers):return None
    slots=[p.get('slot') for p in peers]
    if any(type(x) is not int for x in slots) or len(set(slots))!=len(slots):return None
    by_slot={p['slot']:p for p in peers};rows=[]
    for player in snapshot['players']:
        slot=player.get('peer_slot');peer=by_slot.get(slot,{})
        token=peer.get('connection_id_hex')
        if peer.get('local_raw')!=0 or not isinstance(token,str) or not re.fullmatch('[0-9a-f]{16}',token) or int(token,16)==0:return None
        rows.append((player['player_id_hex'],player['team_raw'],slot,token))
    if len({r[2] for r in rows})!=len(rows):return None
    return sorted(rows)


def loading_ready_sequences(events,start,expected):
    # A slow load is allowed only when the sampled roster/peer connections stay
    # continuous through lobby -> loading -> fresh play. No arbitrary old ready.
    if not start:return []
    end=events[start-1];signature=connection_signature(end['snapshot'],expected)
    if signature is None:return []
    ready=[]
    for i,e in enumerate(events[:start-1]):
        snap=e['snapshot']
        if not (end['elapsed_seconds']-e['elapsed_seconds']<=180 and snap.get('countdown_active') is True
                and snap.get('game',{}).get('phase_raw')==0 and ready_matches(snap,expected)):continue
        segment=events[i:start]
        if any(b['elapsed_seconds']-a['elapsed_seconds']>6 for a,b in zip(segment,segment[1:])):continue
        phases=[];valid=True
        for item in segment:
            st=item['snapshot'];g=st.get('game',{});phase=g.get('phase_raw')
            if (connection_signature(st,expected)!=signature or not ready_matches(st,expected)
                    or g.get('status')!='observed' or phase not in (0,1,2,3)):
                valid=False;break
            if phases and phase<phases[-1]:valid=False;break
            phases.append(phase)
        if valid and 2 in phases and phases[-1]==3:ready.append(e['sequence'])
    return ready


def witnessed_ready_load(events, start, expected):
    """Corroborate a delayed native commit with the independently sampled load."""
    ready = loading_ready_sequences(events, start, expected)
    if len(ready) < 2:
        return False
    first, last = events[ready[0]-1], events[ready[-1]-1]
    end = events[start-1]
    if last['elapsed_seconds'] - first['elapsed_seconds'] < 5 or end['elapsed_seconds'] - first['elapsed_seconds'] > 45:
        return False
    match_key = rx.key(end['snapshot']['game'])
    if not re.fullmatch('[0-9a-f]{32}', str(match_key[0])) or int(match_key[0], 16) == 0:
        return False
    bound = False
    for event in events[ready[0]-1:start]:
        game = event['snapshot']['game']
        key = rx.key(game)
        if (key[1:] != match_key[1:] or rx.score(game) != [0, 0]
                or game.get('winner_team_raw') != 255
                or game.get('round_counter_raw') != 0 or game.get('session_round_counter_raw') != 0):
            return False
        if key == match_key:
            bound = True
        elif bound or key[0] != '0' * 32 or game.get('phase_raw') != 0:
            return False
    return bound


def rejected_reads_before_play(meta,events,start,expected):
    # Only bounded double-read races before gameplay can be tolerated here.
    # Missing timestamps, gameplay rejects, disconnects or long gaps stay held.
    rows=meta.get('rejected_events');counts=meta.get('rejected',{})
    if not start or not isinstance(rows,list) or len(rows)>8000 or not rows:return False
    actual=Counter();previous=-1
    for row in rows:
        if not isinstance(row,dict):return False
        n=row.get('after_sequence');t=row.get('elapsed_seconds');reason=row.get('reason')
        if (reason!='snapshot_changed' or type(n) is not int or not 1<=n<start-1
                or type(t) not in (float,int) or not math.isfinite(t) or t<=previous):return False
        previous=t;actual[reason]+=1
        before,after=events[n-1],events[n]
        if not before['elapsed_seconds']<t<after['elapsed_seconds'] or after['elapsed_seconds']-before['elapsed_seconds']>6:return False
        a,b=before['snapshot'],after['snapshot']
        sig=connection_signature(a,expected)
        if sig is None or sig!=connection_signature(b,expected):return False
        for snap in (a,b):
            g=snap.get('game',{})
            if (g.get('status')!='observed' or g.get('phase_raw') not in (0,1,2)
                    or rx.score(g)!=[0,0] or g.get('round_counter_raw')!=0
                    or g.get('session_round_counter_raw')!=0 or g.get('winner_team_raw')!=255):return False
    return dict(actual)=={k:v for k,v in counts.items() if v}


def terminal_signature(game):
    # Raw words preserve all native scoreboard counters. Never sum samples.
    board = game.get('scoreboard', {})
    return rx.canonical([rx.key(game), rx.score(game), game.get('winner_team_raw'),
                         game.get('round_counter_raw'), game.get('session_round_counter_raw'),
                         sorted(board.get('players', []), key=lambda p: p.get('player_id_hex', '')),
                         board.get('native_producer_enabled'), board.get('excluded'),
                         board.get('roster_ids_without_matching_stats')])


def initial_lobby_read(events, n, start, expected, ready_sequences):
    """Prove a bounded read during initial assigned-player lobby assembly.

    This explains a collector race, not an outcome. All-eight readiness,
    native start, complete score progression and terminal stats are still
    validated separately. No gameplay sample is discarded or manufactured.
    """
    if (not ready_sequences or not 1 <= n < min(ready_sequences) - 1
            or not n < start - 1):return False
    before,after=events[n-1],events[n]
    gap = after['elapsed_seconds'] - before['elapsed_seconds']
    if not 0 < gap <= 6.25:return False
    # A later return to the lobby must never count as initial assembly.
    for event in events[:n+1]:
        snap=event['snapshot'];g=snap.get('game',{})
        if (snap.get('countdown_active') is not False or g.get('status')!='observed'
                or g.get('manager_state_raw')!=7 or g.get('phase_raw')!=0
                or g.get('native_game_id_bytes_hex')!='0'*32
                or rx.score(g)!=[0,0] or g.get('round_counter_raw')!=0
                or g.get('session_round_counter_raw')!=0 or g.get('winner_team_raw')!=255):return False
    a,b=before['snapshot'],after['snapshot']
    if rx.key(a['game'])!=rx.key(b['game']):return False
    signatures=[]
    for snap in (a,b):
        players=snap.get('players')
        if not isinstance(players,list) or not players:return False
        ids=[p.get('player_id_hex') for p in players if isinstance(p,dict)]
        if len(ids)!=len(players) or len(set(ids))!=len(ids) or not set(ids)<=set(expected):return False
        subset={pid:expected[pid] for pid in ids}
        if not roster_matches(snap['game'].get('players'),subset,'team_raw'):return False
        sig=connection_signature(snap,subset)
        if sig is None or len({r[3] for r in sig})!=len(sig):return False
        signatures.append({r[0]:r for r in sig})
    if gap > 6:
        # A delayed pre-game lobby poll is harmless only with unchanged bindings
        # for every existing peer. One new assigned peer may join the lobby.
        before_ids, after_ids = signatures
        joined = after_ids.keys() - before_ids.keys()
        return (before_ids == after_ids or
                (len(joined) == 1 and before_ids.keys() <= after_ids.keys()
                 and all(after_ids[uid] == row for uid, row in before_ids.items())
                 and {row[3] for row in before_ids.values()}.isdisjoint(after_ids[uid][3] for uid in joined)))
    common=set(signatures[0]) & set(signatures[1])
    return bool(common) and all(signatures[0][pid]==signatures[1][pid] for pid in common)


def witnessed_round_result(events, n, start, game, values, winner):
    """Walk back through this result screen to the observed one-point score edge."""
    key = rx.key(game)
    for index in range(n - 2, start - 2, -1):
        earlier = events[index]['snapshot'].get('game', {})
        if earlier.get('status') != 'observed' or rx.key(earlier) != key:
            return False
        phase = earlier.get('phase_raw')
        old = rx.score(earlier)
        if phase == 3:
            return (earlier.get('winner_team_raw') == 255
                    and earlier.get('round_counter_raw') == earlier.get('session_round_counter_raw') == sum(old)
                    and max(old) < 6 and old[winner] + 1 == values[winner]
                    and old[1 - winner] == values[1 - winner])
        if (phase != 5 or old != values or earlier.get('winner_team_raw') != winner
                or earlier.get('session_round_counter_raw') != earlier.get('round_counter_raw')
                or earlier.get('round_counter_raw') != sum(values) - 1):
            return False
    return False


def bounded_rejected_reads(meta, events, start, expected, allow_departures=False, ready_sequences=None):
    """Account for timestamped double-read races without trusting their contents.

    Reads must be bracketed by unchanged connections and one verified native
    context. The bounded scheduler tolerance covers assigned lobby assembly,
    an all-ready countdown entering the bound game, a full same-round sample,
    and a witnessed round advance. Other edges keep the six-second limit;
    their outcomes must still pass the independent complete match replay.
    Initial assigned-lobby assembly may change its roster before readiness;
    departures during play cannot be hidden inside a rejected read.
    """
    rows=meta.get('rejected_events');counts=meta.get('rejected',{})
    if not start or not isinstance(rows,list) or not 0<len(rows)<=64:return None
    actual=Counter();previous=-1;last_sequence=0;proof=[]
    for row in rows:
        if not isinstance(row,dict):return None
        n=row.get('after_sequence');t=row.get('elapsed_seconds');reason=row.get('reason')
        if (reason!='snapshot_changed' or type(n) is not int or not 1<=n<len(events)
                or n<last_sequence or type(t) not in (float,int) or not math.isfinite(t) or t<=previous):return None
        repeated_interval = n == last_sequence
        previous=t;last_sequence=n;actual[reason]+=1
        before,after=events[n-1],events[n]
        gap=after['elapsed_seconds']-before['elapsed_seconds']
        if not before['elapsed_seconds']<t<after['elapsed_seconds'] or not 0<gap<=6.25:return None
        a,b=before['snapshot'],after['snapshot']
        if n<start-1 and initial_lobby_read(events,n,start,expected,ready_sequences):
            if repeated_interval:return None
            proof.append({'after_sequence':n,'elapsed_seconds':t,'gap_seconds':round(gap,3),
                          'scope':'initial_lobby_assembly'})
            continue
        connected=expected
        if allow_departures and n>=start:
            rows_now=a.get('players',[])
            if not isinstance(rows_now,list):return None
            ids=[p.get('player_id_hex') for p in rows_now if isinstance(p,dict)]
            if len(ids)!=len(rows_now) or not ids or len(ids)!=len(set(ids)) or not set(ids)<=set(expected):return None
            connected={pid:expected[pid] for pid in ids}
        sig=connection_signature(a,connected)
        if sig is None or sig!=connection_signature(b,connected):return None
        ga,gb=a.get('game',{}),b.get('game',{})
        if (n in (ready_sequences or ()) and n < start - 1 and not repeated_interval
                and gap > 6 and a.get('countdown_active') is True and b.get('countdown_active') is False
                and ga.get('phase_raw') == 0 and gb.get('phase_raw') == 1
                and rx.key(ga)[0] == '0' * 32 and rx.key(ga)[1:] == rx.key(gb)[1:]
                and re.fullmatch('[0-9a-f]{32}', str(rx.key(gb)[0])) and int(rx.key(gb)[0], 16)
                and rx.key(gb) == rx.key(events[start-1]['snapshot']['game'])
                and len({r[3] for r in sig}) == len(expected)
                and all(ready_matches(o, expected) for o in (a, b))
                and all(g.get('status') == 'observed' and g.get('manager_state_raw') == 7
                        and rx.score(g) == [0, 0] and g.get('winner_team_raw') == 255
                        and g.get('round_counter_raw') == g.get('session_round_counter_raw') == 0
                        and roster_matches(g.get('players'), expected, 'team_raw') for g in (ga, gb))):
            proof.append({'after_sequence': n, 'elapsed_seconds': t, 'gap_seconds': round(gap, 3),
                          'scope': 'assigned_countdown_to_load'})
            continue
        if n<start-1:
            # Preserve the existing pre-play exception and its zero-score checks.
            if not rejected_reads_before_play(dict(meta,rejected_events=[row],rejected={reason:1}),events,start,expected):return None
            scope='before_play'
        else:
            if n<start:return None
            for g in (ga,gb):
                if (g.get('status')!='observed' or g.get('manager_state_raw')!=7
                        or type(g.get('winner_team_raw')) is not int
                        or type(g.get('session_round_counter_raw')) is not int
                        or not roster_matches(g.get('players'),connected,'team_raw')):return None
            if rx.key(ga)!=rx.key(gb):return None
            va,vb=rx.score(ga),rx.score(gb)
            ra,rb=ga.get('round_counter_raw'),gb.get('round_counter_raw')
            if (type(ra) is not int or ra<0 or type(rb) is not int or rb<0
                    or ga.get('session_round_counter_raw')!=ra or gb.get('session_round_counter_raw')!=rb):return None
            pa,pb=ga.get('phase_raw'),gb.get('phase_raw')
            if (pa==pb==3 and ga.get('winner_team_raw')==gb.get('winner_team_raw')==255
                    and va==vb and ra==rb==sum(va)):
                scope='same_active_round'
            elif (pa==2 and pb==3 and 0<ra==rb==sum(va)<=10 and va==vb and max(va)<6
                    and ga.get('winner_team_raw')==gb.get('winner_team_raw')==255
                    and (connected == expected or (allow_departures and gap <= 6
                         and len(connected) == len(expected) - 1 and set(connected.values()) == {0, 1}))
                    and len({r[3] for r in sig}) == len(connected)):
                scope='observed_round_start'
            elif (pa==pb==5 and va==vb and ra==rb==sum(va)-1
                    and ga.get('winner_team_raw')==gb.get('winner_team_raw') in (0,1)
                    and max(va)<=6 and witnessed_round_result(events,n,start,ga,va,ga['winner_team_raw'])):
                scope='same_observed_round_result'
            elif (pa==7 and pb in (1,2) and ga.get('winner_team_raw') in (0,1)
                    and gb.get('winner_team_raw')==255 and va==vb
                    and ra==rb==sum(va) and 0<ra<=10 and max(va)<6):
                scope='between_rounds'
            elif (pa==5 and pb==7 and va==vb and max(va)<6
                    and ga.get('winner_team_raw')==gb.get('winner_team_raw') in (0,1)
                    and ra+1==rb==sum(va) and 0<rb<=10):
                # The score is already recorded before the round counter advances.
                scope='observed_round_advance'
            elif (pa==3 and pb==5 and ga.get('winner_team_raw')==255
                    and ra==rb==sum(va) and max(va)<6):
                delta=[vb[i]-va[i] for i in (0,1)]
                if delta not in ([1,0],[0,1]) or gb.get('winner_team_raw')!=delta.index(1):return None
                scope='observed_round_result'
            else:return None
        # The sampler can discard several distinct reads before its next good
        # sample. Explain each timestamp only inside the same short, fully
        # assigned active round. Keep the single-read rule across transitions.
        if repeated_interval and (scope != 'same_active_round' or gap > 6 or max(va)>=6
                or connected != expected or len({r[3] for r in sig}) != len(expected)):
            return None
        if gap > 6 and scope == 'same_active_round':
            if connected != expected or len({r[3] for r in sig}) != len(expected) or max(va) >= 6:
                return None
            scope = 'bounded_active_round'
        if gap > 6 and scope not in ('observed_round_advance', 'bounded_active_round'):
            return None
        proof.append({'after_sequence':n,'elapsed_seconds':t,'gap_seconds':round(gap,3),'scope':scope})
    if dict(actual)!={k:v for k,v in counts.items() if v}:return None
    return proof


def certified_round_scheduling_gaps(events, match, proof):
    """Every gap over six seconds must have its own verified scheduling tolerance.

    Keep raw RX1 flags in the export. Never hide an unrelated missing interval
    or an unobserved score change behind one certified transition elsewhere.
    """
    first,last=match.get('first_sequence'),match.get('last_sequence')
    if type(first) is not int or type(last) is not int or not 1<=first<=last<=len(events):return False
    if not isinstance(proof,list):return False
    certified={p['after_sequence'] for p in proof if p.get('scope') in ('observed_round_advance', 'bounded_active_round')}
    found=False
    segment=events[first-1:last]
    for a,b in zip(segment,segment[1:]):
        gap=b['elapsed_seconds']-a['elapsed_seconds']
        if gap>6:
            found=True
            if gap>6.25 or a['sequence'] not in certified:return False
    return found


def raid_score_edges(events, match, expected):
    """Explain RX1's unrecognized edges only for a witnessed Raid 3–4–5 sequence."""
    first_sequence = match.get('play_start_sequence')
    last_sequence = match.get('last_sequence')
    if (type(first_sequence) is not int or type(last_sequence) is not int
            or not 1 <= first_sequence < last_sequence <= len(events)):
        return False
    first = first_sequence - 1
    invalid = [edge for edge in match.get('score_changes', []) if edge.get('single_round_transition_observed') is False]
    for edge in invalid:
        end = edge['sequence'] - 1
        if not first < end < last_sequence - 1:
            return False
        winner = edge.get('winner_team_raw')
        if type(winner) is not int or winner not in (0, 1):
            return False
        new = edge['score']
        if max(new) > 6 or min(new) < 0 or new[winner] < 1:
            return False
        old = new.copy()
        old[winner] -= 1
        if max(old) >= 6:
            return False
        entry = end - 1
        while entry > first and events[entry]['snapshot']['game'].get('phase_raw') == 4:
            entry -= 1
        if end - entry < 2:
            return False
        identity = rx.key(events[end]['snapshot']['game'])
        if identity[1] != 'CTF' or identity[0] != match['native_game_id']:
            return False
        peers = connection_signature(events[entry]['snapshot'], expected)
        if peers is None or len({row[3] for row in peers}) != len(expected):
            return False
        for index in range(entry, end + 2):
            snap = events[index]['snapshot']
            game = snap['game']
            phase = game.get('phase_raw')
            if index > entry and not 0 < events[index]['elapsed_seconds'] - events[index-1]['elapsed_seconds'] <= 6:
                return False
            if (game.get('status') != 'observed' or game.get('manager_state_raw') != 7
                    or rx.key(game) != identity or connection_signature(snap, expected) != peers
                    or not roster_matches(game.get('players'), expected, 'team_raw')):
                return False
            if index < end:
                phases = (3,) if index == entry else (4,)
                score, expected_winner = old, 255
            else:
                # Confirm the new point independently on a second result sample.
                phases = (5,) if index == end else (5, 6, 7, 9)
                score, expected_winner = new, winner
            counter = sum(old) + int(index > end and phase != 5)
            if (phase not in phases or rx.score(game) != score or game.get('winner_team_raw') != expected_winner
                    or game.get('round_counter_raw') != counter or game.get('session_round_counter_raw') != counter):
                return False
    return bool(invalid)


def disconnect_outcome_evidence(events, match, expected, roster_sha256):
    """Prove a first-to-six team result without inventing departed-player stats.

    This does not authenticate a result or waive process/readiness checks.
    It only explains the specific incomplete-roster flags for an otherwise
    continuous native match. Unknown entities, rejoins, substitutions, team
    changes, unobserved score edges and aborted outcomes remain review items.
    """
    try:
        start=match.get('play_start_sequence');last=match.get('last_sequence')
        if type(start) is not int or type(last) is not int or not 1<=start<last<=len(events):return None
        segment=events[start-1:last]
        first=segment[0]['snapshot']['game'];game_key=rx.key(first)
        if (first.get('phase_raw')!=3 or rx.score(first)!=[0,0]
                or rx.roster(first)!=expected):return None
        if any(not 0<b['elapsed_seconds']-a['elapsed_seconds']<=6 for a,b in zip(segment,segment[1:])):return None
        handles={};owners={};connections={};previous_ids=set(expected)
        departures={};last_present={};terminal=[];previous=None;last_winner=None
        allowed={1:{1,2},2:{2,3},3:{3,5},5:{5,6,7},6:{6,7,9},7:{7,1,2,9},9:{9}}
        for event in segment:
            outer=event['snapshot'];g=outer.get('game',{})
            if (outer.get('network_state')!=7 or g.get('status')!='observed'
                    or g.get('manager_state_raw')!=7 or rx.key(g)!=game_key):return None
            current=rx.roster(g);ids=set(current)
            if not ids or not ids<=previous_ids or any(current[p]!=expected.get(p) for p in ids):return None
            if not roster_matches(outer.get('players'),current,'team_raw'):return None
            signature=connection_signature(outer,current)
            if signature is None:return None
            for row in signature:
                pid=row[0]
                if pid in connections and connections[pid]!=row:return None
                connections[pid]=row
            board=g.get('scoreboard',{})
            if (not isinstance(board,dict) or board.get('schema')!='shadowrun.rs1.scoreboard.v1'
                    or type(board.get('native_producer_enabled')) is not bool
                    or board.get('duplicate_native_player_ids')!=[]
                    or board.get('roster_ids_without_matching_stats')!=[]):return None
            rows=board.get('players')
            if not roster_matches(rows,current,'team_index'):return None
            for row in rows:
                pid=row['player_id_hex'];handle=row.get('entity_handle_hex')
                if (row.get('native_type')!='humanPlayer' or row.get('bot') is not False
                        or type(row.get('team_id_raw')) is not int
                        or row.get('team_id_raw')!=current[pid] or row.get('roster_match')!='matched'
                        or not isinstance(handle,str) or not re.fullmatch('[0-9a-f]{8}',handle)
                        or int(handle,16) in (0,0xffffffff)
                        or not isinstance(row.get('source_words_u32'),dict) or not row['source_words_u32']
                        or not isinstance(row.get('scoreboard_values'),dict) or not row['scoreboard_values']):return None
                if pid in handles and handles[pid]!=handle:return None
                if handle in owners and owners[handle]!=pid:return None
                handles[pid]=handle;owners[handle]=pid;last_present[pid]=event['sequence']
            for pid in previous_ids-ids:
                if pid not in handles or pid not in last_present:return None
                departures[pid]={'player_id_hex':pid,'team':expected[pid],
                    'last_present_sequence':last_present[pid],'first_absent_sequence':event['sequence'],
                    'entity_handle_hex':handles[pid]}
            excluded=board.get('excluded');seen=set()
            if not isinstance(excluded,list):return None
            for row in excluded:
                if not isinstance(row,dict):return None
                handle=row.get('entity_handle_hex');pid=owners.get(handle)
                if (handle in seen or pid not in departures or pid in ids
                        or row.get('reason')!='native_21a_flag' or row.get('native_type')!='humanPlayer'
                        or type(row.get('team_index')) is not int
                        or row.get('team_index')!=expected[pid]):return None
                seen.add(handle)
            phase=g.get('phase_raw');values=rx.score(g);r=g.get('round_counter_raw')
            if (type(phase) is not int or phase not in allowed or type(r) is not int
                    or type(g.get('winner_team_raw')) is not int
                    or type(g.get('session_round_counter_raw')) is not int
                    or r<0 or r>11 or g.get('session_round_counter_raw')!=r
                    or max(values)>6):return None
            if previous is not None:
                old_phase,old_values=previous
                if phase not in allowed[old_phase]:
                    # The sampler can observe round-result (5) directly followed
                    # by match-results (9), missing only the transient phases.
                    # Accept this only after the winning score edge was already
                    # observed and while the same first-to-six result persists.
                    terminal_result_bridge=(old_phase==5 and phase==9
                        and last_winner in (0,1) and values==old_values
                        and values[last_winner]==6 and 0<=values[1-last_winner]<6
                        and g.get('winner_team_raw')==last_winner)
                    if not terminal_result_bridge:return None
                if values!=old_values:
                    delta=[values[i]-old_values[i] for i in (0,1)]
                    if old_phase!=3 or phase!=5 or delta not in ([1,0],[0,1]) or max(old_values)>=6:return None
                    last_winner=delta.index(1)
            if phase in (1,2,3):
                if r!=sum(values) or g.get('winner_team_raw')!=255 or max(values)>=6:return None
            elif phase==5:
                if r+1!=sum(values) or g.get('winner_team_raw')!=last_winner:return None
            else:
                if r!=sum(values) or g.get('winner_team_raw')!=last_winner:return None
            if phase==9:
                winner=g.get('winner_team_raw')
                if (board.get('native_producer_enabled') is not True or winner not in (0,1)
                        or values[winner]!=6 or not 0<=values[1-winner]<6):return None
                terminal.append(event)
            previous=(phase,values);previous_ids=ids
        if not departures or len(terminal)<2 or len(handles)!=len(expected):return None
        first_terminal=terminal[0];last_terminal=terminal[-1]
        span=round(last_terminal['elapsed_seconds']-first_terminal['elapsed_seconds'],3)
        if span<5:return None
        result=last_terminal['snapshot']['game'];values=rx.score(result);winner=result['winner_team_raw']
        if (match.get('terminal_score')!=values or match.get('winner_team_raw')!=winner
                or match.get('native_game_id')!=game_key[0]):return None
        return {'schema':'shadowrun.rd3.disconnect-outcome.v1','valid':True,
            'assigned_roster_sha256':roster_sha256,'native_game_id':game_key[0],
            'terminal_score':values,'winner_team_raw':winner,
            'disconnected_ids':sorted(departures),
            'departures':[departures[pid] for pid in sorted(departures)],
            'final_present_ids':sorted(previous_ids),
            'terminal_first_sequence':first_terminal['sequence'],'terminal_last_sequence':last_terminal['sequence'],
            'stable_outcome_seconds':span,'reason':'verified_team_result_incomplete_final_stats'}
    except (KeyError,TypeError,ValueError,IndexError):
        return None


def analyze(meta, events, controller, source_hash):
    md, converted = convert(meta, events)
    assignment = ma.checked(meta.get('assignment'))
    run_id = assignment['run_id']
    require(run_id == meta.get('run_id') == controller.get('run_id'), 'Run identity mismatch')
    require(controller.get('assignment') == assignment, 'Controller assignment mismatch')
    require(assignment['roster']['mode'] in ('ranked','ranked_2v2','ranked_5v5','ranked_6v6','ranked_7v7','ranked_8v8'), 'Expected a live ranked assignment')
    expected = {p['player_id_hex']: p['team'] for p in assignment['roster']['players']}
    per_team=len(expected)//2
    require(sorted(expected.values())==[0]*per_team+[1]*per_team,'Wrong ranked team sizes')
    exported = rx.export(md, converted, source_hash)
    expected_unit = 'shadowrun-ri3-' + run_id + '.service'
    process_ok = (
        meta.get('unit') == controller.get('unit') == expected_unit
        and meta.get('control_group') == '/system.slice/' + expected_unit
        and type(meta.get('pid')) is int and meta['pid'] > 0 and meta['pid'] == controller.get('test_pid')
        and type(meta.get('process_start_ticks')) is int and meta['process_start_ticks'] > 0
        and meta['process_start_ticks'] == controller.get('test_ticks')
        and bool(re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', meta.get('boot_id', '')))
        and identity.capture_hashes_ok(meta.get('sha256'))
        and controller.get('assignment_environment_verified') is True
        and controller.get('startup_verified') is True)
    readiness_log = controller.get('readiness_log', {})
    native_commit = commit_evidence(readiness_log, len(expected))
    if not native_commit and readiness_log.get('truncated') is False and process_ok and len(exported['matches']) == 1:
        start = exported['matches'][0]['play_start_sequence']
        if witnessed_ready_load(events, start, expected):
            native_commit = commit_evidence(readiness_log, len(expected), witnessed_load=True)
    matches = []
    for m in exported['matches']:
        flags = []
        if not process_ok: flags.append('process_binding_not_verified')
        if any(not gap_connections_match(events,g,expected) for g in m.get('round_transition_read_gaps',[])):
            flags.append('round_gap_connection_context_changed')
        if not native_commit: flags.append('single_assigned_ready_commit_not_verified')
        if meta.get('capture_ok') is not True: flags.append('capture_not_clean')
        start = m['play_start_sequence']
        start_event = events[start - 1] if start else None
        if start_event is None:
            flags.append('fresh_play_start_not_observed')
        else:
            game = converted[start - 1]['snapshot']
            if not (rx.score(game) == [0, 0] and game.get('round_counter_raw') == 0
                    and game.get('session_round_counter_raw') == 0 and game.get('winner_team_raw') == 255):
                flags.append('play_start_not_zero')
            if not roster_matches(game.get('players'), expected, 'team_raw'):
                flags.append('play_start_roster_mismatch')
        ready = [e['sequence'] for e in events[:start - 1] if
                 start_event['elapsed_seconds'] - e['elapsed_seconds'] <= 30
                 and e['snapshot'].get('countdown_active') is True
                 and e['snapshot'].get('game', {}).get('phase_raw') == 0
                 and ready_matches(e['snapshot'], expected)] if start else []
        if not ready and native_commit:ready=loading_ready_sequences(events,start,expected)
        if not ready: flags.append('assigned_all_ready_lobby_not_observed_near_start')
        terminal = [e for e in converted[m['first_sequence'] - 1:m['last_sequence']]
                    if e['snapshot'].get('phase_raw') == 9]
        span = 0.0
        if terminal:
            # Require the selected FINAL data to be unchanged for >=5 seconds.
            # Earlier stable data cannot hide a later edit, missing row, or exit.
            signature = terminal_signature(terminal[-1]['snapshot'])
            stable = [terminal[-1]]
            for e in reversed(terminal[:-1]):
                if terminal_signature(e['snapshot']) != signature: break
                stable.append(e)
            span = round(stable[0]['elapsed_seconds'] - stable[-1]['elapsed_seconds'], 3)
            if len(stable) < 2 or span < 5: flags.append('terminal_stats_not_stable_for_five_seconds')
        else:
            flags.append('terminal_not_observed')
        if not roster_matches(m['humans'], expected, 'team_index'):
            flags.append('final_stats_roster_or_team_mismatch')
        if any(p.get('team_id_raw') != p.get('team_index') or p.get('bot') is not False
               or p.get('roster_match') != 'matched' or not isinstance(p.get('source_words_u32'), dict)
               or not p.get('source_words_u32') or not isinstance(p.get('scoreboard_values'), dict)
               or not p.get('scoreboard_values') for p in m['humans']):
            flags.append('final_stats_identity_or_data_invalid')
        disconnect_proof=disconnect_outcome_evidence(events,m,expected,assignment['roster_sha256'])
        bounded_reads=bounded_rejected_reads(meta,events,start,expected,
            allow_departures=disconnect_proof is not None,ready_sequences=ready)
        for flag in m['review_flags']:
            if flag=='unvalidated_score_transition' and raid_score_edges(events,m,expected):
                continue
            if (flag=='capture_has_rejected_samples_without_per_sample_timestamps'
                    and (rejected_reads_before_play(meta,events,start,expected) or bounded_reads is not None)):continue
            if (flag=='observation_gap' and bounded_reads is not None
                    and certified_round_scheduling_gaps(events,m,bounded_reads)):
                continue
            if flag not in ALLOWED_DIAGNOSTIC_FLAGS and flag not in flags: flags.append(flag)
        if len(exported['matches']) != 1: flags.append('multiple_match_episodes_need_review')
        # These are presentation/stat-completeness failures, not a reason to
        # void a separately proven team result. Raw RX1 flags/rows are retained.
        if disconnect_proof is not None:
            outcome_stat_flags={'final_stats_roster_or_team_mismatch','human_roster_changed',
                'native_excluded_rows_present',({2:'not_four_humans_two_per_team',4:'not_eight_humans_four_per_team',5:'not_ten_humans_five_per_team',6:'not_twelve_humans_six_per_team',7:'not_fourteen_humans_seven_per_team',8:'not_sixteen_humans_eight_per_team'}[per_team]),
                'terminal_stats_not_stable_for_five_seconds'}
            flags=[flag for flag in flags if flag not in outcome_stat_flags]
        early_rejoin_proof = None
        if (process_ok and native_commit and ready and meta.get('capture_ok') is True
                and flags and set(flags) <= {'play_start_roster_mismatch','human_roster_changed'}):
            import early_rejoin_results
            early_rejoin_proof = early_rejoin_results.prove(
                meta, events, m, expected, assignment['roster_sha256'], source_hash, ready, native_commit)
            if early_rejoin_proof is not None:
                flags = []
        midround_rejoin_proof = None
        if (process_ok and native_commit and ready and meta.get('capture_ok') is True
                and flags and set(flags) == {'human_roster_changed'}):
            import midround_rejoin_results
            midround_rejoin_proof = midround_rejoin_results.prove(
                meta, events, m, expected, assignment['roster_sha256'], source_hash, ready, native_commit)
            if midround_rejoin_proof is not None:
                flags = []
        match_rejoin_proof = None
        match_outcome_proof = None
        general_flags = {'final_stats_roster_or_team_mismatch','human_roster_changed',
                         'native_excluded_rows_present',({2:'not_four_humans_two_per_team',4:'not_eight_humans_four_per_team',5:'not_ten_humans_five_per_team',6:'not_twelve_humans_six_per_team',7:'not_fourteen_humans_seven_per_team',8:'not_sixteen_humans_eight_per_team'}[per_team]),
                         'terminal_stats_not_stable_for_five_seconds','final_stats_identity_or_data_invalid',
                         'round_gap_connection_context_changed'}
        # The legacy gap check requires all eight players. A new history proof
        # independently checks the unchanged connected subset around each
        # certified gap, including when an assigned player is still absent.
        # A capture read while an assigned player is absent can be bounded
        # without requiring the older no-rejoins disconnect proof. Accept that
        # explanation only together with the complete new history proof below.
        general_bounded_reads = bounded_rejected_reads(meta,events,start,expected,
            allow_departures=True,ready_sequences=ready)
        general_remaining = set(flags)
        if general_bounded_reads is not None:
            general_remaining.discard('capture_has_rejected_samples_without_per_sample_timestamps')
            if certified_round_scheduling_gaps(events, m, general_bounded_reads):
                general_remaining.discard('observation_gap')
        certified_intervals = {row['after_sequence'] for row in general_bounded_reads or ()
                               if row['scope'] in ('observed_round_advance', 'bounded_active_round')}
        if (process_ok and native_commit and ready and meta.get('capture_ok') is True
                and meta.get('retained_stats_policy') == 'shadowrun.rde3.retained-stats.v1'
                and flags and general_remaining <= general_flags):
            import match_rejoin_results, match_outcome_results
            match_rejoin_proof = match_rejoin_results.prove(
                meta, events, m, expected, assignment['roster_sha256'], source_hash, ready, native_commit, certified_intervals)
            if match_rejoin_proof is None:
                match_outcome_proof = match_outcome_results.prove(
                    meta, events, m, expected, assignment['roster_sha256'], source_hash, ready, native_commit, certified_intervals)
            if match_rejoin_proof is not None or match_outcome_proof is not None:
                flags = []
                if general_bounded_reads is not None: bounded_reads = general_bounded_reads
        entry={'observation_id': m['observation_id'], 'native_game_id': m['native_game_id'],
                        'status': 'incomplete' if not terminal else ('needs_review' if flags else 'complete_diagnostic'),
                        'terminal_score': m['terminal_score'], 'winner_team_raw': m['winner_team_raw'],
                        'play_start_sequence': start, 'all_ready_countdown_sequences': ready,
                        'selected_stats_sequence': m['selected_stats_sequence'],
                        'stable_final_stats_seconds': span, 'review_flags': flags,
                        'bounded_rejected_reads':bounded_reads or [],
                        'round_transition_read_gaps':m.get('round_transition_read_gaps',[])}
        if disconnect_proof is not None and not flags:
            entry.update(rating_mode='team_result_only_disconnect',disconnect_outcome_proof=disconnect_proof)
            # New captures explicitly prove complete terminal native rows for
            # departed players. Historical captures keep their exact policy.
            if meta.get('retained_stats_policy') == 'shadowrun.rde3.retained-stats.v1':
                import retained_results
                retained = retained_results.prove(meta, events, m, expected,
                                                  assignment['roster_sha256'], disconnect_proof, source_hash)
                if retained is not None:
                    entry.update(rating_mode=retained_results.MODE, retained_stats_proof=retained)
        if early_rejoin_proof is not None and not flags:
            entry.update(rating_mode=early_rejoin_results.MODE, early_rejoin_proof=early_rejoin_proof)
        if midround_rejoin_proof is not None and not flags:
            entry.update(rating_mode=midround_rejoin_results.MODE, midround_rejoin_proof=midround_rejoin_proof)
        if match_rejoin_proof is not None and not flags:
            entry.update(rating_mode=match_rejoin_results.MODE, match_rejoin_proof=match_rejoin_proof)
        elif match_outcome_proof is not None and not flags:
            entry.update(rating_mode=match_outcome_results.MODE, match_outcome_proof=match_outcome_proof)
        matches.append(entry)
    summary = {'schema': 'shadowrun.rg5.assigned-result-evidence.v1', 'version': 'RG6a',
               'run_id': run_id, 'assignment': assignment, 'source_archive_sha256': source_hash,
               'process_binding_verified': bool(process_ok), 'single_native_ready_commit_verified': native_commit,
               'authoritative_results': False, 'rating_ready': False, 'rank_updates': False,
               'complete_diagnostic_matches': sum(m['status'] == 'complete_diagnostic' for m in matches),
               'matches': matches,
               'limitations': ['Diagnostic evidence only; not authenticated ranked authorization.',
                              f'{len(expected)}-player assigned capture; the separate live worker authorizes any Elo award.',
                              'Sampled reads cannot prove uninterrupted participation or atomic final stats.',
                              'RX1 field validity notes and all raw review flags are preserved.']}
    return md, converted, exported, summary


def finalize(output, controller):
    output = Path(output)
    meta = rx.parse((output / 'READY-SUMMARY.json').read_bytes())
    events = []
    total = 0
    with (output / 'ready-observations.jsonl').open('rb') as stream:
        while True:
            line = stream.readline(1024 * 1024 + 1)
            if not line: break
            total += len(line)
            require(total <= MAX_BYTES and len(line) <= 1024 * 1024 and len(events) < MAX_EVENTS, 'Lobby stream too large')
            events.append(rx.parse(line))
    md, converted = convert(meta, events)
    folder = output / 'scoreboard'
    folder.mkdir(mode=0o700)
    (folder / 'capture.json').write_text(json.dumps(md, indent=2) + '\n')
    (folder / 'observations.jsonl').write_text(''.join(rx.canonical(e) + '\n' for e in converted))
    archive = output / 'scoreboard-capture.tar.gz'
    with tarfile.open(archive, 'x:gz') as tar:
        for name in ('capture.json', 'observations.jsonl'): tar.add(folder / name, arcname='scoreboard/' + name)
    # Archive hash and re-read validate the same export route as existing RX1 tools.
    source, archived_meta, archived_events = rx.load_archive(archive)
    require(archived_meta == md and archived_events == converted, 'Converted archive differs')
    _, _, exported, summary = analyze(meta, events, controller, source)
    for name, value in (('match-observations.json', exported), ('ASSIGNED-RESULTS.json', summary)):
        (output / name).write_text(json.dumps(value, indent=2, ensure_ascii=False, allow_nan=False) + '\n')
    return summary
