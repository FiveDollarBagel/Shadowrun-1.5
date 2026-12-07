"""Offline comparison reports. These are observations, never ranked results."""
import csv
import json
from pathlib import Path


def write_report(folder):
    folder = Path(folder)
    metadata = json.loads((folder/'capture.json').read_text())
    source = folder/'observations.jsonl'
    checkpoints, games, statuses = {}, {}, {}
    events = 0
    if source.exists():
        with source.open(encoding='utf-8') as stream:
            for line in stream:
                event = json.loads(line)
                snap = event['snapshot']
                if 'scoreboard' not in snap:
                    continue
                events += 1
                key = (snap['native_game_id_bytes_hex'],snap['mode'],snap['map_path'])
                checkpoint = {'sequence':event['sequence'], 'utc':event['utc'],
                    'elapsed_seconds':event['elapsed_seconds'], 'snapshot':snap}
                checkpoints[key+(snap['round_counter_raw'],snap['phase_raw'])] = checkpoint
                games[key] = checkpoint
                for row in snap['scoreboard']['players']:
                    reason = row['roster_match']
                    statuses[reason] = statuses.get(reason,0)+1
    report = {'schema':'shadowrun.rs1.checkpoints.v1', 'rank_updates':False,
        'authoritative_results':False, 'live_validated':False,
        'capture_error':metadata.get('error'), 'rejected_samples':metadata['rejected_samples'],
        'scoreboard_events':events, 'row_identity_status_counts':statuses,
        'notes':['Last observed sample for each game/round/phase; not an atomic round boundary.',
                 'Phase 9 is a terminal-phase observation, not certification of a complete match.',
                 'Do not sum checkpoints: counters may be cumulative. Reset behavior needs live validation.',
                 'Missing player stats are missing, never zero. All identity statuses remain visible.',
                 'Percentage fields are in native scoreboard units; they are not normalized ratings.'],
        'checkpoints':sorted(checkpoints.values(),key=lambda p:p['sequence'])}
    from observer import open_exclusive
    with open_exclusive(folder/'RS1-CHECKPOINTS.json') as out:
        json.dump(report,out,indent=2,ensure_ascii=False,allow_nan=False)
        out.write('\n')
    with open_exclusive(folder/'RS1-COLUMNS.csv') as out:
        writer = csv.writer(out)
        writer.writerow(['sequence','utc','game_id','mode','map','round_raw','phase_raw',
                         'player_id','name','team','identity_status','view','tab','column','value'])
        for point in report['checkpoints']:
            snap=point['snapshot']
            for player in snap['scoreboard']['players']:
                prefix=[point['sequence'],point['utc'],snap['native_game_id_bytes_hex'],snap['mode'],
                    snap['map_path'],snap['round_counter_raw'],snap['phase_raw'],"'"+player['player_id_hex'],
                    csv_text(player['name'] or ''),player['team_index'],player['roster_match']]
                for tab,fields in player['scoreboard_values']['stats_view'].items():
                    for column,value in fields.items():
                        writer.writerow(prefix+['stats',tab,column,value])
                for tab,values in player['scoreboard_values']['money_view_columns_in_ui_order'].items():
                    for column,value in enumerate(values,1):
                        writer.writerow(prefix+['money',tab,column,value])
    with open_exclusive(folder/'RS1-SUMMARY.txt') as out:
        out.write('RS1 SCOREBOARD OBSERVATIONS - NOT RANKED RESULTS\n')
        out.write(f'Scoreboard events: {events}; rejected samples: {metadata["rejected_samples"]}\n')
        if metadata.get('error'):
            out.write('Capture error: '+metadata['error']+'\n')
        if not events:
            out.write('No scoreboard observations. Send this archive for diagnosis.\n')
        out.write('See RS1-COLUMNS.csv for checkpoint columns; observations.jsonl retains raw words.\n')
        out.write('Below: last observation per game, which may be incomplete.\n')
        for point in games.values():
            snap=point['snapshot']
            out.write(f'\n{point["utc"]} {snap["mode"]} {snap["map_path"]} '
                      f'round={snap["round_counter_raw"]} phase={snap["phase_raw"]}\n')
            board=snap['scoreboard']
            out.write(f'Native producer enabled: {board["native_producer_enabled"]}; '
                      f'missing roster IDs: {board["roster_ids_without_matching_stats"]}\n')
            for player in board['players']:
                out.write(f'  {player["name"] or player["native_type"]} '
                          f'{player["player_id_hex"]} team={player["team_index"]} '
                          f'identity={player["roster_match"]}\n')
                for tab,fields in player['scoreboard_values']['stats_view'].items():
                    out.write('    '+tab+': '+', '.join(f'{k}={v}' for k,v in fields.items())+'\n')


def csv_text(value):
    # Names are untrusted; neutralize spreadsheet formulas in a shareable CSV.
    return "'"+value if value.lstrip().startswith(('=','+','-','@','\t','\r','\n')) else value
