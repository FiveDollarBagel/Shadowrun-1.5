"""Replay committed evidence for the RL1 root worker. This module validates data;
only live_awards can bind it to a registered live run and authorize an award.
It never changes the receiver database or simulation ledger.
"""
import json
from pathlib import Path
import re
import sqlite3
import delivery
from ranked_ladders import select

class Pending(RuntimeError):
    """Receiver has not yet committed this delivery. Retry without writing."""

class ReviewRequired(ValueError):
    """Evidence mismatch: do not award or overwrite an earlier receipt."""

def require(ok, message):
    if not ok:raise ReviewRequired(message)

def read_committed(receiver_path, delivery_id):
    path=Path(receiver_path)
    if not path.exists():raise Pending('Receiver database is not available')
    require(not path.is_symlink() and path.is_file(),'Expected a regular receiver database')
    db=sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,timeout=5,isolation_level=None)
    try:
        db.execute('PRAGMA query_only=ON')
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('BEGIN')
        definition=db.execute("SELECT type FROM sqlite_master WHERE name='deliveries'").fetchone()
        if definition is None:raise Pending('Receiver has no deliveries table yet')
        require(definition==('table',),'Unexpected receiver schema')
        columns=[x[1] for x in db.execute('PRAGMA table_info(deliveries)')]
        require(columns==['delivery_id','native_id','digest','payload','export','receipt'],'Unsupported receiver schema')
        lengths=db.execute('SELECT length(payload),length(export),length(receipt) FROM deliveries WHERE delivery_id=?',(delivery_id,)).fetchone()
        if lengths is None:raise Pending('Delivery not committed yet')
        require(all(type(n) is int and 0<n<=limit for n,limit in zip(lengths,(delivery.MAX_FRAME,2*1024*1024,16384))), 'Receiver record exceeds bounds')
        row=db.execute('SELECT * FROM deliveries WHERE delivery_id=?',(delivery_id,)).fetchone()
        require(row is not None,'Receiver row disappeared')
        db.execute('COMMIT')
        return row
    finally:
        db.close()

def verified_envelope(row, binding_document, delivery_id):
    """Replay original validation; compare every saved export and receipt field."""
    require(isinstance(delivery_id,str) and re.fullmatch('[0-9a-f]{32}',delivery_id) is not None,'Invalid delivery ID')
    require(isinstance(binding_document,dict) and set(binding_document)=={'schema','binding','rank_updates'}
            and binding_document['schema']=='shadowrun.rd2.binding.v1' and binding_document['rank_updates'] is False,
            'Expected controller diagnostic binding')
    expected=binding_document['binding']
    require(isinstance(expected,dict) and expected.get('run_id')==delivery_id,'Wrong binding scope')
    stored_id,native_id,fingerprint,payload_text,export_text,receipt_text=row
    require(stored_id==delivery_id,'Wrong delivery row')
    payload=delivery.strict_json(payload_text)
    exported=delivery.strict_json(export_text)
    receipt=delivery.strict_json(receipt_text)
    require(delivery.sha(payload)==fingerprint,'Saved payload hash mismatch')
    # This checks ready gate, process identity, assigned teams, native completion,
    # stable final stats, raw stream/archive equality and supported build hashes.
    replay,summary=delivery.validate(payload,expected)
    require(replay==exported,'Saved export differs from raw result replay')
    final=summary['matches'][0]
    expected_receipt={
        'schema':'shadowrun.rd1.receipt.v1','delivery_id':delivery_id,'run_id':summary['run_id'],
        'payload_sha256':fingerprint,'evidence_digest':delivery.sha(exported),
        'native_game_id':final['native_game_id'],'terminal_score':final['terminal_score'],
        'purpose':'diagnostic_delivery_only','rank_updates':False,'rating_ready':False,
        'backend_ranked_acknowledgement':False}
    require(receipt==expected_receipt,'Saved receiver receipt mismatch')
    require(native_id==final['native_game_id'],'Native identity mismatch')
    require(len(exported['matches'])==1,'Ambiguous match count')
    m=exported['matches'][0]
    require(m['native_game_id']==native_id and m['observation_id']==final['observation_id'],'Wrong exported observation')
    require(m['terminal_score']==final['terminal_score'] and m['winner_team_raw']==final['winner_team_raw'],'Outcome mismatch')
    require(m['status']=='terminal_observed' and not m['bots'],'Incomplete or bot-containing match')
    expected_roster={p['player_id_hex']:p['team'] for p in summary['assignment']['roster']['players']}
    mode=final.get('rating_mode')
    require(mode in (None,'team_result_only_disconnect','retained_stats_disconnect_v1','early_rejoin_stats_v1','midround_rejoin_stats_v1','match_rejoin_stats_v1','match_result_only_rejoin'),'Unsupported verified result mode')
    outcome_only=mode=='team_result_only_disconnect'
    retained=mode=='retained_stats_disconnect_v1'
    early_rejoin=mode in ('early_rejoin_stats_v1','midround_rejoin_stats_v1')
    rejoin_key='midround_rejoin_proof' if mode=='midround_rejoin_stats_v1' else 'early_rejoin_proof'
    if outcome_only or retained:
        require(final['status']=='complete_diagnostic' and final['review_flags']==[],
                'Disconnect result has unresolved validation flags')
        require(isinstance(final.get('disconnect_outcome_proof'),dict)
                and final['disconnect_outcome_proof'].get('valid') is True,
                'Missing verified disconnect outcome')
    if early_rejoin:
        require(final['status']=='complete_diagnostic' and final['review_flags']==[]
                and isinstance(final.get(rejoin_key),dict)
                and final[rejoin_key].get('valid') is True,
                'Missing verified early-rejoin result')
        require('disconnect_outcome_proof' not in final and 'retained_stats_proof' not in final
                and ('early_rejoin_proof' if rejoin_key=='midround_rejoin_proof' else 'midround_rejoin_proof') not in final,
                'Ambiguous early-rejoin policy')
    elif 'early_rejoin_proof' in final or 'midround_rejoin_proof' in final:
        raise ReviewRequired('Early-rejoin proof has no rating mode')
    general_key = {'match_rejoin_stats_v1':'match_rejoin_proof',
                   'match_result_only_rejoin':'match_outcome_proof'}.get(mode)
    general_keys = {'match_rejoin_proof','match_outcome_proof'}
    if general_key:
        require(final['status']=='complete_diagnostic' and final['review_flags']==[]
                and isinstance(final.get(general_key),dict) and final[general_key].get('valid') is True,
                'Missing verified match-wide result')
        require(not any(k in final for k in ({'disconnect_outcome_proof','retained_stats_proof',
                'early_rejoin_proof','midround_rejoin_proof'} | general_keys) - {general_key}),
                'Ambiguous match-wide result policy')
    else:
        require(not any(k in final for k in general_keys),'Match-wide proof has no rating mode')
    players=[]
    if mode=='match_rejoin_stats_v1':
        for p in final[general_key]['players']:
            require(p['player_id_hex'] in expected_roster and p['team_index']==expected_roster[p['player_id_hex']],
                    'Wrong match-wide result player/team')
            players.append({'id':p['player_id_hex'],'name':p.get('name') or p['player_id_hex'],
                            'team':p['team_index'],'stats':p['scoreboard_values']['stats_view'],
                            'money':p['scoreboard_values']['money_view_columns_in_ui_order'],
                            'source_words_u32':p['source_words_u32']})
    elif mode=='match_result_only_rejoin':
        names={p['player_id_hex']:p.get('name') or p['player_id_hex'] for p in m['humans']}
        players=[{'id':uid,'name':names.get(uid,uid),'team':team,
                  'stats':None,'money':None,'source_words_u32':None} for uid,team in expected_roster.items()]
    elif early_rejoin:
        for p in final[rejoin_key]['players']:
            require(p['player_id_hex'] in expected_roster and p['team_index']==expected_roster[p['player_id_hex']],
                    'Wrong early-rejoin player/team')
            players.append({'id':p['player_id_hex'],'name':p.get('name') or p['player_id_hex'],
                            'team':p['team_index'],'stats':p['scoreboard_values']['stats_view'],
                            'money':p['scoreboard_values']['money_view_columns_in_ui_order'],
                            'source_words_u32':p['source_words_u32']})
    elif outcome_only:
        # The original assigned roster remains the rating roster. Partial final
        # rows are audit evidence only; no missing counters become invented zeroes.
        names={p['player_id_hex']:p.get('name',p['player_id_hex']) for p in m['humans']}
        for identity,team in expected_roster.items():
            players.append({'id':identity,'name':names.get(identity,identity),'team':team,
                            'stats':None,'money':None,'source_words_u32':None})
    elif retained:
        proof=final.get('retained_stats_proof')
        require(payload['meta'].get('retained_stats_policy')=='shadowrun.rde3.retained-stats.v1'
                and isinstance(proof,dict) and proof.get('valid') is True,
                'Missing verified retained final statistics')
        for p in proof['players']:
            require(p['player_id_hex'] in expected_roster and p['team_index']==expected_roster[p['player_id_hex']],
                    'Wrong retained player/team')
            players.append({'id':p['player_id_hex'],'name':p.get('name') or p['player_id_hex'],
                            'team':p['team_index'],'stats':p['scoreboard_values']['stats_view'],
                            'money':p['scoreboard_values']['money_view_columns_in_ui_order'],
                            'source_words_u32':p['source_words_u32']})
    else:
        require('disconnect_outcome_proof' not in final,'Disconnect proof has no rating mode')
        require('retained_stats_proof' not in final,'Retained proof has no rating mode')
        for p in m['humans']:
            require(p['player_id_hex'] in expected_roster and p['team_index']==expected_roster[p['player_id_hex']], 'Wrong player/team')
            players.append({'id':p['player_id_hex'],'name':p.get('name',p['player_id_hex']),
                            'team':p['team_index'],'stats':p['scoreboard_values']['stats_view'],
                            'money':p['scoreboard_values']['money_view_columns_in_ui_order'],
                            'source_words_u32':p['source_words_u32']})
    require(len(players)==len(expected_roster) and len({p['id'] for p in players})==len(players),'Incomplete roster')
    match={'live_ranked':True,'kind':'validated_live_match','match_id':summary['run_id'],
           'score':m['terminal_score'],'players':sorted(players,key=lambda p:p['id']),
           'source':{'delivery_receipt':receipt,'controller_binding':expected,
                     'source_archive_sha256':exported['source_archive_sha256'],
                     'selected_stats_sequence':m['selected_stats_sequence'],
                     'observation_id':m['observation_id'],'field_notes':exported['field_notes'],
                     'export_review_flags':m['review_flags'],
                     'assigned_review_flags':final['review_flags'],
                     'limitations':exported['limitations']+summary['limitations'],
                     'authority':'registered_local_live_controller'}}
    match['map_path']=m['map_path']
    match['game_type']=m['mode_display']
    match['map_name']=payload['meta'].get('map_labels',{}).get(m['map_path'])
    match['finished_utc']=payload['meta']['finished_utc']
    match['assignment']=summary['assignment']
    if outcome_only or retained:
        match['rating_mode']=mode
        match['source']['disconnect_outcome_proof']=final['disconnect_outcome_proof']
        match['source']['available_final_scoreboard_rows']=m['humans']
    if retained:
        match['source']['retained_stats_policy']=payload['meta']['retained_stats_policy']
        match['source']['retained_stats_proof']=final['retained_stats_proof']
    if early_rejoin:
        match['rating_mode']=mode
        match['source'][rejoin_key]=final[rejoin_key]
        match['source']['available_final_scoreboard_rows']=m['humans']
    if general_key:
        match['rating_mode']=mode
        match['source'][general_key]=final[general_key]
        match['source']['available_final_scoreboard_rows']=m['humans']
    ledger,_=select(match['assignment'])
    value=ledger.envelope(match,delivery_id=delivery_id,native_id=native_id)
    ledger.validate(value)
    return value
