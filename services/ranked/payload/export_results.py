"""RX1 offline result observations. No network, game access or rating writes."""
import argparse
import hashlib
import json
import math
from pathlib import Path
import re
import sys
import tarfile
import zipfile

VERSION='RX1'
MAX_ARCHIVE=128*1024*1024
MAX_STREAM=128*1024*1024
MODES={'DeathMatch':'Attrition','Extraction':'Extraction','CTF':'Raid'}
FIELD_NOTES={
 'combat.body_clear_percent':{'status':'unverified_nonzero','performance_use':'excluded',
  'reason':'Zero in host, client and screenshots; action/credit behavior unresolved.'},
 'friendly_fire.damage_percent':{'status':'unresolved_behavior','performance_use':'excluded',
  'reason':'Zero even in tests with nonzero friendly-fire penalties.'},
 'round_end.upkeep_money':{'status':'host_display_validated_client_diverges','performance_use':'not_enabled',
  'reason':'Private host -750 matched its screenshot; comparison client had 0. Use host/server source, never client zero-fill.'},
 'team_play.healing_percent':{'status':'nonzero_display_validated','performance_use':'not_enabled',
  'reason':'Private host/client 4.0 matched screenshot. Units remain native scoreboard units.'}}

def canonical(value):return json.dumps(value,sort_keys=True,ensure_ascii=False,allow_nan=False,separators=(',',':'))
def digest(value):return hashlib.sha256(canonical(value).encode()).hexdigest()
def fail_constant(value):raise ValueError('Nonfinite JSON value '+value)
def parse(value):return json.loads(value,parse_constant=fail_constant)

def load_archive(path):
 path=Path(path)
 if path.stat().st_size>MAX_ARCHIVE:raise ValueError('Archive exceeds 128 MiB limit')
 # Hash and parse the same opened file, not a second possibly replaced path.
 with path.open('rb') as raw:
  source=hashlib.file_digest(raw,'sha256').hexdigest();raw.seek(0)
  if zipfile.is_zipfile(raw):
   raw.seek(0)
   archive=zipfile.ZipFile(raw)
   entries=[(m.filename,m.file_size,m) for m in archive.infolist() if not m.is_dir()]
   opener=archive.open
  else:
   raw.seek(0);archive=tarfile.open(fileobj=raw,mode='r:gz')
   entries=[(m.name,m.size,m) for m in archive.getmembers() if m.isfile()]
   opener=archive.extractfile
  try:
   if len(entries)>200:raise ValueError('Unexpected archive member count')
   selected=[]
   for name in ('capture.json','observations.jsonl'):
    matches=[m for m in entries if m[0].split('/')[-1]==name]
    if len(matches)!=1:raise ValueError('Expected exactly one '+name)
    selected.append(matches[0])
   if selected[0][0].rpartition('/')[0]!=selected[1][0].rpartition('/')[0]:
    raise ValueError('Capture metadata and events are in different folders')
   if selected[0][1]>1024*1024 or selected[1][1]>MAX_STREAM:raise ValueError('Capture exceeds size limit')
   with opener(selected[0][2]) as f:meta=parse(f.read(1024*1024+1))
   events=[];total=0
   with opener(selected[1][2]) as f:
    while True:
     line=f.readline(1024*1024+1)
     if not line:break
     total+=len(line)
     if len(line)>1024*1024 or total>MAX_STREAM or len(events)>=100000:
      raise ValueError('Capture exceeds event/line size limit')
     events.append(parse(line))
  finally:archive.close()
 validate_stream(meta,events)
 return source,meta,events

def validate_stream(meta,events):
 if (meta.get('schema')!='shadowrun.rs1.observation.v1' or meta.get('version') not in ('RS1','RP1','RP1a')
     or meta.get('rank_updates') is not False or meta.get('authoritative_results') is not False):
  raise ValueError('Unsupported capture schema/version')
 if type(meta.get('events')) is not int or meta['events']!=len(events):raise ValueError('Event count mismatch')
 previous=-1.0
 for n,event in enumerate(events,1):
  t=event.get('elapsed_seconds')
  if (type(event.get('sequence')) is not int or event['sequence']!=n or type(t) not in (int,float)
      or not math.isfinite(t) or t<0 or t<=previous or not isinstance(event.get('snapshot'),dict)
      or event.get('kind') not in ('observation','heartbeat') or not isinstance(event.get('utc'),str)):
   raise ValueError('Malformed, reordered or missing event at sequence '+str(n))
  previous=t

def key(s):return s.get('native_game_id_bytes_hex'),s.get('mode'),s.get('map_path')
def score(s):
 teams=sorted(s.get('teams',[]),key=lambda x:x['index'])
 if [(t['index'],t['team_id_raw']) for t in teams]!=[(0,0),(1,1)]:raise ValueError('Unexpected teams')
 result=[t['score_raw'] for t in teams]
 if any(type(v) is not int or v<0 for v in result):raise ValueError('Invalid score')
 return result

def roster(s):
 rows=s.get('players',[])
 ids=[p['player_id_hex'] for p in rows]
 if (len(rows)>16 or len(set(ids))!=len(ids) or s.get('roster_ids_unique_nonzero') is not True
     or any(not isinstance(p,str) or not re.fullmatch('[0-9a-f]{16}',p) or int(p,16)==0 for p in ids)
     or any(type(p.get('team_raw')) is not int or p['team_raw'] not in (0,1) for p in rows)):
  raise ValueError('Invalid human roster')
 return {p['player_id_hex']:p['team_raw'] for p in rows}

def round_transition_gaps(events):
 # A narrowly identified reader gap, NOT generic permission to join episodes.
 # Keep the raw event in the archive and explicitly flag the inference in RX1.
 gaps={}
 for i in range(1,len(events)-1):
  e=events[i];s=e['snapshot'];a=events[i-1];b=events[i+1];before=a['snapshot'];after=b['snapshot']
  if s!={'status':'unavailable','reason':'stale_scoreboard_player_handle'}:continue
  try:
   identity=key(before)
   if (before.get('status')!='observed' or after.get('status')!='observed'
       or identity!=key(after) or identity[1] not in MODES
       or not isinstance(identity[0],str) or not re.fullmatch('[0-9a-f]{32}',identity[0])
       or int(identity[0],16)==0 or not isinstance(identity[2],str) or not identity[2]
       or before.get('manager_state_raw')!=7 or after.get('manager_state_raw')!=7
       or before.get('phase_raw')!=7 or after.get('phase_raw') not in (1,2)
       or before.get('winner_team_raw') not in (0,1) or after.get('winner_team_raw')!=255
       or not 0<b['elapsed_seconds']-a['elapsed_seconds']<=6):continue
   rounds=before.get('round_counter_raw')
   if (type(rounds) is not int or rounds<1
       or any(x.get(k)!=rounds for x in (before,after) for k in ('round_counter_raw','session_round_counter_raw'))
       or score(before)!=score(after) or sum(score(before))!=rounds
       or not roster(before) or roster(before)!=roster(after)):continue
   gaps[e['sequence']]={'sequence':e['sequence'],'reason':s['reason'],
      'before_sequence':a['sequence'],'after_sequence':b['sequence'],
      'bracketing_span_seconds':round(b['elapsed_seconds']-a['elapsed_seconds'],3),
      'round_counter':rounds,'score':score(before),
      'interpretation':'bounded_scoreboard_gap_between_rounds'}
  except (KeyError,TypeError,ValueError):continue
 return gaps


def export(meta,events,source_hash):
 validate_stream(meta,events)
 gaps=round_transition_gaps(events)
 result={'schema':'shadowrun.rx1.export.v1','version':VERSION,'authoritative_results':False,'rank_updates':False,
  'rating_ready':False,'source_archive_sha256':source_hash,
  'capture':{k:meta[k] for k in ('run_id','version','platform','capture_scope','role_operator_selected','role_verified',
   'pid','process_creation_filetime','process_start_ticks','boot_id','service','sha256','started_utc','finished_utc',
   'stop_reason','error','rejected_samples','rejected_reasons') if k in meta},
  'source_trusted':False,'field_notes':FIELD_NOTES,
  'limitations':['Offline uploads are evidence, not authenticated ranked-server submissions.',
   'Native percentages retain scoreboard units. No rating weights or normalization applied.',
   'Counters may be cumulative: snapshots are never summed.',
   'Two matching reads cannot prove uninterrupted participation or atomic final results.'],
  'matches':[],'ignored_loading_or_inactive_events':0}
 current=None
 def finish(reason):
  nonlocal current
  if current is None:return
  es=current;current=None
  first,last=es[0],es[-1];terminal=[e for e in es if e['snapshot'].get('phase_raw')==9]
  point=terminal[-1] if terminal else last;s=point['snapshot'];k=key(s)
  issues=[]
  def issue(value):
   if value not in issues:issues.append(value)
  if meta.get('error'):issue('capture_error')
  if meta.get('rejected_samples',0):issue('capture_has_rejected_samples_without_per_sample_timestamps')
  if not terminal:issue('terminal_not_observed')
  if any(b['elapsed_seconds']-a['elapsed_seconds']>6 for a,b in zip(es,es[1:])):issue('observation_gap')
  armed=False;start=None;people=None;roster_changes=[];round_changes=[];previous_score=None;old_phase=None
  for i,e in enumerate(es):
   snap=e['snapshot'];phase=snap.get('phase_raw')
   try:
    values=score(snap)
    if (phase==2 and values==[0,0] and snap.get('round_counter_raw')==0
        and snap.get('session_round_counter_raw')==0 and snap.get('winner_team_raw')==255):armed=True
    if phase==3 and start is None and armed:
     people=roster(snap);start=e
    if start is not None:
     now=roster(snap)
     if now!=people:
      roster_changes.append({'sequence':e['sequence'],'utc':e['utc'],
       'removed_ids':sorted(set(people)-set(now)),'added_ids':sorted(set(now)-set(people)),
       'team_changed_ids':sorted(p for p in set(now)&set(people) if now[p]!=people[p])})
      issue('human_roster_changed');people=now
    if previous_score is not None and values!=previous_score:
     delta=[values[j]-previous_score[j] for j in (0,1)]
     valid=(phase==5 and old_phase==3 and delta in ([1,0],[0,1]))
     winner=delta.index(1) if valid else None
     if valid and snap.get('winner_team_raw')!=winner:valid=False
     round_changes.append({'sequence':e['sequence'],'score':values,'winner_team_raw':snap.get('winner_team_raw'),
       'single_round_transition_observed':valid})
     if not valid:issue('unvalidated_score_transition')
    previous_score=values;old_phase=phase
   except (KeyError,TypeError,ValueError):issue('invalid_match_context')
   if phase==9:break # Post-match exits do not become in-play departures.
  if start is None:issue('play_start_not_observed')
  terminal_score=None;winner=None
  try:
   selected_score=score(s)
   if terminal:
    terminal_score=selected_score;winner=s.get('winner_team_raw')
    if winner not in (0,1) or selected_score[winner]<=selected_score[1-winner]:issue('winner_score_inconsistent')
    outcomes={(tuple(score(e['snapshot'])),e['snapshot'].get('winner_team_raw'),e['snapshot'].get('round_counter_raw')) for e in terminal}
    if len(outcomes)>1:issue('terminal_outcome_changed')
  except (KeyError,TypeError,ValueError):selected_score=None;issue('invalid_terminal_score')
  board=s.get('scoreboard');humans=[];bots=[]
  if not isinstance(board,dict):issue('scoreboard_missing');board={}
  if board.get('native_producer_enabled') is not True:issue('native_scoreboard_producer_disabled')
  if board.get('roster_ids_without_matching_stats'):issue('human_stats_missing')
  if board.get('excluded'):issue('native_excluded_rows_present')
  for p in board.get('players',[]):
   row={n:p.get(n) for n in ('player_id_hex','entity_handle_hex','native_type','bot','team_index','team_id_raw',
                            'roster_match','name','source_words_u32','scoreboard_values')}
   row['rating_ready']=False
   if p.get('bot') is True:bots.append(row)
   else:
    humans.append(row)
    if p.get('roster_match')!='matched':issue('human_stat_identity_unresolved')
  if bots:issue('bots_present_test_match')
  per_team={'2v2':2,'5v5':5,'6v6':6,'7v7':7,'8v8':8}.get(meta.get('ranked_format'),4)
  if len(humans)!=2*per_team or [sum(p.get('team_index')==i for p in humans) for i in (0,1)]!=[per_team]*2:
   issue({2:'not_four_humans_two_per_team',4:'not_eight_humans_four_per_team',5:'not_ten_humans_five_per_team',6:'not_twelve_humans_six_per_team',7:'not_fourteen_humans_seven_per_team',8:'not_sixteen_humans_eight_per_team'}[per_team])
  issue('ranked_instance_and_expected_roster_not_bound')
  issue('source_not_authenticated_ranked_submission')
  if meta.get('capture_scope')=='local_process':issue('local_role_is_operator_selected')
  record={'observation_id':digest([VERSION,source_hash,k,first['sequence']]),
   'native_game_id':k[0],'mode_native':k[1],'mode_display':MODES[k[1]],'map_path':k[2],
   'status':'terminal_observed' if terminal else 'incomplete','rating_ready':False,
   'terminal_score':terminal_score,'last_observed_score':selected_score,'winner_team_raw':winner,
   'round_counter_raw':s.get('round_counter_raw'),'first_sequence':first['sequence'],'last_sequence':last['sequence'],
   'selected_stats_sequence':point['sequence'],'selected_stats_utc':point['utc'],
   'play_start_sequence':start['sequence'] if start else None,'terminal_samples':len(terminal),
   'terminal_observation_span_seconds':round(terminal[-1]['elapsed_seconds']-terminal[0]['elapsed_seconds'],3) if terminal else 0,
   'closed_by':reason,'review_flags':issues,'human_roster_changes':roster_changes,'score_changes':round_changes,
   'humans':humans,'bots':bots,'missing_human_stat_ids':board.get('roster_ids_without_matching_stats',[]),
   'native_excluded_rows':board.get('excluded',[])}
  bridged=[v for n,v in gaps.items() if first['sequence']<n<last['sequence']]
  if bridged:
   record['round_transition_read_gaps']=bridged
   issue('bounded_scoreboard_gap_between_rounds')
  result['matches'].append(record)
 for event in events:
  if current and event['sequence'] in gaps:continue
  snap=event['snapshot'];k=key(snap);phase=snap.get('phase_raw')
  valid=(snap.get('status')=='observed' and k[1] in MODES and isinstance(k[0],str)
         and re.fullmatch('[0-9a-f]{32}',k[0]) and int(k[0],16)!=0 and isinstance(k[2],str) and bool(k[2]))
  if not valid or phase==0:
   finish('loading_or_session_unavailable');result['ignored_loading_or_inactive_events']+=1;continue
  if current and (key(current[-1]['snapshot'])!=k or (current[-1]['snapshot'].get('phase_raw')==9 and phase!=9)):
   finish('identity_changed_or_terminal_phase_ended')
  if current is None:current=[]
  current.append(event)
 finish('capture_ended')
 seen={}
 for match in result['matches']:
  k=(match['native_game_id'],match['mode_native'],match['map_path']);seen.setdefault(k,[]).append(match)
 for matches in seen.values():
  if len(matches)>1:
   for match in matches:match['review_flags'].append('native_identity_reused_in_capture')
 return result

def save_export(report,folder):
 folder=Path(folder);folder.mkdir(parents=True,exist_ok=True)
 path=folder/('RX1-'+report['source_archive_sha256']+'.json')
 data=(json.dumps(report,indent=2,ensure_ascii=False,allow_nan=False)+'\n').encode()
 if path.exists():
  if path.read_bytes()!=data:raise ValueError('Existing export differs; it was preserved: '+str(path))
  return path,'already exported'
 with path.open('xb') as f:f.write(data)
 return path,'exported'

def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument('archives',nargs='+');parser.add_argument('--output',default=str(Path(__file__).resolve().parent/'Results'))
 args=parser.parse_args();failed=False
 for archive in args.archives:
  try:
   source,meta,events=load_archive(archive);report=export(meta,events,source);path,status=save_export(report,args.output)
   print(status+': '+str(path))
   for m in report['matches']:print('  '+m['mode_display']+' '+m['status']+' score='+str(m['terminal_score'])+' humans='+str(len(m['humans']))+' bots='+str(len(m['bots'])))
  except Exception as exc:failed=True;print('FAILED '+str(archive)+': '+str(exc),file=sys.stderr)
 print('No ranks updated. Exports remain untrusted observations.')
 return int(failed)
if __name__=='__main__':sys.exit(main())
