"""RI3 two-account diagnostic instance. No public service or firewall mutation."""
import argparse,fcntl,json,os,pwd,re,select,shutil,signal,socket,stat,struct,subprocess,sys,tarfile,time
from pathlib import Path
import lifecycle as life
import preflight
import resource_check
import wire_observer
import instance_results
import single_match
import live_delivery
import assigned_results
import ready_capture
import match_assignment
import shared_assets

SERVER=('192.0.2.10',3075)
PORTS={11000,11010}
PAYLOAD=Path(__file__).resolve().parent

def tag_for(run_id):
 life.unit_name(run_id)
 return 0x70000000|(int(run_id[:8],16)&0x0fffffff)

def request_stop(run_id):
 unit=life.unit_name(run_id);root=life.BASE/run_id
 life.require(os.geteuid()==0 and root.is_dir() and not root.is_symlink(),'Expected existing RI3 run')
 life.require((root/'RI3-MARKER').read_text()==run_id,'RI3 marker mismatch')
 fd=os.open(root/'STOP',os.O_CREAT|os.O_WRONLY|os.O_NOFOLLOW,0o600);os.close(fd)
 life.stop_test(unit)
 print('Only this RI3 test unit stopped. The original window will collect its report.',flush=True)

def parse_directory(data):
 life.require(len(data)>=16,'Directory reply truncated')
 magic,version,count,flags=struct.unpack_from('<4I',data)
 life.require(magic==0x32445253 and version==2 and count<=16 and len(data)>=16+192*count,'Unexpected directory protocol')
 rows=[]
 for i in range(count):
  row=data[16+i*192:16+(i+1)*192]
  rows.append({'session_id':row[20:28].hex(),'owner_tag':struct.unpack_from('<I',row,88)[0],
               'ip':socket.inet_ntoa(row[12:16]),'port':struct.unpack_from('>H',row,16)[0],
               'name':row[92:112].split(b'\0',1)[0].decode('utf-8','replace'),
               'filled':struct.unpack_from('<I',row,112)[0],
               'capacity':struct.unpack_from('<I',row,4)[0]})
 return rows

def verify_session_identity(row,rows,tag):
 sid=bytes.fromhex(row['session_id'])
 life.require(len(sid)==8 and sid[:5]==b'\x55'+struct.pack('<I',tag) and int.from_bytes(sid[5:],'little')>0,
              'Ranked locator did not use its assigned unique identity')
 life.require(sum(r['session_id']==row['session_id'] for r in rows)==1,
              'Another directory row has the ranked session ID')
 return True

def query_directory():
 packet=struct.pack('<4I',0x31445253,2,2,0)+bytes(208)
 with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
  sock.settimeout(2);sock.connect(SERVER);sock.send(packet)
  return parse_directory(sock.recv(65535))

def check_unused_ports(ports=None):
 ports=PORTS if ports is None else ports
 # Read all sockets first, including other users, then briefly reserve both.
 used=set()
 for name in ('udp','udp6','tcp','tcp6'):
  for row in preflight.udp_rows((Path('/proc/net')/name).read_text()):used.add(row['port'])
 life.require(not ports&used,'Assigned game ports are already in use')
 sockets=[]
 try:
  for port in sorted(ports):
   sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);sockets.append(sock);sock.bind(('0.0.0.0',port))
 finally:
  for sock in sockets:sock.close()

def key_file_check():
 path=Path('/etc/shadowrun-admission.env');info=path.lstat()
 life.require(stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_mode&0o077==0,'Expected private root-owned admission environment file')
 # Content deliberately not read, copied, printed, or archived by controller.

def verify_game(pid,root,before):
 life.require(os.readlink('/proc/'+str(pid)+'/ns/net')==before['network_namespace'],'Unexpected test network namespace')
 env=preflight.selected_environment((Path('/proc')/str(pid)/'environ').read_bytes())
 life.require(env.get('WINEPREFIX')==str(root/'wine'),'Test Wine prefix mismatch')
 life.require(Path('/proc/'+str(pid)+'/cwd').resolve()==root/'game','Test game directory mismatch')
 mapped=preflight.mapped_binaries(pid)
 life.require(mapped=={'shadowrun.exe':root/'game/Shadowrun.exe','xlive.dll':root/'game/xlive.dll'},'Test game loaded unexpected binaries')
 ports=preflight.socket_inventory(pid)['game_udp_sockets']
 life.require(not {1000,1010}&{p['port'] for p in ports},'Test game bound public native ports')
 return ports

def loader_status(pid,root,proc=Path('/proc')):
 # Read only the one selected setting; never report raw environment.
 raw=(proc/str(pid)/'environ').read_bytes()
 setting=next((v.split(b'=',1)[1].decode('utf-8','replace') for v in raw.split(b'\0') if v.startswith(b'WINEDLLOVERRIDES=')), '')
 paths=set()
 for line in (proc/str(pid)/'maps').read_text().splitlines():
  fields=line.split(None,5)
  if len(fields)==6:paths.add(fields[5].replace('\\040',' '))
 expected=str(root/'game/dinput8.dll')
 mods=sorted(p for p in paths if p.startswith(str(root/'game')+'/') and (p.lower().endswith('.asi') or Path(p).name.lower() in ('dinput8.dll','srs_shadowrun.dll')))
 return {'override':setting[:200],'loaded_modules':mods,'verified':setting=='dinput8=n,b' and expected in paths}

def capture_startup_window(unit,root,output,proc=Path('/proc')):
 """Read the test's own X display only. No attach, pause or public-display capture."""
 members=life.unit_members(unit)
 pid=preflight.locate_game('/system.slice/'+unit)
 life.require(pid in members,'Snapshot game is outside test unit')
 raw=(proc/str(pid)/'environ').read_bytes()
 env={}
 for field in raw.split(b'\0'):
  key,sep,value=field.partition(b'=')
  if sep and key in (b'DISPLAY',b'XAUTHORITY',b'WINEPREFIX'):env[key.decode()]=value.decode()
 life.require(env.get('WINEPREFIX')==str(root/'wine'),'Snapshot prefix mismatch')
 display=env.get('DISPLAY','');life.require(re.fullmatch(r':\d+(?:\.0)?',display),'Invalid test display')
 xvfb=False
 for member in members:
  try:args=(proc/str(member)/'cmdline').read_bytes().decode().split('\0')
  except FileNotFoundError:continue
  if args and Path(args[0]).name=='Xvfb' and display.split('.')[0] in args:xvfb=True
 life.require(xvfb,'No matching Xvfb in test unit')
 target=root/'startup.ppm'
 result=subprocess.run(['/usr/bin/nsenter','--target',str(pid),'--mount','--','/usr/bin/python3',str(root/'window_snapshot.py'),str(target)],
                       env={'PATH':'/usr/bin:/bin','DISPLAY':display,'XAUTHORITY':env.get('XAUTHORITY','')},
                       stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=12)
 life.require(result.returncode==0 and target.is_file() and not target.is_symlink() and target.stat().st_size<=8*1024*1024,'Test display capture unavailable')
 shutil.copyfile(target,output/'startup.ppm')
 return 'startup.ppm'

def install_ranked_executable(root):
    import tempfile
    cache = Path('/var/lib/shadowrun-rpp2/Shadowrun-IR1.exe')
    target = root/'game'/'Shadowrun.exe'
    life.require(root.parent == life.BASE and re.fullmatch('[0-9a-f]{32}', root.name)
                 and root.resolve() == root and (root/'game').resolve() == root/'game',
                 'Expected isolated ranked game directory')
    info = target.lstat()
    life.require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, 'Unexpected cloned executable')
    for alias in target.parent.iterdir():
        if alias.name.casefold() == 'shadowrun.exe':
            life.require(alias.resolve() == target, 'Ambiguous cloned executable name')
    life.require(not cache.is_symlink() and cache.is_file(), 'Ranked executable cache unavailable')
    with tempfile.NamedTemporaryFile(dir=root, delete=False) as stream:
        staged = Path(stream.name)
    try:
        shutil.copyfile(cache, staged)
        life.require(preflight.sha(staged) == instance_results.RANKED_EXE_HASH, 'Ranked executable checksum differs')
        os.chown(staged, info.st_uid, info.st_gid)
        os.chmod(staged, stat.S_IMODE(info.st_mode))
        os.replace(staged, target)
    finally:
        staged.unlink(missing_ok=True)


def install_runtime_helpers(root):
 # The root controller uses umask077. Explicit modes are required for the
 # separate shadowrun service user, including imported Python modules.
 for name in ('runner.py','resource_trace.py','window_snapshot.py'):
  target=root/name
  life.require(not target.exists() and not target.is_symlink(),'Unexpected runtime helper target')
  shutil.copyfile(PAYLOAD/name,target)
  target.chmod(0o644)
  life.require(stat.S_IMODE(target.stat().st_mode)==0o644,'Runtime helper mode mismatch')


def execute(run_id,output=None,share_resources=False):
 life.require(os.geteuid()==0,'Run as root on the VPS')
 unit=life.unit_name(run_id);root=life.BASE/run_id;tag=tag_for(run_id)
 slot=None
 if (PAYLOAD/'slot.json').exists():
  import slot_config
  slot=slot_config.load(PAYLOAD/'slot.json',run_id)
 ports_selected={slot['game_port'],slot['secondary_port']} if slot else PORTS
 game_port=slot['game_port'] if slot else 11000
 server_name=slot['name'] if slot else 'RI3 Private Test'
 report={'version':'RD2','run_id':run_id,'unit':unit,'owner_tag':format(tag,'08X'),
         'infrastructure_passed':False,'gameplay_verified':False,'rank_updates':False}
 series=None
 lock=None;created=False;attempted=False;before=None;observer=None;results=None;completion=None;delivery_session=None
 try:
  assignment=match_assignment.make(run_id,match_assignment.load(PAYLOAD/'roster.json'))
  life.require(assignment['roster']['mode'] in ('ranked','ranked_2v2','ranked_5v5','ranked_6v6','ranked_7v7','ranked_8v8'),'RL1 requires ranked mode')
  report['assignment']=assignment
  if slot:report['instance_slot']=slot
  report['allowed_player_ids']=[p['player_id_hex'] for p in assignment['roster']['players']]
  capacity=len(report['allowed_player_ids'])
  life.BASE.mkdir(mode=0o711,exist_ok=True);info=life.BASE.lstat()
  life.require(stat.S_ISDIR(info.st_mode) and info.st_uid==0 and info.st_mode&0o022==0,'Unexpected test parent')
  life.BASE.chmod(0o711)
  lock=os.open(life.BASE/('controller-'+str(game_port)+'.lock'),os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
  fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
  before=life.public_snapshot();account=pwd.getpwnam('shadowrun')
  life.require(account.pw_uid==(Path('/proc')/str(before['pid'])).stat().st_uid,'Public game user mismatch')
  life.require(life.state(unit)['LoadState']=='not-found' and not root.exists(),'Test run already exists')
  key_file_check();check_unused_ports(ports_selected)
  report['resource_comparison']=shared_assets.verified(life.PUBLIC_GAME/'Resources') if share_resources else resource_check.collect()
  rows=query_directory();life.require(all(r['owner_tag']!=tag for r in rows),'Generated test identity already listed')
  report['public_listing_before']=[r for r in rows if r['port']==1000]
  hashes=json.loads((PAYLOAD/'binary-hashes.json').read_text());expected=hashes['xlive.dll']
  life.require(preflight.sha(PAYLOAD/'xlive.dll')==expected,'RI3 DLL package hash mismatch')
  total=(shared_assets.private_game_bytes(life.PUBLIC_GAME,life.skip_name)+life.tree_plan(life.PUBLIC_PREFIX,True)[0]) if share_resources else sum(life.tree_plan(p,True)[0] for p in (life.PUBLIC_GAME,life.PUBLIC_PREFIX))
  life.require(shutil.disk_usage(life.BASE).free>total+life.GiB,'Insufficient disk for temporary copies')
  life.require(life.available_memory()>2*life.GiB,'Need 2 GiB available RAM for this test')
  root.mkdir(mode=0o700);created=True;(root/'RI3-MARKER').write_text(run_id)
  # Non-secret run identity: root creates this under umask077, but the
  # unit's unprivileged ExecStop must read it. Keep root ownership, read only.
  (root/'RI3-MARKER').chmod(0o444)
  copy_started=time.monotonic()
  print('Resources shared read-only; copying private runtime and Wine profile...' if share_resources else 'Copying game files and the Wine profile...',flush=True)
  report['asset_copy']=life.copy_tree(life.PUBLIC_GAME,root/'game',account.pw_uid,account.pw_gid,True,share_resources=True) if share_resources else life.copy_tree(life.PUBLIC_GAME,root/'game',account.pw_uid,account.pw_gid,True)
  life.copy_tree(life.PUBLIC_PREFIX,root/'wine',account.pw_uid,account.pw_gid)
  report['private_copy_seconds']=round(time.monotonic()-copy_started,3)
  report['estimated_private_copy_bytes']=total
  report['wine_drive_links']={p.name:os.readlink(p) for p in (root/'wine/dosdevices').glob('*') if p.is_symlink()}
  print('Game copy verification complete; preparing isolated launch.',flush=True)
  life.require(life.public_stable(before),'Public process/configuration changed during preparation')
  life.require(preflight.sha(root/'game/Shadowrun.exe')==before['hashes']['shadowrun.exe'] and preflight.sha(root/'game/xlive.dll')==before['hashes']['xlive.dll'],'Copied baseline mismatch')
  if slot:life.isolated_config(root,account.pw_uid,account.pw_gid,capacity,slot=slot)
  else:life.isolated_config(root,account.pw_uid,account.pw_gid,capacity)
  dll=root/'game/xlive.dll';life.require(not dll.is_symlink(),'Unexpected cloned DLL symlink')
  shutil.copyfile(PAYLOAD/'xlive.dll',dll)
  life.require(preflight.sha(dll)==expected,'Copied RI3 DLL mismatch')
  install_ranked_executable(root)
  install_runtime_helpers(root)
  os.chown(root,account.pw_uid,account.pw_gid)
  life.require(not (root/'STOP').exists(),'Stop requested during preparation')
  check_unused_ports(ports_selected);attempted=True
  print('Starting '+server_name+' on UDP '+str(sorted(ports_selected))+'. Public server remains running.',flush=True)
  if slot:life.command(life.launch_command(run_id,root,account,assignment,share_resources=share_resources,slot=slot))
  else:life.command(life.launch_command(run_id,root,account,assignment,share_resources=True) if share_resources else life.launch_command(run_id,root,account,assignment))
  start=time.monotonic();pid=None;listing=None
  while time.monotonic()-start<100:
   life.require(not (root/'STOP').exists(),'Stop requested during startup')
   state=life.state(unit)
   report['startup_unit']=state
   life.require(state.get('ActiveState') not in ('failed','inactive') and state['LoadState']!='not-found','RI3 game exited before ready')
   try:
    candidate=preflight.locate_game(state['ControlGroup']);ports=verify_game(candidate,root,before)
    if share_resources:report['shared_resource_mount_verified']=shared_assets.verify_mount(candidate,root,life.PUBLIC_GAME/'Resources')
   except (ValueError,FileNotFoundError) as exc:
    report['startup_wait']=str(exc)[:300];time.sleep(2);continue
   report['last_test_pid']=candidate;report['last_owned_ports']=ports
   report['loader']=loader_status(candidate,root)
   if not report['loader']['verified']:
    report['startup_wait']='waiting for native dinput8 loader';time.sleep(2);continue
   report['startup_wait']='waiting for native ports'
   if ports_selected.issubset({p['port'] for p in ports}):
    report['ports_verified']=True;report['startup_wait']='waiting for directory listing'
    try:rows=query_directory()
    except (OSError,RuntimeError) as exc:
     report['directory_query_error']=type(exc).__name__;time.sleep(2);continue
    report['last_directory_rows']=rows
    matches=[r for r in rows if r['owner_tag']==tag]
    report['matching_directory_rows']=matches
    life.require(len(matches)<=1,'Ambiguous test directory identity')
    if matches and matches[0]['port']==game_port and matches[0]['name']==server_name and matches[0]['capacity']==capacity:
     verify_session_identity(matches[0],rows,tag)
     report['session_identity_verified']=True
     pid=candidate;listing=matches[0];break
   time.sleep(2)
  life.require(pid is not None,'RI3 startup timed out: '+report.get('startup_wait','unknown stage'))
  report['assignment_environment_verified']=match_assignment.verify_runtime(pid,assignment)
  life.require(life.public_stable(before),'Public process/configuration changed during startup')
  ticks=preflight.ticks(pid)
  report.update(test_pid=pid,test_ticks=ticks,test_ports=ports,listing=listing,public_before=before,startup_verified=True)
  if slot and slot.get('match_settings',{}).get('series',{}).get('root') == run_id:
   from series_session import Series
   series=Series(report,slot,output,root)
   series.open_map()
  else:
   results=ready_capture.Capture(pid,ticks,root,unit,output,run_id)
   results.meta['assignment']=assignment
   results.start()
   delivery_session=live_delivery.Session(run_id,results.meta)
   completion=single_match.Lifecycle(results,report,output,root,saver=delivery_session,require_delivery=True)
  observer=wire_observer.Observer(tag,ports=ports_selected) if slot else wire_observer.Observer(tag)
  print('\nREADY: join '+server_name+' from the server browser on the PC FIRST.',flush=True)
  print('Assigned teams for this run (0 = RNA, 1 = Lineage):',flush=True)
  for player in assignment['roster']['players']:print('  '+player['player_id_hex']+' -> '+('RNA' if player['team']==0 else 'Lineage'),flush=True)
  print(f'Join all {capacity} assigned accounts and ready each manually.',flush=True)
  print('Play a COMPLETE match through the final match-results screen, not just one round.',flush=True)
  print('At match end, wait for independent result delivery and automatic closure. Screenshots are optional.',flush=True)
  print('Keep this window open. Enter aborts the test early; it is not needed after a normal finish.',flush=True)
  print('Best of 3: stay in this server between maps.' if series else 'Auto-stop: 60 minutes.',flush=True)
  until=time.monotonic()+(10800 if series else 3600);last_check=0;samples=[]
  report['stop_reason']='test-time-limit'
  while time.monotonic()<until:
   if (root/'STOP').is_file():report['stop_reason']='stop-command';break
   readable,_,_=select.select([sys.stdin,observer],[],[],0.25)
   if observer in readable:observer.drain()
   if series:
    reason=series.poll()
    if reason:
     report['stop_reason']=reason;break
   else:
    results.poll()
    if completion.poll():
     report['stop_reason']='single-match-delivered-grace-complete';break
    if completion.summary.get('stop_for_review'):
     report['stop_reason']='result-review-required';break
   if sys.stdin in readable:
    line=sys.stdin.readline()
    report['stop_reason']='manual-enter' if line else 'input-closed'
    break
   if time.monotonic()-last_check>=15:
    state=life.state(unit)
    life.require(state.get('ActiveState')=='active','Test unit exited during observation')
    life.require(preflight.ticks(pid)==ticks,'Test game exited or restarted')
    life.require(life.public_stable(before),'Public process/configuration changed during test')
    try:samples.extend(r for r in query_directory() if r['owner_tag']==tag)
    except (OSError,RuntimeError):report['directory_poll_missed']=True
    last_check=time.monotonic()
  report['listing_samples']=samples[-60:]
  report['infrastructure_passed']=True
 except Exception as exc:
  report['error_type']=type(exc).__name__
  report['error']=str(exc) if isinstance(exc,RuntimeError) else 'Inspect stage printed above; send this report.'
  print('RI3 stopped: '+report['error_type']+' - '+report['error'],flush=True)
 finally:
  if series is not None:
   results=getattr(series,'capture',None)
   completion=getattr(series,'completion',None)
   delivery_session=getattr(series,'delivery',None)
  if completion is not None:report['single_match_lifecycle']=completion.summary
  if delivery_session is not None:
   try:delivery_session.close(output)
   except Exception as exc:
    report['delivery_cleanup_error']=type(exc).__name__+': '+str(exc)
    report['infrastructure_passed']=False
   report['result_delivery']=delivery_session.summary
  if results is not None:
   try:
    report['results_capture']=results.finish(report.get('stop_reason','error'),report.get('error'))
    if not report['results_capture']['capture_ok']:report['infrastructure_passed']=False
   except Exception as exc:
    report['results_capture_error']=type(exc).__name__+': '+str(exc)
    report['infrastructure_passed']=False
  if observer is not None:
   try:
    capture=observer.finish()
    life.require(output is not None,'Missing relay capture destination')
    (output/'relay-metadata.json').write_text(json.dumps(capture,separators=(',',':'))+'\n')
    report['relay_capture']={k:v for k,v in capture.items() if k not in ('events','admission_events')}
    report['relay_capture']['file']='relay-metadata.json'
   except Exception as exc:
    report['relay_capture_error']=type(exc).__name__;report['infrastructure_passed']=False
  if attempted:
   try:report['test_unit_before_stop']=life.state(unit)
   except Exception:report['unit_state_read_failed']=True
   if output is not None and not report.get('startup_verified'):
    try:report['startup_window']=capture_startup_window(unit,root,output)
    except Exception as exc:report['startup_window_error']=type(exc).__name__
   try:report['test_stopped']=life.stop_test(unit)
   except Exception as exc:
    report['test_stopped']=False;report['cleanup_error']=type(exc).__name__
    report['manual_stop']='systemctl stop '+unit
   try:
    report['test_unit']=life.state(unit)
    log=life.command(['journalctl','-u',unit,'--no-pager','-n','50','-o','cat'],check=False).stdout
    log=re.sub(r'(?i)(SHADOWRUN_ADMISSION_KEY\s*=)\S+',r'\1[redacted]',log)
    report['shutdown_helper_verified']='RQ5 private Wine shutdown completed' in log
    report['shutdown_forced_kill_observed']='with signal SIGKILL' in log or "timed out. Killing." in log
    report['unit_diagnostic']=re.sub(r'\b[0-9A-Fa-f]{64}\b','[redacted-hex]',log)[-16000:]
   except Exception:report['unit_diagnostic_failed']=True
  if created:
   if attempted and report.get('test_stopped'):
    try:
     report['retained_match_logs'] = life.retain_match_logs(root, account.pw_uid)
    except (OSError, RuntimeError) as exc:
     report['match_log_retention_error'] = str(exc)
     print('Ranked match log retention failed:', exc, flush=True)
   try:
    # Performance diagnostics are best-effort and never change Elo validation.
    try:
     if output is not None:
      (output/'performance-timing.log').write_text('\n'.join(life.performance_logs(root))+'\n')
      report['performance_timing_file']='performance-timing.log'
    except Exception as exc:report['performance_timing_error']=type(exc).__name__
    report['filtered_game_log']=life.filtered_logs(root)
    report['readiness_log']=ready_capture.native_logs(root)
    if series:
     from series_session import gate_for_map
     report['readiness_log']=gate_for_map(report['readiness_log'],series.leg)
    if not report['readiness_log']['gate_observed']:report['infrastructure_passed']=False
    if output is not None:
     path=root/'resource-access.jsonl'
     if path.is_file() and not path.is_symlink():
      with path.open('rb') as inp, (output/'resource-access.jsonl').open('xb') as out:
       out.write(inp.read(1024*1024))
      report['resource_trace']='resource-access.jsonl'
   except Exception:report['log_collection_failed']=True
  if before is not None:
   try:report['public_unchanged']=life.public_stable(before)
   except Exception:report['public_unchanged']=False
  if created and (not attempted or report.get('test_stopped')):
   try:life.safe_remove(root,run_id);report['copy_removed']=True
   except Exception as exc:report['copy_removed']=False;report['cleanup_error']=type(exc).__name__
  if not all(report.get(k) for k in ('test_stopped','copy_removed','public_unchanged')):report['infrastructure_passed']=False
  report['results_intake']={'enabled':False,'reason':'RD2 independent diagnostic receiver; no ranked submissions or ratings'}
  if results is not None and output is not None:
   try:report['assigned_results']=assigned_results.finalize(output,report)
   except Exception as exc:
    report['assigned_results_error']=type(exc).__name__+': '+str(exc)
    report['infrastructure_passed']=False
  if lock is not None:os.close(lock)
 return report

def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument('--run-id',required=True);parser.add_argument('--output',type=Path);parser.add_argument('--stop',action='store_true')
 parser.add_argument('--share-resources',action='store_true')
 args=parser.parse_args();life.unit_name(args.run_id);os.umask(0o077)
 if args.stop:request_stop(args.run_id);return 0
 life.require(args.output is not None,'Missing report output directory')
 args.output.mkdir(mode=0o700,parents=True,exist_ok=False)
 def interrupted(number,frame):raise RuntimeError('Controller interrupted')
 for sig in (signal.SIGTERM,signal.SIGHUP,signal.SIGINT):signal.signal(sig,interrupted)
 report=execute(args.run_id,args.output,share_resources=args.share_resources)
 (args.output/'RD2-REPORT.json').write_text(json.dumps(report,indent=2)+'\n')
 lines=['Shadowrun RD2 live result delivery',
        'Infrastructure passed: '+str(report['infrastructure_passed']),
        'Public unchanged: '+str(report.get('public_unchanged')),
        'Temporary game stopped: '+str(report.get('test_stopped')),
        'Temporary copy removed: '+str(report.get('copy_removed')),
        'Readiness capture OK: '+str(report.get('results_capture',{}).get('capture_ok')),
        'Native gate observed: '+str(report.get('readiness_log',{}).get('gate_observed')),
        'Native start committed: '+str(report.get('readiness_log',{}).get('start_committed')),
        'Complete diagnostic matches: '+str(report.get('assigned_results',{}).get('complete_diagnostic_matches',0)),
        'Single-match lifecycle: '+str(report.get('single_match_lifecycle',{}).get('state')),
        'No ranked results submitted or ranks updated.']
 if report.get('assigned_results_error'):lines.append('Result export error: '+report['assigned_results_error'])
 for match in report.get('assigned_results',{}).get('matches',[]):
  lines.append('Match: '+match['status']+'; final score='+str(match['terminal_score'])+'; review flags='+', '.join(match['review_flags']))
 if report.get('error'):lines.append('Error: '+report['error'])
 if report.get('results_intake',{}).get('error'):lines.append('Inbox: '+report['results_intake']['error'])
 if report.get('manual_stop'):lines.append('Cleanup needs attention: '+report['manual_stop'])
 (args.output/'RD2-REPORT.txt').write_text('\n'.join(lines)+'\n')
 archive=args.output.with_suffix('.tar.gz')
 with tarfile.open(archive,'x:gz') as tar:
  for name in ('RD2-REPORT.json','RD2-REPORT.txt','performance-timing.log','startup.ppm','resource-access.jsonl','relay-metadata.json','ready-observations.jsonl','READY-SUMMARY.json','scoreboard-capture.tar.gz','match-observations.json','ASSIGNED-RESULTS.json'):
   if (args.output/name).is_file():tar.add(args.output/name,arcname=name)
  if (args.output/'delivery').is_dir():tar.add(args.output/'delivery',arcname='delivery')
  for folder in sorted(args.output.glob('final-result-*')):
   if folder.is_dir():tar.add(folder,arcname=folder.name)
 print('\n'.join(lines),flush=True);print('DONE: '+str(archive),flush=True)
 return 0 if report.get('result_delivery',{}).get('receiver_acknowledged') and report.get('stop_reason')=='single-match-delivered-grace-complete' and report['infrastructure_passed'] and report.get('results_capture',{}).get('capture_ok') and report.get('readiness_log',{}).get('gate_observed') else 1

if __name__=='__main__':raise SystemExit(main())
