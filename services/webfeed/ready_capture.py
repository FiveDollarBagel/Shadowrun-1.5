"""RG5 read-only lobby and match capture (unchanged RG4 DLL), bound to the exact temporary process.
Manual Ready was confirmed against RG1 by Operator. No result submission.
"""
import json,time,os
from pathlib import Path
import instance_results as identity
import observer as rs
import lifecycle as life
from scoreboard import RETAINED_STATS_POLICY

class Capture:
 def __init__(self,pid,ticks,root,unit,output,run_id):
  self.pid,self.ticks,self.root,self.unit=pid,ticks,root,unit
  self.output=Path(output);self.mem=self.stream=None;self.next=0;self.last=-10;self.previous=None
  self.play_announced=False;self.terminal_announced=False;self.began=time.monotonic();self.count=0;self.bytes=0;self.rejected={};self.rejected_events=[]
  self.meta={'version':'RG6a','run_id':run_id,'hold_only':False,'rank_updates':False,'manual_ready_confirmed_in_rg1':True,'started_utc':rs.utc(),
             'retained_stats_policy':RETAINED_STATS_POLICY}
 def start(self):
  group=identity.check_identity(self.pid,self.ticks,self.root,self.unit)
  self.base,hashes=identity.verify_maps(self.pid,self.root)
  self.mem=rs.Memory(self.pid)
  life.require(self.mem.ticks==self.ticks,'Process changed opening readiness capture')
  rs.validate_image(self.mem,self.base)
  life.require(self.mem.read(self.base+0x38885f,8)==bytes.fromhex('e90c000000909090'),'RG4 second hold edge is not installed')
  call=self.mem.read(self.base+0x388625,5)
  life.require(call[0]==0xe8 and call!=bytes.fromhex('e886d8efff'),'RG4 lobby tick is not installed')
  edge=self.mem.read(self.base+0x3886e8,8)
  life.require(edge[0]==0xe9 and edge[5:]==bytes.fromhex('909090'),'RG4 final start recheck is not installed')
  ready_edge=self.mem.read(self.base+0x29e63d,6)
  life.require(ready_edge[0]==0xe9 and ready_edge[5]==0x90,'RG4 unready event hook is not installed')
  team_edge=self.mem.read(self.base+0x2851c0,7)
  life.require(team_edge[0]==0xe9 and team_edge[5:]==bytes.fromhex('9090'),'RG4 team assignment/lock hook is not installed')
  self.meta.update(pid=self.pid,process_start_ticks=self.ticks,unit=self.unit,control_group=group,sha256=hashes,image_base=self.base,boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip())
  self.stream=rs.open_exclusive(self.output/'ready-observations.jsonl')
  print('RG4: team lock, lobby gate and final start recheck verified; recording teams and readiness.',flush=True)
 def once(self):
  b=self.base;m=self.mem
  def word(a):return rs.u32(m.read(a,4))
  owner=b+0x153e520;netstate=word(owner+0x68)
  snap={'network_state':netstate,'players':[],'peers':[]}
  app=word(b+0xe77b7c)
  if app:
   snap['app_state_rva']=word(app+0xd4)-b;snap['pending_state_rva']=word(app+0xd8)-b
  if netstate!=7:return snap
  snap['countdown_active']=bool(m.read(owner+0xfc0,1)[0])
  state=word(word(owner+0xe28)+8)
  for kind,start,end,offset,stride,size in (('players',state+0x5c,state+0x68,0x50,0x54,0x190),('peers',state+0x18c,state+0x194,0xb8,0xbc,0xb30)):
   node=word(start);seen=set()
   while node!=end:
    if node in seen or len(seen)>=32:raise rs.InvalidSample('ready_container_cycle_or_limit')
    seen.add(node);obj=word(node+offset);raw=m.read(obj,size)
    row={'vtable_rva':rs.u32(raw)-b}
    if kind=='players':
     row.update(player_id_hex=f'{int.from_bytes(raw[0xa0:0xa8],"little"):016x}',peer_slot=rs.u32(raw,0xec),team_raw=rs.u32(raw,0x18c),name=rs.utf16(raw[0xf4:0x134]))
    else:
     row.update(connection_id_hex=raw[0x90:0x98].hex(),slot=rs.u32(raw,0xdc),native_ready=bool(rs.u32(raw,0xb28)&1),flags=rs.u32(raw,0xb28),load_state_raw=rs.u32(raw,0xb2c),local_raw=raw[0x1b0])
    snap[kind].append(row);node=word(node+stride)
  try:
   game=rs.ScoreboardReader(m,b).once()
   snap['game']=game
  except rs.InvalidSample as exc:
   snap['game']={'status':'unavailable','reason':str(exc)}
  return snap
 def poll(self,now=None):
  now=time.monotonic() if now is None else now
  if now<self.next:return
  self.next=now+1.0
  identity.check_identity(self.pid,self.ticks,self.root,self.unit)
  try:
   one=self.once();two=self.once()
   if one!=two:raise rs.InvalidSample('snapshot_changed')
   identity.check_identity(self.pid,self.ticks,self.root,self.unit)
  except rs.InvalidSample as exc:
   key=str(exc)
   life.require(len(self.rejected_events)<8000,'Rejected read event limit')
   self.rejected[key]=self.rejected.get(key,0)+1
   self.rejected_events.append({'reason':key,'after_sequence':self.count,'elapsed_seconds':round(now-self.began,3)})
   return
  # Capture character selection independently of the readiness/award evidence.
  try:
   _race_observe(self,one.get('game',{}))
  except Exception as exc:
   if not getattr(self,'_race_error_seen',False):
    print('Ranked race telemetry unavailable:',type(exc).__name__,str(exc)[:120],flush=True)
    self._race_error_seen=True
  if one==self.previous and now-self.last<5:return
  life.require(self.count<8000,'Readiness event limit')
  line=json.dumps({'sequence':self.count+1,'utc':rs.utc(),'elapsed_seconds':round(now-self.began,3),'snapshot':one},separators=(',',':'),allow_nan=False)+'\n'
  size=len(line.encode('utf-8'))
  life.require(size<=1024*1024 and self.bytes+size<=64*1024*1024,'Readiness capture size limit')
  self.stream.write(line);self.stream.flush()
  self.count+=1;self.bytes+=size;self.last=now;self.previous=one
  game=one.get('game',{})
  if game.get('status')=='observed' and game.get('phase_raw')==3 and not self.play_announced:
   self.play_announced=True
   print('RQ8: native match in progress',flush=True)
  if game.get('status')=='observed' and game.get('phase_raw')==9 and not self.terminal_announced:
   self.terminal_announced=True
   print('RQ8: native match complete',flush=True)
   print('RD2: native match-end phase observed. RD2 will deliver the result and close automatically after its results grace period. Keep this window open.',flush=True)
 def checkpoint(self,folder):
  # Same controller thread as poll: no concurrent writer or second memory reader.
  identity.check_identity(self.pid,self.ticks,self.root,self.unit)
  self.stream.flush();os.fsync(self.stream.fileno())
  folder=Path(folder);folder.mkdir(mode=0o700)
  raw=(self.output/'ready-observations.jsonl').read_bytes()
  life.require(len(raw)<=64*1024*1024,'Checkpoint capture size limit')
  (folder/'ready-observations.jsonl').write_bytes(raw)
  try:
   from map_label import read_map_name
   path,label=read_map_name(self.mem,self.base);self.meta.setdefault('map_labels', {})[path]=label
  except (ValueError,OSError,UnicodeError,rs.InvalidSample):pass
  meta=dict(self.meta,finished_utc=rs.utc(),stop_reason='terminal-checkpoint',
            events=self.count,rejected=dict(self.rejected),rejected_events=list(self.rejected_events),capture_ok=self.count>0)
  (folder/'READY-SUMMARY.json').write_text(json.dumps(meta,indent=2)+'\n')
  identity.check_identity(self.pid,self.ticks,self.root,self.unit)
 def finish(self,reason,error=None):
  if self.stream:self.stream.close()
  if self.mem:self.mem.close()
  self.meta.update(finished_utc=rs.utc(),stop_reason=reason,events=self.count,rejected=self.rejected,rejected_events=self.rejected_events,capture_ok=not error and self.count>0)
  if error:self.meta['error']=error
  (self.output/'READY-SUMMARY.json').write_text(json.dumps(self.meta,indent=2)+'\n')
  return self.meta

def native_logs(root):
 rows=[];truncated=False
 for path in sorted((root/'game').glob('Shadowrun_xlive_lan_trace_*.txt'))[:8]:
  if path.is_symlink():continue
  with path.open('rb') as stream:
   total=0
   while True:
    line=stream.readline(65536)
    if not line:break
    total+=len(line)
    if total>128*1024*1024:truncated=True;break
    if line.startswith(b'RG4 '):rows.append(line[:1000].decode('utf-8','replace').rstrip())
    if len(rows)>4096:rows=rows[-4096:];truncated=True
 return {'lines':rows,'truncated':truncated,'gate_observed':any(l.startswith('RG4 GATE ') for l in rows),'start_committed':any('start_committed=0x00000001' in l for l in rows)}

"""Optional telemetry imported by a ranked capture only after a stable gameplay sample."""
import json
import os
import re
import struct
import tempfile
import time
from pathlib import Path

ROOT = Path('/var/lib/shadowrun-ranked-webfeed/races')
RACES = ('Human', 'Dwarf', 'Elf', 'Troll')
VALID_ID = re.compile(r'[a-f0-9]{32}')


def read_selections(capture, game):
    base, memory = capture.base, capture.mem
    def word(address):
        return struct.unpack('<I', memory.read(address, 4))[0]

    manager = base + 0x153e520
    mode = word(base + 0xe7905c)
    if not mode or word(manager + 0x68) != 7 or word(mode + 0xa8) != 3:
        return {}
    native = game['native_game_id_bytes_hex']
    if memory.read(manager + 0xfb8 + 0xb8, 16).hex() != native:
        return {}
    first, last = struct.unpack('<II', memory.read(mode + 0x25c, 8))
    if not first or not 4 <= last-first <= 64 or (last-first) % 4:
        return {}
    definitions = struct.unpack('<' + 'I' * ((last-first)//4), memory.read(first, last-first))
    state = word(word(manager+0xe28)+8)
    node, end = word(state+0x5c), state+0x68
    seen, result = set(), {}
    expected = {p['player_id_hex']:p['team_raw'] for p in game['players']}
    assigned = {p['player_id_hex']:p['team'] for p in capture.meta['assignment']['roster']['players']}
    if len(expected) != len(game['players']):
        return {}
    while node != end:
        if node in seen or len(seen) >= 16:
            return {}
        seen.add(node)
        user, node = struct.unpack('<II', memory.read(node+0x50, 8))
        raw = memory.read(user, 0x1d8)
        vt, = struct.unpack_from('<I', raw)
        uid = '%016x' % struct.unpack_from('<Q', raw, 0xa0)[0]
        team, id_type = struct.unpack_from('<II', raw, 0x18c)
        rid, = struct.unpack_from('<I', raw, 0x1d4)
        if (vt != base+0xb3e2d8 or id_type != base+0xb3a73c or team not in (0,1)
                or uid in result or assigned.get(uid) != team or expected.get(uid) != team):
            continue
        if rid >= len(definitions) or word(definitions[rid]) != base+0xb48404:
            continue
        definition = definitions[rid]
        # Same decoded wide display-name pointer copied by the retail race menu.
        result[uid] = {'team':team, 'selectionId':rid, 'race':None}
        address = word(definition+0x38) ^ 0xaaaaaaaa
        if not 0x10000 <= address <= 0xfffeffff or address % 2:
            continue
        try:
            label = bytearray()
            for index in range(80):
                unit = memory.read(address+2*index, 2)
                if unit == bytes(2):
                    break
                label.extend(unit)
            else:
                continue
            text = label.decode('utf-16le')
        except Exception:
            # An unloaded display name should not discard the verified selection ID.
            continue
        text = re.sub(r'([a-z])([A-Z])',lambda m:m[1]+' '+m[2],text)
        words = re.findall(r'[a-z]+', text.casefold())
        matches = [name for name in RACES if name.lower() in words]
        if len(matches)==1:
            result[uid]['race']=matches[0]
    if (word(base+0xe7905c) != mode or word(mode+0xa8) != 3
            or memory.read(manager+0x1070, 16).hex() != native):
        return {}
    return result


def store(capture, game, rows, root):
    run, native = capture.meta['run_id'], game['native_game_id_bytes_hex']
    if not VALID_ID.fullmatch(run) or not VALID_ID.fullmatch(native) or native == '0'*32:
        return
    folder = root/run
    folder.mkdir(mode=0o700, exist_ok=True)
    path = folder/(native+'.json')
    doc = json.loads(path.read_bytes()) if path.exists() else {'run':run, 'native':native,'players':{},
             'map_path':game.get('map_path'), 'mode':game.get('mode'), 'firstObserved':time.time()}
    if (doc['run'],doc['native']) != (run,native):
        raise ValueError('Unexpected race capture identity')
    updated = False
    for uid, sample in rows.items():
        player = doc['players'].setdefault(uid, {'team':sample['team'],'selections':[]})
        if player['team'] != sample['team']:
            continue
        selection = {'id':sample['selectionId'], 'race':sample['race']}
        if selection not in player['selections']:
            player['selections'].append(selection)
            updated = True
    if updated:
        fd, name = tempfile.mkstemp(dir=folder)
        try:
            with os.fdopen(fd,'w') as stream:
                json.dump(doc,stream,separators=(',',':'))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(name,path)
            directory=os.open(folder,os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            Path(name).unlink(missing_ok=True)


def _race_observe(capture, game, root=ROOT):
    if game.get('status') != 'observed' or game.get('phase_raw') != 3:
        return
    now = time.monotonic()
    native = game.get('native_game_id_bytes_hex')
    previous, after = getattr(capture,'_next_race_sample',(None,0))
    if previous == native and now < after:
        return
    capture._next_race_sample = (native,now+3)
    rows = read_selections(capture, game)
    if not rows:
        return
    token = (game['native_game_id_bytes_hex'], rows)
    if getattr(capture,'_written_races',None) == token:
        return
    if rows == read_selections(capture, game):
        store(capture, game, rows, root)
        capture._written_races = token
