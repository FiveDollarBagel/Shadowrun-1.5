"""Replay the two native displays and host expiry using the exact launcher DLL.
python test_shipping_clock.py Shadowrun.exe xlive.dll VERSION-clock.json
"""
import json,hashlib
from pathlib import Path
import sys
source=Path(__file__).with_name('test_clock.py').read_text()
exec(source[:source.index('host,guest=VM')])
mapping=json.loads(Path(sys.argv[3]).read_text())
assert hashlib.sha256(client.read_bytes()).hexdigest()==mapping['sha256']
r={k:D+v for k,v in mapping['rvas'].items()}
current='round_clock_score' in r
mode=H+0xb000;manager=G+0x153e520
exec(source[source.index('def d(vm,'):source.index('for machine in (host,guest):')])
for is_host in (True,False):
 v=VM(client);v.u.mem_map(0,4096);v.mem(G+0x323650,b'\x31\xc0\xc3')
 for n,value in [('round_clock_base',G),('g_fov_base',G),('g_online_host_active',int(is_host)),('g_host_sid_valid',int(is_host)),('rules_poll_active',1),('rules_guest_sid.0',123),('rules_guest_sid.1',456)]:
  v.w(r[n],value)
 v.w(r['rules_owner_bits' if is_host else 'rules_guest_bits'],1<<17)
 v.mem(r['rules_host' if is_host else 'rules_client']+40,struct.pack('<H',5))
 v.w(manager,G+0xb3b784);v.w(manager+0x68,7);v.w(manager+0xade,123);v.w(manager+0xae2,456)
 if current:v.w(r['rules_timer_session'],1)
 for site,name,cont,size in [(0x11db0b,'round_clock_read','round_read_cont',6),(0x5044f1,'round_clock_hud','round_hud_cont',6),(0x35fbd8,'round_clock_score','round_score_cont',6)]:
  if name in r:
   v.w(r[cont],G+site+size);v.mem(G+site,b'\xe9'+struct.pack('<i',r[name]-G-site-5)+b'\x90')
 for vt in (0xb486b4,0xb489a4,0xb48c84):
  for elapsed in (246,299,300,306):
   prepare(v,vt,elapsed);left=(300 if is_host or current else 240)-elapsed
   assert remaining(v)==left
   shown=max(0,left) if current else left
   assert scoreboard(v)==shown and hud(v)==(int(shown/60),shown-int(shown/60)*60)
   if is_host:assert expired(v)==(elapsed>=300)
 print('PASS exact shipping DLL',client.name,'host' if is_host else 'guest','native regulation, both displays and expired-boundary results')
