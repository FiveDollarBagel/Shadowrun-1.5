"""Verified retail MapList.ini indices; immutable supported pairs, no arbitrary INI input."""
import configparser,re
from pathlib import Path
MAPS=('Dig Site','Favela','Lobby','Maelstrom','Nerve Center','Pinnacle','Poco','Power Station','Temple Grounds')
ROWS=[(m,('Raid' if i in (0,6,7,8) else 'Extraction')) for i,m in enumerate(MAPS)]
ROWS += [(m,'Attrition') for m in MAPS]
ROWS += [(m+' (Small)','Attrition') for m in ('Poco','Lobby','Nerve Center')]
MODES=('Raid','Extraction','Attrition')
def require(ok,msg):
 if not ok:raise ValueError(msg)
def normalized(s):return re.sub(r'[^a-z0-9]','',s.lower())
def item(index):
 require(type(index) is int and 0<=index<len(ROWS),'Unsupported map/mode index')
 name,mode=ROWS[index];return {'index':index,'map':name,'mode':mode}
def pool(ids):
 require(isinstance(ids,list) and 1<=len(ids)<=21 and all(type(x) is int and 0<=x<21 for x in ids) and len(set(ids))==len(ids),'Choose at least one supported, unique map/mode combination')
 return sorted(ids)
def formatted(ids):
 ids=pool(ids);lines=[]
 for name in dict.fromkeys(x[0] for x in ROWS):
  modes=[mode for mode in MODES if any(ROWS[i]==(name,mode) for i in ids)]
  if modes:lines.append('- '+name.replace(' (Small)',' Small')+' | '+' - '.join(modes))
 return '\n'.join(lines)
def parse(text):
 require(isinstance(text,str) and len(text)<=3000,'Map list is too long')
 selected=[]
 for line in text.splitlines():
  line=line.strip().lstrip('-• ').strip()
  if not line:continue
  require(line.count('|')==1,'Use Map | Raid - Extraction - Attrition, one map per line')
  name,modes=[x.strip() for x in line.split('|')]
  require(bool(name) and bool(modes),'Every line needs a map and at least one mode')
  for mode in modes.split('-'):
   found=[i for i,(n,m) in enumerate(ROWS) if normalized(n)==normalized(name) and normalized(m)==normalized(mode.strip())]
   require(len(found)==1,'Unsupported combination: '+name+' | '+mode.strip())
   require(found[0] not in selected,'Duplicate map/mode combination: '+name+' | '+mode.strip())
   selected.append(found[0])
 return pool(selected)
def load_ini(path):
 path=Path(path);require(path.is_file() and not path.is_symlink() and path.stat().st_size<=262144,'Missing or unsafe native configuration')
 raw=path.read_bytes();text=raw.decode('utf-16') if raw.startswith((b'\xff\xfe',b'\xfe\xff')) else raw.decode('utf-8-sig')
 c=configparser.ConfigParser(interpolation=None,strict=True);c.read_string(text);return c
def section(c,name):
 found=[s for s in c.sections() if s.lower()==name.lower()];require(len(found)==1,'Missing/ambiguous native '+name+' section');return found[0]
def verify_maplist(path):
 c=load_ini(path);maps=c[section(c,'MAPLIST')];modes=c[section(c,'GAMETYPES')]
 require(maps.get('count')=='21','Unexpected native map catalog size')
 require(set(maps)=={'count',*[str(i) for i in range(21)]} and set(modes)=={str(i) for i in range(21)},'Unexpected native map catalog entries')
 for i,(name,mode) in enumerate(ROWS):require(maps[str(i)]==name and modes[str(i)]==mode,'Native map catalog differs at index '+str(i))
 return True
def initial_pool(path):
 c=load_ini(path);s=c[section(c,'MAPORDER')];count=int(s.get('count','0'))
 require(1<=count<=100,'Invalid native map rotation count')
 return pool(sorted({int(s[str(i)]) for i in range(count)}))
def settings(value):
 require(isinstance(value,dict) and set(value) in ({'code','map_index','pool_revision','pool'},{'code','map_index','pool_revision','pool','series'}),'Invalid match settings')
 require(type(value['code']) is int and 1<=value['code']<=99999999,'Invalid match number')
 require(type(value['pool_revision']) is int and 1<=value['pool_revision']<=2**31-1,'Invalid pool revision')
 require(pool(value['pool'])==value['pool'] and type(value['map_index']) is int and value['map_index'] in value['pool'],'Selected map is outside the frozen pool')
 if 'series' in value:
  series=value['series']
  require(isinstance(series,dict) and set(series)=={'root','leg','maps'},'Invalid series settings')
  leg_id(series['root'],series['leg'])
  maps=series['maps']
  require(isinstance(maps,list) and len(maps)==3 and all(type(i) is int and i in value['pool'] for i in maps)
          and len({ROWS[i][0] for i in maps})==3 and maps[series['leg']-1]==value['map_index'],'Invalid series map plan')
 return value
def server_name(value):return 'Ranked Match #'+f"{settings(value)['code']:04d}"
def apply_rotation(directory,selected):
 """Only called on an isolated instance's game/profile after copy verification."""
 directory=Path(directory);verify_maplist(directory/'MapList.ini');item(selected)
 path=directory/'DedicatedServer.ini';c=load_ini(path);s=section(c,'MAPORDER');c.remove_section(s);c.add_section(s)
 c[s]['Count']='1';c[s]['0']=str(selected)
 with path.open('w',encoding='utf-8',newline='\r\n') as f:c.write(f,space_around_delimiters=False)
 reread=load_ini(path);require(dict(reread[section(reread,'MAPORDER')])=={'count':'1','0':str(selected)},'Selected rotation did not persist')

def leg_id(root, leg):
 import hashlib
 require(isinstance(root,str) and re.fullmatch('[a-f0-9]{32}',root) and type(leg) is int and 1<=leg<=3,'Invalid series identity')
 return root if leg==1 else hashlib.sha256(f'shadowrun-series:{root}:{leg}'.encode()).hexdigest()[:32]
