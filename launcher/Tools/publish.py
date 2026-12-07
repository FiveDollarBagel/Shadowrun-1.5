#!/usr/bin/env python3
"""PKG5 second-VPS static publication. No nginx edits or service restarts."""
from pathlib import Path
import fcntl,hashlib,json,os,re,shutil,subprocess,sys,tempfile,time,urllib.parse
HOST=json.loads((Path(__file__).parent/'hosting.json').read_text())
DOMAIN=HOST['domain'];BASE=HOST['base_url'];PREFIX='/'+HOST['prefix']
ROOT=Path('/srv/shadowrun-test-downloads/public')/HOST['prefix']
STATE=Path('/var/lib/shadowrun-pkg5')
REQUIRED={'shadowrun.exe','xlive.dll','resources/game.toc','resources/game.data','prerequisites/directx/dxsetup.exe','prerequisites/vcredist_x86.exe','d3d9.dll'}
def run(*args):return subprocess.check_output(args,text=True,stderr=subprocess.STDOUT)
def sha(path):
 h=hashlib.sha256()
 with path.open('rb') as f:
  for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
 return h.hexdigest()
def no_links(path):
 if any(p.is_symlink() for p in (path,*path.parents)):raise ValueError('Linked path rejected')
def atomic(path,data):
 no_links(path);path.parent.mkdir(parents=True,exist_ok=True)
 fd,name=tempfile.mkstemp(prefix='.publish-',dir=path.parent)
 try:
  with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
  os.chmod(name,0o644);os.replace(name,path)
 finally:
  if os.path.exists(name):os.unlink(name)
def file_ok(path,item):
 no_links(path)
 if not isinstance(item.get('size'),int) or item['size']<0 or not re.fullmatch('[0-9a-f]{64}',item.get('sha256','')):raise ValueError('Invalid size/hash')
 if not path.is_file() or path.stat().st_size!=item['size'] or sha(path)!=item['sha256']:raise ValueError('Checksum mismatch: '+path.name)
def launcher_manifest(source):
 m=json.loads((source/'publication.json').read_text())
 if m.get('schema')!='shadowrun.pkg3.publication.v1' or not re.fullmatch(r'\d+\.\d+\.\d+',m.get('version','')):raise ValueError('Unsupported launcher manifest')
 for name in ('Shadowrun-Launcher-Setup.exe','ShadowrunLauncher-Package.exe'):
  p=source/name;file_ok(p,m['files'][name])
  if not 1024<=p.stat().st_size<=256*1024*1024:raise ValueError('Invalid executable size')
  with p.open('rb') as f:
   if f.read(2)!=b'MZ':raise ValueError('Not a Windows executable')
 return m
def safe_path(rel):
 if not isinstance(rel,str) or any(c in rel for c in '\\:') or any(ord(c)<32 for c in rel) or any(s in ('','.','..') for s in rel.split('/')):raise ValueError('Unsafe game path')
 return rel
def game_manifest(source, fallback_root=None):
 m=json.loads((source/'stable.json').read_text());v=m.get('version','')
 if not re.fullmatch(r'(?:pkg5-\d{8}-\d{6}|[0-9]+\.[0-9]+(?:\.[0-9]+)?)',v) or m.get('schemaVersion')!=1 or m.get('executable')!='Shadowrun.exe':raise ValueError('Unsupported game release')
 if not 2<=len(m['files'])<=50000:raise ValueError('Invalid game file count')
 release=source/'releases'/v
 if not release.exists() and fallback_root is not None:release=fallback_root/'releases'/v
 seen=set()
 for item in m['files']:
  rel=safe_path(item['path']);key=rel.lower()
  if key in seen or item.get('mode') not in ('managed','seed'):raise ValueError('Duplicate file or invalid mode')
  seen.add(key)
  if item.get('url')!=BASE+'/releases/'+v+'/'+urllib.parse.quote(rel,safe='/'):raise ValueError('Wrong download origin/path')
  file_ok(release/rel,item)
 if not REQUIRED<=seen:raise ValueError('Required game/runtime files missing')
 forbidden={'shadowrun_online.ini','shadowrun_controls.ini','shadowrun_fov.ini','d3d9_off.dll'}
 if seen&forbidden or any(x.startswith('.shadowrun-launcher/') or x.endswith(('.log','.dxvk-cache')) for x in seen):raise ValueError('Private/generated files in release')
 actual=set()
 for p in release.rglob('*'):
  no_links(p)
  if p.is_file():actual.add(str(p.relative_to(release)).lower())
 if actual!=seen:raise ValueError('Unlisted files in release')
 if not re.fullmatch('[0-9a-f]{64}',m.get('launcherSetupSha256','')) or sha(source/'Shadowrun-Launcher-Setup.exe')!=m['launcherSetupSha256']:raise ValueError('Wrong setup for game release')
 return m
def curl(path):
 return run('curl','--fail','--silent','--show-error','--max-time','30','--resolve',DOMAIN+':443:127.0.0.1','https://'+DOMAIN+path)
def preflight():
 addresses=json.loads(run('ip','-j','-4','addr','show'))
 if not any(a.get('local')==HOST['ip'] for link in addresses for a in link.get('addr_info',[])):raise RuntimeError('Wrong VPS: publication stopped')
 no_links(ROOT);no_links(STATE)
 if curl('/health').strip()!='shadowrun-test-downloads-ready':raise RuntimeError('Tester HTTPS health did not validate')
 if not ROOT.parent.is_dir():raise RuntimeError('Tester public directory is missing')
 # Existing site must serve the root prepared for PKG5, with directory listings off.
 config=run('nginx','-T')
 if 'server_name '+DOMAIN not in config or 'root /srv/shadowrun-test-downloads/public;' not in config or 'autoindex off;' not in config:raise RuntimeError('Expected tester site not found; nothing changed')
def verify(kind,expected,root):
 path='/launcher-current.txt' if kind=='launcher' else '/stable.json'
 if curl(PREFIX+path).encode()!=expected:raise RuntimeError('HTTPS publication pointer differs')
 if kind=='launcher':
  h=expected.decode().splitlines()[1];url=BASE+'/launcher/'+h+'/ShadowrunLauncher.exe'
 else:
  m=json.loads(expected);url=next(f['url'] for f in m['files'] if f['path'].lower()=='shadowrun.exe')
 with tempfile.TemporaryDirectory() as t:
  headers=Path(t)/'headers';body=Path(t)/'body'
  run('curl','--fail','--silent','--show-error','--max-time','30','--range','0-1','--max-filesize','2','--resolve',DOMAIN+':443:127.0.0.1','-D',str(headers),'-o',str(body),url)
  if body.read_bytes()!=b'MZ' or not re.search(r'HTTP/\S+ 206\b',headers.read_text()):raise RuntimeError('HTTPS byte-range download failed')
  run('curl','--fail','--silent','--show-error','--max-time','30','--resolve',DOMAIN+':443:127.0.0.1','-o',str(body),BASE+'/Shadowrun-Launcher-Setup.exe')
  if sha(body)!=sha(root/'Shadowrun-Launcher-Setup.exe'):raise RuntimeError('HTTPS setup checksum differs')
def publish(kind,source,root=ROOT,state=STATE,check=preflight,verify_live=verify):
 if kind not in ('launcher','game'):raise ValueError('Unsupported publication kind')
 check();no_links(source);no_links(root);no_links(state)
 state.mkdir(parents=True,exist_ok=True,mode=0o700);state.chmod(0o700)
 root.mkdir(parents=True,exist_ok=True);root.chmod(0o755)
 with (state/'publish.lock').open('w') as lock:
  fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
  m=launcher_manifest(source) if kind=='launcher' else game_manifest(source,root)
  names=('launcher-current.txt','launcher-update.json','Shadowrun-Launcher-Setup.exe','stable.json') if kind=='launcher' else ('stable.json',)
  previous={}
  for name in names:
   p=root/name;no_links(p);previous[name]=p.read_bytes() if p.exists() else None
  if kind=='launcher' and previous['launcher-update.json'] is not None:
   current=json.loads(previous['launcher-update.json'])
   def version_key(version):
    if not re.fullmatch(r'[0-9]+(?:\.[0-9]+){1,3}',version):
     raise ValueError('Invalid launcher version in release feed')
    parts=[int(part) for part in version.split('.')]
    return tuple(parts+[0]*(4-len(parts)))
   current_version=version_key(current['version'])
   target_version=version_key(m['version'])
   if target_version<current_version:
    raise ValueError('A newer launcher is already published')
   if target_version==current_version and current.get('sha256')!=m['files']['ShadowrunLauncher-Package.exe']['sha256']:
    raise ValueError('This launcher version already points to a different build')
  if kind=='launcher':
   item=m['files']['ShadowrunLauncher-Package.exe'];h=item['sha256'];dest=root/'launcher'/h/'ShadowrunLauncher.exe';no_links(dest)
   if dest.exists():file_ok(dest,item)
   else:
    if shutil.disk_usage(root).free<item['size']+100*1024*1024:raise RuntimeError('Insufficient publication working space')
    atomic(dest,(source/'ShadowrunLauncher-Package.exe').read_bytes())
   (root/'launcher').chmod(0o755);dest.parent.chmod(0o755)
   expected=('SHADOWRUN-LAUNCHER-1\n'+h+'\n'+str(item['size'])+'\n').encode()
  else:
   setup=root/'Shadowrun-Launcher-Setup.exe';no_links(setup)
   if not (root/'launcher-current.txt').is_file() or not setup.is_file() or sha(setup)!=m['launcherSetupSha256']:raise RuntimeError('Publish and verify this kit’s launcher first')
   dest=root/'releases'/m['version'];no_links(dest);dest.parent.mkdir(exist_ok=True);dest.parent.chmod(0o755)
   if dest.exists():
    for item in m['files']:file_ok(dest/item['path'],item)
    if {str(p.relative_to(dest)).lower() for p in dest.rglob('*') if p.is_file()}!={i['path'].lower() for i in m['files']}:raise ValueError('Existing immutable release has extra files')
   else:os.rename(source/'releases'/m['version'],dest)
   for p in (dest,*dest.rglob('*')):no_links(p);p.chmod(0o755 if p.is_dir() else 0o644)
   expected=json.dumps(m,indent=2).encode()
  backup=state/('backup-'+str(time.time_ns()));backup.mkdir(mode=0o700)
  for name,data in previous.items():
   if data is not None:(backup/name).write_bytes(data)
  (backup/'present.json').write_text(json.dumps({k:v is not None for k,v in previous.items()}))
  try:
   if kind=='launcher':
    atomic(root/'Shadowrun-Launcher-Setup.exe',(source/'Shadowrun-Launcher-Setup.exe').read_bytes())
    atomic(root/'launcher-current.txt',expected)
    if previous['stable.json'] is not None:
     game=json.loads(previous['stable.json']);game['launcherSetupSha256']=m['files']['Shadowrun-Launcher-Setup.exe']['sha256'];atomic(root/'stable.json',json.dumps(game,indent=2).encode())
    update={'schemaVersion':1,'version':m['version'],'url':BASE+'/launcher/'+h+'/ShadowrunLauncher.exe','size':item['size'],'sha256':h}
    atomic(root/'launcher-update.json',json.dumps(update,indent=2).encode())
   else:atomic(root/'stable.json',expected)
   verify_live(kind,expected,root)
   if kind=='launcher' and verify_live is verify:
    if curl(PREFIX+'/launcher-update.json').encode()!=(root/'launcher-update.json').read_bytes():raise RuntimeError('Launcher update feed differs over HTTPS')
    if previous['stable.json'] is not None and json.loads(curl(PREFIX+'/stable.json'))!=game:raise RuntimeError('Game metadata differs over HTTPS after launcher publication')
  except:
   for name,data in previous.items():
    if data is None:(root/name).unlink(missing_ok=True)
    else:atomic(root/name,data)
   raise
  result={'phase':'published','kind':kind,'version':m['version'],'vps':HOST['ip'],'backup':str(backup),'url':BASE+'/Shadowrun-Launcher-Setup.exe','game_release_present':(root/'stable.json').is_file(),'nginx_changed':False,'services_restarted':False}
  atomic(state/(kind+'-status.json'),json.dumps(result,indent=2).encode())
  print(json.dumps(result,indent=2),flush=True);return result
if __name__=='__main__':
 if os.geteuid()!=0:raise SystemExit('Run as root on the second VPS')
 if len(sys.argv)!=3:raise SystemExit('Usage: publish.py launcher|game UPLOAD_DIRECTORY')
 publish(sys.argv[1],Path(sys.argv[2]).resolve())
