"""RI3 game wrapper; controller owns readiness, lifetime, and cleanup."""
import os
from pathlib import Path
import re,subprocess,time,threading,sys
from resource_trace import capture


BASE=Path('/opt/shadowrun-ri3-test')
WINESERVER='/usr/lib/wine/wineserver32'


def checked_prefix(root):
 root=Path(root)
 if root.parent!=BASE or not re.fullmatch('[0-9a-f]{32}',root.name):
  raise RuntimeError('Refusing Wine shutdown outside this private run')
 if root.resolve()!=root or not root.is_dir():raise RuntimeError('Invalid private run path')
 marker=root/'RI3-MARKER';prefix=root/'wine'
 if marker.is_symlink() or not marker.is_file() or marker.read_text()!=root.name:
  raise RuntimeError('Private run marker mismatch')
 if (prefix.resolve()!=prefix or not prefix.is_dir() or
     os.environ.get('WINEPREFIX')!=str(prefix) or
     os.environ.get('SHADOWRUN_RI3_TAG')!=f'{0x70000000|(int(root.name[:8],16)&0x0fffffff):08X}'):
  raise RuntimeError('Private Wine prefix/assignment mismatch')
 return prefix


def stop_prefix(root):
 prefix=checked_prefix(root)
 # ExecStop runs as the service's unprivileged user, in its private namespace,
 # with the exact prefix. Never kill by process name or use the public prefix.
 env=os.environ.copy();env['WINEPREFIX']=str(prefix);env['WINEDEBUG']='-all'
 subprocess.run([WINESERVER,'-k'],env=env,stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True,timeout=3)
 subprocess.run([WINESERVER,'-w'],env=env,stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True,timeout=8)
 print('RQ5 private Wine shutdown completed',flush=True)
 return 0

def main():
 root=Path(__file__).resolve().parent
 if sys.argv[1:]==['--stop']:return stop_prefix(root)
 if sys.argv[1:]:return 4
 if os.environ.get('WINEPREFIX')!=str(root/'wine') or not (root/'RI3-MARKER').is_file():return 2
 if not re.fullmatch(r'7[0-9A-F]{7}',os.environ.get('SHADOWRUN_RI3_TAG','')):return 3
 env=os.environ.copy();env['WINEDEBUG']='-all,trace+file,warn+file,err+file'
 child=subprocess.Popen(['/usr/bin/wine',str(root/'game/Shadowrun.exe'),'-dedicated'],cwd=root/'game',env=env,stderr=subprocess.PIPE)
 reader=threading.Thread(target=capture,args=(child.stderr,root/'resource-access.jsonl'),daemon=True)
 reader.start()
 while True:
  time.sleep(2)
  if child.poll() not in (None,0):
   print('RI3 Wine launcher failed',flush=True);return 1

if __name__=='__main__':raise SystemExit(main())
