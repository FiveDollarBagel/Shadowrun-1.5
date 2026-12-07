#!/usr/bin/env python3
"""Rebuild PKG5 with .NET SDK 10 + Zig 0.14.1. Pass their executable paths."""
from pathlib import Path
from xml.etree import ElementTree
import subprocess,sys,json,zipfile,hashlib,shutil
base=Path(__file__).resolve().parent
if len(sys.argv)!=3:raise SystemExit('Usage: python3 build_release.py /path/to/dotnet /path/to/zig')
dotnet,zig=map(lambda s:str(Path(s).resolve()),sys.argv[1:]);out=base/'Build';out.mkdir(exist_ok=True)
launcher=base/'Source/ShadowrunLauncher/ShadowrunLauncher'
def run(*args,cwd=base):subprocess.run(args,cwd=cwd,check=True)
# Keep the signed-off setup resources from the shipping launcher in this UI-only release.
with zipfile.ZipFile(launcher/'SetupExtras.zip') as extras:
 if extras.testzip() is not None:raise ValueError('Damaged setup resources')
 for name in ('launcher-config.json','Audio/buttonClick.wav','Audio/buttonHover.wav'):
  if extras.read(name)!=(launcher/name).read_bytes():raise ValueError('Setup resource differs: '+name)
run(dotnet,'publish',str(launcher/'ShadowrunLauncher.csproj'),'-c','Release','-r','win-x64','--self-contained','true','-p:PublishSingleFile=true','-p:EnableCompressionInSingleFile=true','-p:IncludeNativeLibrariesForSelfExtract=true','-p:DebugType=None','-o',str(out/'launcher'))
payload=out/'launcher/ShadowrunLauncher.exe';h=hashlib.sha256(payload.read_bytes()).hexdigest()
(base/'Native/build_info.h').write_text('#define LOCAL_PAYLOAD_HASH "'+h+'"\n#define LOCAL_PAYLOAD_SIZE '+str(payload.stat().st_size)+'ULL\n')
run(zig,'rc','/fo','setup.res','setup.rc',cwd=base/'Native')
run(zig,'cc','-target','x86_64-windows-gnu','-Os','-s','-municode','-Wl,/subsystem:windows',str(base/'Native/setup.c'),str(base/'Native/setup.res'),'-o',str(out/'Shadowrun-Launcher-Setup.exe'),'-lwinhttp','-lbcrypt','-lole32','-luuid','-lshell32','-lcomctl32','-lgdi32','-luser32','-ladvapi32')
shutil.copy2(payload,out/'ShadowrunLauncher-Package.exe')
m={'schema':'shadowrun.pkg3.publication.v1','version':ElementTree.parse(launcher/'ShadowrunLauncher.csproj').findtext('PropertyGroup/Version'),'files':{}}
for name in ('Shadowrun-Launcher-Setup.exe','ShadowrunLauncher-Package.exe'):
 p=out/name;m['files'][name]={'size':p.stat().st_size,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()}
(out/'publication.json').write_text(json.dumps(m,indent=2));print('Build complete:',out)
