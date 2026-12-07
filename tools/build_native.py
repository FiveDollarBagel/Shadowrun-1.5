"""Build one sanitized x86 role in an empty scratch directory."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('role', choices=('client', 'public', 'ranked'))
p.add_argument('workdir', type=Path)
p.add_argument('--zig', default='zig')
args = p.parse_args()
zig = shutil.which(args.zig)
if not zig:
    p.error('Could not find Zig')
work = args.workdir.resolve()
work.mkdir(parents=True,exist_ok=True)
if any(work.iterdir()):
    p.error('Use an empty build directory')
src = work/'Source'
shutil.copytree(Path(__file__).resolve().parents[1]/'native'/args.role, src)
if args.role == 'client':
    cmd = [sys.executable,src/'build_a1.py',work/'build']
else:
    cmd = [sys.executable,src/('build_tol6.py' if args.role=='public' else 'build_server.py'),zig]
subprocess.run(cmd, env={**os.environ,'ZIG':str(zig)},check=True)
