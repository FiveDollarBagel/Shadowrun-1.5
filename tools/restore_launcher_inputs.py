"""Fill a separate build tree from hash-checked launcher 1.0.1 developer assets."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import shutil
from zipfile import ZipFile, ZIP_DEFLATED

def checked(z, name, row):
    if z.getinfo(name).file_size != row['bytes']:
        raise ValueError('Unexpected size for '+row['path'])
    data = z.read(name)
    if hashlib.sha256(data).hexdigest() != row['sha256']:
        raise ValueError('Unexpected digest for '+row['path'])
    return data

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('official_kit',type=Path)
    p.add_argument('destination',type=Path)
    args=p.parse_args()
    ref=Path(__file__).resolve().parents[1]/'launcher'
    dest=args.destination.resolve()
    if dest==ref or dest.is_relative_to(ref) or dest.exists():
        p.error('Choose a new build directory outside the reference launcher')
    shutil.copytree(ref,dest)
    project='Source/ShadowrunLauncher/ShadowrunLauncher/'
    with ZipFile(args.official_kit) as z:
        candidates=[n[:-len(project+'SetupExtras.zip')] for n in z.namelist() if n.endswith('/Developer-Source/'+project+'SetupExtras.zip')]
        if len(candidates)!=1:raise ValueError('Expected one launcher developer tree')
        prefix=candidates[0]
        for r in json.loads((ref/'resources.json').read_text()):
            path=dest/r['path']
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes(checked(z,prefix+r['path'],r))
        with ZipFile(io.BytesIO(z.read(prefix+project+'SetupExtras.zip'))) as original, ZipFile(dest/project/'SetupExtras.zip','w',ZIP_DEFLATED) as output:
            for r in json.loads((ref/'setup-inputs.json').read_text()):
                output.writestr(r['path'],checked(original,r['path'],r))
            output.writestr('launcher-config.json',(dest/project/'launcher-config.json').read_bytes())
    print('Verified and restored launcher build inputs in '+str(dest))

if __name__=='__main__':
    main()
