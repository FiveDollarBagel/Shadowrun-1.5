import hashlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

TOOL=Path(__file__).with_name('migrate.py')

class SnapshotTest(unittest.TestCase):
    def call(self,*args,ok=True):
        result=subprocess.run([sys.executable,TOOL,*map(str,args)],capture_output=True,text=True)
        self.assertEqual(result.returncode==0,ok,result.stderr)
        return result.stdout

    def test_roles_round_trip(self):
        for role,selected in [('game','opt/shadowrun-re'),('web','srv/shadowrun-test-downloads')]:
            with self.subTest(role=role), tempfile.TemporaryDirectory() as tmp:
                base=Path(tmp)
                source=base/'root'
                folder=source/selected
                folder.mkdir(parents=True)
                (folder/'state').write_bytes(b'synthetic snapshot')
                (folder/'state').chmod(0o640)
                os.link(folder/'state',folder/'copy')
                (folder/'current').symlink_to('state')
                (source/'unrelated').write_text('synthetic unselected input')
                out=base/'private.tar.gz'
                self.assertIn(selected,self.call('inventory',role,'--root',source))
                self.call('capture',role,'--root',source,'--output',out,ok=False)
                self.assertFalse(out.exists())
                data=self.call('capture',role,'--root',source,'--quiesced','--output',out)
                fingerprint=data.split()[0]
                self.assertEqual(fingerprint,hashlib.sha256(out.read_bytes()).hexdigest())
                self.assertEqual(out.stat().st_mode&0o777,0o600)
                self.call('capture',role,'--root',source,'--quiesced','--output',out,ok=False)
                stage=base/'stage'
                self.call('stage',out,'0'*64,stage,ok=False)
                self.assertFalse(stage.exists())
                self.call('stage',out,fingerprint,stage)
                self.call('stage',out,fingerprint,stage,ok=False)
                restored=stage/selected
                self.assertEqual((restored/'state').read_bytes(),b'synthetic snapshot')
                self.assertEqual((restored/'state').stat().st_mode&0o777,0o640)
                self.assertEqual((restored/'copy').stat().st_ino,(restored/'state').stat().st_ino)
                self.assertEqual((restored/'current').readlink(),Path('state'))
                self.assertFalse((stage/'unrelated').exists())

    def test_unsafe_members(self):
        for paths in [[('file','../outside')],[('link','jump'),('file','jump/payload')],[('hardlink','jump')]]:
            with self.subTest(paths=paths),tempfile.TemporaryDirectory() as tmp:
                base=Path(tmp);out=base/'untrusted.tar.gz'
                with tarfile.open(out,'w:gz') as tar:
                    for kind,name in paths:
                        ent=tarfile.TarInfo(name)
                        if kind=='file':
                            ent.size=1
                            tar.addfile(ent,io.BytesIO(b'x'))
                        else:
                            ent.type=tarfile.SYMTYPE if kind=='link' else tarfile.LNKTYPE
                            ent.linkname='../../outside'
                            tar.addfile(ent)
                self.call('stage',out,hashlib.sha256(out.read_bytes()).hexdigest(),base/'stage',ok=False)
                self.assertFalse((base/'stage').exists())

if __name__=='__main__':
    unittest.main()
