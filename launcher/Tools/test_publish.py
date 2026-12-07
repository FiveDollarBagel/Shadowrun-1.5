import hashlib,json,tempfile,unittest
from pathlib import Path
import publish as p
class PublicationTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
  self.base=Path(self.temp.name);self.source=self.base/'incoming';self.source.mkdir();self.root=self.base/'public';self.state=self.base/'private'
  m={'schema':'shadowrun.pkg3.publication.v1','version':'0.5.6','files':{}}
  for name in ('Shadowrun-Launcher-Setup.exe','ShadowrunLauncher-Package.exe'):
   data=b'MZ'+name.encode()*100;(self.source/name).write_bytes(data);m['files'][name]={'size':len(data),'sha256':hashlib.sha256(data).hexdigest()}
  (self.source/'publication.json').write_text(json.dumps(m));self.m=m
 def call(self,kind='launcher',verify=lambda *a:None):return p.publish(kind,self.source,self.root,self.state,lambda:None,verify)
 def game(self):
  v='pkg5-20261027-220000';release=self.source/'releases'/v;release.mkdir(parents=True)
  files=[]
  for name in sorted(p.REQUIRED):
   path=release/name;path.parent.mkdir(parents=True,exist_ok=True);data=b'MZ'+name.encode();path.write_bytes(data)
   files.append({'path':name,'url':p.BASE+'/releases/'+v+'/'+name,'size':len(data),'sha256':p.sha(path),'mode':'managed'})
  m={'schemaVersion':1,'version':v,'executable':'Shadowrun.exe','files':files,'launcherSetupSha256':self.m['files']['Shadowrun-Launcher-Setup.exe']['sha256']}
  (self.source/'stable.json').write_text(json.dumps(m));return m
 def test_launcher_publishes_matching_pointer(self):
  result=self.call();self.assertEqual(result['vps'],'192.0.2.20');self.assertFalse(result['services_restarted']);self.assertIn(self.m['files']['ShadowrunLauncher-Package.exe']['sha256'],(self.root/'launcher-current.txt').read_text())
 def test_update_feed_binds_version_hash_size_url(self):
  self.call();feed=json.loads((self.root/'launcher-update.json').read_text());item=self.m['files']['ShadowrunLauncher-Package.exe']
  self.assertEqual(feed,{'schemaVersion':1,'version':self.m['version'],'sha256':item['sha256'],'size':item['size'],'url':p.BASE+'/launcher/'+item['sha256']+'/ShadowrunLauncher.exe'})
 def test_launcher_corruption_rejected(self):
  (self.source/'ShadowrunLauncher-Package.exe').write_bytes(b'MZbad')
  with self.assertRaises(ValueError):self.call()
  self.assertFalse((self.root/'launcher-current.txt').exists())
 def test_failed_https_restores_all_mutable_launcher_files(self):
  self.call();before={n:(self.root/n).read_bytes() for n in ('launcher-current.txt','launcher-update.json','Shadowrun-Launcher-Setup.exe')}
  (self.root/'stable.json').write_text('{"launcherSetupSha256":"old"}')
  before['stable.json']=(self.root/'stable.json').read_bytes()
  def fail(*a):raise RuntimeError('network failure')
  with self.assertRaises(RuntimeError):self.call(verify=fail)
  for n,data in before.items():self.assertEqual(data,(self.root/n).read_bytes())
 def test_first_publication_failure_leaves_no_live_pointer(self):
  def fail(*a):raise RuntimeError('network failure')
  with self.assertRaises(RuntimeError):self.call(verify=fail)
  self.assertFalse((self.root/'launcher-current.txt').exists());self.assertFalse((self.root/'Shadowrun-Launcher-Setup.exe').exists())
 def test_game_requires_matching_published_setup(self):
  self.game()
  with self.assertRaises(RuntimeError):self.call('game')
  self.assertFalse((self.root/'stable.json').exists())
 def test_game_publish_and_retry_after_atomic_move(self):
  self.call();m=self.game();self.call('game');self.assertFalse((self.source/'releases'/m['version']).exists());self.call('game');self.assertEqual(m,json.loads((self.root/'stable.json').read_text()))
 def test_game_wrong_origin_rejected(self):
  self.call();m=self.game();m['files'][0]['url']=m['files'][0]['url'].replace(p.DOMAIN,'auth.example.invalid');(self.source/'stable.json').write_text(json.dumps(m))
  with self.assertRaises(ValueError):self.call('game')
 def test_game_corrupt_asset_rejected(self):
  self.call();m=self.game();(self.source/'releases'/m['version']/'resources/game.data').write_bytes(b'wrong')
  with self.assertRaises(ValueError):self.call('game')
 def test_game_failure_restores_previous_manifest(self):
  self.call();self.game();(self.root/'stable.json').write_bytes(b'previous')
  def fail(*a):raise RuntimeError('network failure')
  with self.assertRaises(RuntimeError):self.call('game',verify=fail)
  self.assertEqual(b'previous',(self.root/'stable.json').read_bytes())
 def test_immutable_launcher_not_overwritten(self):
  self.call();h=self.m['files']['ShadowrunLauncher-Package.exe']['sha256'];dest=self.root/'launcher'/h/'ShadowrunLauncher.exe';dest.write_bytes(b'bad')
  with self.assertRaises(ValueError):self.call()
  self.assertEqual(b'bad',dest.read_bytes())
 def test_symlink_release_rejected(self):
  self.call();m=self.game();path=self.source/'releases'/m['version']/'resources/game.data';path.unlink();path.symlink_to(self.source/'Shadowrun-Launcher-Setup.exe')
  with self.assertRaises(ValueError):self.call('game')
 def test_extra_release_files_rejected(self):
  self.call();m=self.game();(self.source/'releases'/m['version']/'private.txt').write_text('do not ship')
  with self.assertRaises(ValueError):self.call('game')
 def test_private_path_rejected(self):
  for name in ('../escape','/absolute','C:/windows','Resources/../../escape','Resources\\game.data'):
   with self.assertRaises(ValueError):p.safe_path(name)
if __name__=='__main__':unittest.main()
