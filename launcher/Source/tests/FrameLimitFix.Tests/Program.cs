using ShadowrunLauncher.Core;
using System.Text;
var root=Path.Combine(Path.GetTempPath(),"sr-fps-fix-"+Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(root);File.WriteAllText(Path.Combine(root,"Shadowrun.exe"),"fixture");
var cfg=Path.Combine(root,"dxvk.conf");int passed=0;
void Check(bool value,string why){if(!value)throw new Exception(why);Console.WriteLine("PASS "+why);passed++;}
void Refuses(Action a,string why){try{a();}catch(IOException){Check(true,why);return;}throw new Exception(why);}
try{
 string sample="# Shadowrun RE - DXVK 2.7.1\n# Tested defaults. The launcher controls the optional FPS limit.\n\nd3d9.maxFrameLatency = 1\nd3d9.presentInterval = 0\ndxvk.tearFree = True\ndxvk.allowFse = True\ndxvk.maxFrameRate = 144\n\ndxvk.hud = fps\n";
 File.WriteAllText(cfg,sample);FrameRateSetting.MigrateLegacy(root,()=>{});
 Check(File.ReadAllText(cfg)==sample.Replace("dxvk.maxFrameRate","d3d9.maxFrameRate"),"exact reported config corrected; every other setting preserved");
 Check(FrameRateSetting.Read(root)==144,"144 FPS preserved");
 var bytes=File.ReadAllBytes(cfg);FrameRateSetting.MigrateLegacy(root,()=>{});
 Check(File.ReadAllBytes(cfg).SequenceEqual(bytes),"migration is idempotent");
 foreach(var cap in new[]{0,30,60,120,144,165,240,360,1000}){
  File.WriteAllText(cfg,$"dxvk.maxFrameRate = {cap}\n");FrameRateSetting.MigrateLegacy(root,()=>{});
  Check(File.ReadAllText(cfg)==$"d3d9.maxFrameRate = {cap}\n" && FrameRateSetting.Read(root)==cap,$"migrate {cap}");
 }
 foreach(var input in new[]{"d3d9.maxFrameRate=60\ndxvk.maxFrameRate=144\n","dxvk.maxFrameRate=144\nd3d9.maxFrameRate=60\n"}){
  File.WriteAllText(cfg,input);FrameRateSetting.MigrateLegacy(root,()=>{});
  Check(File.ReadAllText(cfg)==input && FrameRateSetting.Read(root)==60,"manual D3D9 value wins regardless of line order");
 }
 File.WriteAllText(cfg,"d3d9.maxFrameRate=0\ndxvk.maxFrameRate=144\n");
 Check(FrameRateSetting.Read(root)==0,"explicit unlimited wins over old 144");
 FrameRateSetting.Set(root,120,()=>{});
 Check(File.ReadAllText(cfg)=="d3d9.maxFrameRate=120\nd3d9.maxFrameRate=120\n","UI consolidates mixed keys to effective D3D9 entries");
 FrameRateSetting.Set(root,0,()=>{});Check(FrameRateSetting.Read(root)==0 && !File.ReadAllText(cfg).Contains("dxvk.maxFrameRate"),"disable cap updates the effective key");
 foreach(var input in new[]{"# dxvk.maxFrameRate=144\n","dxvk.maxFrameRate=garbage\n","dxvk.maxFrameRate=1001\n","dxvk.hud=fps\n","d3d9.maxFrameRate=-1\n"}){
  File.WriteAllText(cfg,input);FrameRateSetting.MigrateLegacy(root,()=>{});Check(File.ReadAllText(cfg)==input,"no unwanted migration: "+input.Trim());
 }
 File.WriteAllText(cfg,"# keep\r\ndxvk.maxFrameRate = 144 # cap\r\ndxvk.hud = fps,compiler\r\n",Encoding.Unicode);
 FrameRateSetting.MigrateLegacy(root,()=>{});
 Check(File.ReadAllText(cfg)=="# keep\r\nd3d9.maxFrameRate = 144 # cap\r\ndxvk.hud = fps,compiler\r\n" && File.ReadAllBytes(cfg).Take(2).SequenceEqual(new byte[]{255,254}),"migration preserves UTF16, CRLF, comments and HUD");
 File.WriteAllText(cfg,sample);bytes=File.ReadAllBytes(cfg);
 Refuses(()=>FrameRateSetting.MigrateLegacy(root,()=>throw new IOException("running")),"running game blocks migration");
 int calls=0;Refuses(()=>FrameRateSetting.MigrateLegacy(root,()=>{if(++calls==2)throw new IOException("started");}),"late start blocks migration");
 Check(File.ReadAllBytes(cfg).SequenceEqual(bytes) && !Directory.GetFiles(root,"*.tmp").Any(),"failed migration preserves original bytes");
 using(UpdateService.Lock(root))Refuses(()=>FrameRateSetting.MigrateLegacy(root,()=>{}),"update lock blocks migration");
 Directory.CreateDirectory(Path.Combine(UpdateService.Metadata(root),"transaction"));
 Refuses(()=>FrameRateSetting.MigrateLegacy(root,()=>{}),"pending transaction blocks migration");Directory.Delete(Path.Combine(UpdateService.Metadata(root),"transaction"));
 File.Delete(cfg);FrameRateSetting.MigrateLegacy(root,()=>{});Check(!File.Exists(cfg),"missing config not created by migration");
 File.WriteAllText(cfg,sample);FrameRateSetting.MigrateLegacy(root,()=>{});FpsHudSetting.Set(root,false,()=>{});
 Check(FrameRateSetting.Read(root)==144 && !FpsHudSetting.Read(root),"HUD toggle preserves effective cap");
 Console.WriteLine($"{passed} frame-limit checks passed");
}finally{Directory.Delete(root,true);}
