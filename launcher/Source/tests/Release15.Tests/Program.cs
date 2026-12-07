using ShadowrunLauncher.Core;
using System.Text.Json;
using System.Security.Cryptography;
using System.Net;
var count=0;
void Check(bool value,string name){if(!value)throw new Exception(name);Console.WriteLine("PASS "+name);count++;}
async Task Refuses(Func<Task> action,string name){try{await action();}catch(Exception e)when(e is IOException or InvalidDataException or OperationCanceledException){Check(true,name);return;}throw new Exception("Did not refuse: "+name);}
var root=Path.Combine(Path.GetTempPath(),"sr15-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(root);
try {
 File.WriteAllText(Path.Combine(root,"Shadowrun.exe"),"game");
 var cfg=Path.Combine(root,"dxvk.conf");File.WriteAllText(cfg,"# keep\ndxvk.hud = fps,compiler\ndxvk.maxFrameRate = 144\n");
 Check(FpsHudSetting.Read(root),"FPS HUD read");FpsHudSetting.Set(root,false,()=>{});
 Check(!FpsHudSetting.Read(root)&&File.ReadAllText(cfg).Contains("dxvk.hud = compiler"),"FPS off preserves compiler HUD");
 Check(FrameRateSetting.Read(root)==144,"HUD toggle preserves cap");FpsHudSetting.Set(root,true,()=>{});Check(FpsHudSetting.Read(root),"FPS on");
 File.WriteAllText(cfg,"dxvk.hud = fps\ndxvk.hud = compiler\n");FpsHudSetting.Set(root,false,()=>{});Check(!File.ReadAllText(cfg).Contains("fps"),"duplicate settings do not override toggle");
 File.WriteAllText(cfg,"dxvk.hud = full\n");FpsHudSetting.Set(root,false,()=>{});Check(!FpsHudSetting.Read(root)&&File.ReadAllText(cfg).Contains("compiler"),"full HUD expanded when disabling FPS");
 File.WriteAllText(cfg,"dxvk.hud = fps\n");FpsHudSetting.Set(root,false,()=>{});Check(File.ReadAllText(cfg).Contains("dxvk.hud = 0"),"empty HUD disabled");
 var before=File.ReadAllText(cfg);await Refuses(()=>{FpsHudSetting.Set(root,true,()=>throw new IOException("game open"));return Task.CompletedTask;},"cannot change HUD while game open");Check(File.ReadAllText(cfg)==before,"blocked edit preserved config");
 var data=new byte[1048576];Random.Shared.NextBytes(data);File.WriteAllBytes(Path.Combine(root,"xlive.dll"),data);
 string Hash(byte[] b)=>Convert.ToHexString(SHA256.HashData(b)).ToLowerInvariant();
 var manifest=new GameManifest(1,"fixture","Shadowrun.exe",[new("Shadowrun.exe","https://test.invalid/game",4,Hash("game"u8.ToArray())),new("xlive.dll","https://test.invalid/dll",data.Length,Hash(data))]);
 var events=new List<UpdateProgress>();using var http=new HttpClient(new Handler(data));var service=new UpdateService(http);
 var plan=await service.InspectAsync(root,manifest,new Sink(events),default);
 Check(plan.Changed.Count==0,"unchanged game verifies");Check(events.Any(e=>e.Completed>4&&e.Completed<e.Total),"large-file hashing emits intermediate byte progress");
 Check(events.All(e=>e.Total==data.Length+4)&&events.Zip(events.Skip(1)).All(p=>p.Second.Completed>=p.First.Completed),"global byte progress is monotonic");Check(events.Last().Completed==events.Last().Total,"check reaches 100 percent");
 File.WriteAllBytes(Path.Combine(root,"xlive.dll"),new byte[data.Length]);plan=await service.InspectAsync(root,manifest,null,default);Check(plan.Changed.Count==1,"same-size modified DLL is detected (no bypass)");
 var meta=UpdateService.Metadata(root);Directory.CreateDirectory(Path.Combine(meta,"test-backups","old"));File.WriteAllText(Path.Combine(meta,"test-backups","old","xlive.dll"),"old");File.WriteAllText(Path.Combine(meta,"local-test.json"),"test");File.WriteAllText(Path.Combine(meta,"keep.txt"),"keep");ReleaseCleanup.RemoveDevelopmentFiles(root);Check(!Directory.Exists(Path.Combine(meta,"test-backups"))&&!File.Exists(Path.Combine(meta,"local-test.json"))&&File.Exists(Path.Combine(meta,"keep.txt")),"known test artifacts removed without touching unrelated metadata");
 var feed=new Uri("https://test.invalid/preview/launcher-update.json");var release=new LauncherRelease(1,"1.5.1","https://test.invalid/preview/launcher/"+Hash(data)+"/ShadowrunLauncher.exe",data.Length,Hash(data));
 var parsed=LauncherRelease.Parse(JsonSerializer.Serialize(release,GameManifest.Json),feed);
 Check(parsed.IsNewerThan("1.5.0")&&!parsed.IsNewerThan("1.5.1")&&!parsed.IsNewerThan("2.0.0"),"version gate prevents reinstall and downgrade");
 await Refuses(()=>Task.Run(()=>LauncherRelease.Parse(JsonSerializer.Serialize(release with{Url="https://evil.invalid/a"},GameManifest.Json),feed)),"cross-origin payload rejected");
 await Refuses(()=>Task.Run(()=>LauncherRelease.Parse(JsonSerializer.Serialize(release with{Size=long.MaxValue},GameManifest.Json),feed)),"oversized payload rejected");
 await Refuses(()=>Task.Run(()=>LauncherRelease.Parse(JsonSerializer.Serialize(release with{Version="broken"},GameManifest.Json),feed)),"bad version rejected");
 var payload=Path.Combine(root,"update.exe");await release.DownloadAsync(http,payload,_=>{},default);release.Verify(payload);Check(File.ReadAllBytes(payload).SequenceEqual(data),"download size and SHA256 verified before handoff");
 File.Delete(payload);using var bad=new HttpClient(new Handler(new byte[data.Length]));await Refuses(()=>release.DownloadAsync(bad,payload,_=>{},default),"bad download hash rejected");
 File.Delete(payload);using var cancelled=new CancellationTokenSource();cancelled.Cancel();await Refuses(()=>release.DownloadAsync(http,payload,_=>{},cancelled.Token),"cancelled download rejected");
 Check(File.ReadAllText(Path.Combine(root,"Shadowrun.exe"))=="game","download failures do not touch installed executable");
 File.Delete(payload);File.WriteAllBytes(payload,data);File.WriteAllText(Path.Combine(root,"ShadowrunLauncher.exe"),"original launcher");
 var stage=Path.Combine(root,"stage");Directory.CreateDirectory(stage);
 var backup=LauncherReplacement.Install(root,stage,payload,release);
 Check(File.ReadAllBytes(Path.Combine(root,"ShadowrunLauncher.exe")).SequenceEqual(data)&&File.ReadAllText(backup)=="original launcher","replacement preserves recovery until startup succeeds");
 LauncherReplacement.Rollback(root,stage);
 Check(File.ReadAllText(Path.Combine(root,"ShadowrunLauncher.exe"))=="original launcher"&&!File.Exists(backup),"failed startup can restore original executable");
 File.WriteAllBytes(payload,new byte[data.Length]);
 await Refuses(()=>Task.Run(()=>LauncherReplacement.Install(root,stage,payload,release)),"tampered staged replacement rejected");
 Check(File.ReadAllText(Path.Combine(root,"ShadowrunLauncher.exe"))=="original launcher","tampered replacement leaves original intact");

 File.WriteAllText(Path.Combine(root,"installation.json"),"{\"schema\":\"shadowrun.pkg2b.install.v1\",\"gameFolder\":\"release\"}");
 var updateLeftover=Path.Combine(root,".launcher-update","fixture");Directory.CreateDirectory(updateLeftover);File.WriteAllText(Path.Combine(updateLeftover,"ShadowrunLauncher.exe"),"staged");
 var removal=RemovalPlan.Build(root,"release",true,Path.Combine(root,"user-data"));Check(removal.Contains(Path.Combine(updateLeftover,"ShadowrunLauncher.exe")),"uninstall removes owned update-stage leftovers");
 Console.WriteLine(count+" checks passed");
} finally{Directory.Delete(root,true);}
class Sink(List<UpdateProgress> list):IProgress<UpdateProgress>{public void Report(UpdateProgress p)=>list.Add(p);}
class Handler(byte[] bytes):HttpMessageHandler{protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage r,CancellationToken ct){ct.ThrowIfCancellationRequested();return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK){RequestMessage=r,Content=new ByteArrayContent(bytes)});}}
