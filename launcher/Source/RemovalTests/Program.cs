using ShadowrunLauncher.Core;
var checks=0;
void Check(bool ok,string name){if(!ok)throw new Exception(name);checks++;Console.WriteLine("PASS "+name);}
var parent=Path.Combine(Path.GetTempPath(),"ShadowrunTest-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(parent);
try{
 Check(InstallPaths.Validate(parent)==Path.Combine(parent,"Shadowrun"),"selected parent gets Shadowrun child");
 Check(InstallPaths.Validate(Path.Combine(parent,"Shadowrun"))==Path.Combine(parent,"Shadowrun"),"already named Shadowrun is not nested again");
 Check(InstallPaths.Validate(Path.GetPathRoot(parent)!).EndsWith("Shadowrun"),"drive root can be a parent");
 foreach(var bad in new[]{"","relative"}){try{InstallPaths.Validate(bad);throw new Exception("accepted invalid parent");}catch(IOException){Check(true,"invalid parent rejected");}}
 foreach(var keep in new[]{true,false}){
  var root=Path.Combine(parent,keep?"keep":"all");var game=Path.Combine(root,"release");var data=Path.Combine(parent,keep?"profiles-keep":"profiles-all");Directory.CreateDirectory(game);Directory.CreateDirectory(Path.Combine(data,"Profiles"));
  File.WriteAllText(Path.Combine(root,"ShadowrunLauncher.exe"),"launcher");File.WriteAllText(Path.Combine(root,"unrelated.txt"),"keep");File.WriteAllText(Path.Combine(game,"Shadowrun.exe"),"game");File.WriteAllText(Path.Combine(game,"Shadowrun_Controls.ini"),"settings");File.WriteAllText(Path.Combine(data,"Profiles","profile.bin"),"profile");
  var plan=RemovalPlan.Build(root,"release",keep,data);foreach(var p in plan)File.Delete(p);
  Check(!File.Exists(Path.Combine(root,"ShadowrunLauncher.exe"))&&!File.Exists(Path.Combine(game,"Shadowrun.exe")),"launcher and game removed "+keep);
  Check(File.Exists(Path.Combine(game,"Shadowrun_Controls.ini"))==keep,"controls retention "+keep);Check(File.Exists(Path.Combine(data,"Profiles","profile.bin"))==keep,"profile retention "+keep);Check(File.Exists(Path.Combine(root,"unrelated.txt")),"unrelated root file preserved "+keep);
 }
 var linked=Path.Combine(parent,"linked");Directory.CreateDirectory(Path.Combine(linked,"release"));File.WriteAllText(Path.Combine(linked,"release","Shadowrun.exe"),"game");Directory.CreateSymbolicLink(Path.Combine(linked,"release","other"),Path.Combine(parent,"profiles-keep"));
 try{RemovalPlan.Build(linked,"release",false,Path.Combine(parent,"data"));throw new Exception("accepted link");}catch(IOException){Check(File.Exists(Path.Combine(linked,"release","Shadowrun.exe")),"linked subtree rejected before deletion");}
 Directory.Delete(Path.Combine(linked,"release","other"));
 var graphics=Path.Combine(parent,"graphics");Directory.CreateDirectory(graphics);File.WriteAllText(Path.Combine(graphics,"d3d9_off.dll"),"dxvk");DxvkSetting.SavePreference(graphics);File.Delete(Path.Combine(graphics,"d3d9_off.dll"));
 Check(UpdateService.TargetPath(graphics,new GameFile("d3d9.dll","https://example.test/dx",1,new string('a',64)))=="d3d9_off.dll","disabled DXVK restored after reinstall");
 File.WriteAllText(Path.Combine(graphics,"d3d9.dll"),"dxvk");DxvkSetting.SavePreference(graphics);File.Delete(Path.Combine(graphics,"d3d9.dll"));Check(!DxvkSetting.StoredDisabled(graphics),"enabled preference replaces old disabled choice");
 var partial=Path.Combine(parent,"partial");Directory.CreateDirectory(Path.Combine(partial,"release",".shadowrun-launcher"));File.WriteAllText(Path.Combine(partial,"release",".shadowrun-launcher","download.part"),"partial");File.WriteAllText(Path.Combine(partial,"installation.json"),"{\"schema\":\"shadowrun.pkg2b.install.v1\",\"gameFolder\":\"release\"}");Check(RemovalPlan.Build(partial,"release",false,Path.Combine(parent,"none")).Count==2,"owned interrupted download can be removed");
}finally{Directory.Delete(parent,true);}
Console.WriteLine($"PASS {checks} installation/removal checks");
