namespace ShadowrunLauncher.Core;
public static class RemovalPlan
{
 public static readonly string[] LauncherFiles=["ShadowrunLauncher.exe","installation.json","RuntimeProbe.exe","launcher-config.json","installed-files.json","Uninstall.ps1","ShadowrunLauncher.Core.pdb","Audio/buttonClick.wav","Audio/buttonHover.wav"];
 public static List<string> Build(string root,string gameLeaf,bool keepPreferences,string userData)
 {
  SafePath.RejectLinks(root);var result=new List<string>();
  foreach(var f in LauncherFiles){var p=SafePath.Resolve(root,f);if(File.Exists(p))result.Add(p);}
  if(gameLeaf is not ("release" or "Shadowrun"))throw new IOException("Unexpected game folder.");
  var updateStage=Path.Combine(root,".launcher-update");
  if(Owns(root,gameLeaf)&&Directory.Exists(updateStage))Walk(updateStage,p=>result.Add(p));
  var game=SafePath.Resolve(root,gameLeaf);
  if(Directory.Exists(game))
  {
   // An owned game directory is recognized by the updater receipt or game executable.
   if(!Owns(root,gameLeaf)&&!File.Exists(Path.Combine(game,"Shadowrun.exe"))&&!File.Exists(Path.Combine(game,".shadowrun-launcher","installed.json"))&&Directory.EnumerateFileSystemEntries(game).Any())
   {
    // A preferences-only folder left by an earlier uninstall is also valid.
    if(Directory.EnumerateFiles(game).Any(p=>!IsPreference(Path.GetFileName(p)))||Directory.EnumerateDirectories(game).Any())throw new IOException("Cannot verify the game subfolder; no files were removed.");
   }
   Walk(game,p=>{if(!(keepPreferences&&IsPreference(Path.GetRelativePath(game,p))))result.Add(p);});
  }
  if(!keepPreferences)foreach(var leaf in new[]{"Profiles","Launcher"}){var owned=Path.Combine(userData,leaf);if(Directory.Exists(owned))Walk(owned,p=>result.Add(p));}
  return result;
 }
 static bool Owns(string root,string leaf)
 {
  var path=SafePath.Resolve(root,"installation.json");if(!File.Exists(path))return false;
  using var json=System.Text.Json.JsonDocument.Parse(File.ReadAllText(path));
  return json.RootElement.GetProperty("schema").GetString()=="shadowrun.pkg2b.install.v1"&&json.RootElement.GetProperty("gameFolder").GetString()==leaf;
 }
 public static bool IsPreference(string relative)=>new[]{"Shadowrun_Controls.ini","Shadowrun_FOV.ini","dxvk.conf","Shadowrun_Preferences.json"}.Contains(relative,StringComparer.OrdinalIgnoreCase);
 static void Walk(string root,Action<string> file)
 {
  SafePath.RejectLinks(root);
  foreach(var path in Directory.EnumerateFileSystemEntries(root)){SafePath.RejectLinks(path);if(Directory.Exists(path))Walk(path,file);else file(path);}
 }
 public static void RemoveEmpty(string path)
 {
  if(!Directory.Exists(path))return;SafePath.RejectLinks(path);foreach(var d in Directory.EnumerateDirectories(path))RemoveEmpty(d);if(!Directory.EnumerateFileSystemEntries(path).Any())Directory.Delete(path);
 }
}
