using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Diagnostics;
using Microsoft.Win32;
using ShadowrunLauncher.Core;
namespace ShadowrunLauncher;
public static class BootstrapInstall
{
 public static async Task<int> Run(string root)
 {
  var status=Path.Combine(AppContext.BaseDirectory,"setup-status.txt");
  void Report(string text){File.WriteAllText(status,text,System.Text.Encoding.Unicode);}
  try{
   if(!Path.IsPathFullyQualified(root)||!Path.GetFileName(Path.TrimEndingDirectorySeparator(root)).Equals("Shadowrun",StringComparison.OrdinalIgnoreCase))throw new IOException("Invalid installation folder.");
   NoLinks(root);
   // DirectX can be cancelled/retried before modifying the existing installation.
   await RuntimeSupport.EnsureSetupDirectX(Report);
   Report("Installing launcher…");await Task.Run(()=>Install(root));
   Report("Launcher installed. Open it to sign in and download the game.");return 0;
  }catch(Exception error){
   try{File.WriteAllText(Path.Combine(Path.GetTempPath(),"Shadowrun-Setup-error.txt"),error.ToString());Report(error.Message+"\nDetails: %TEMP%\\Shadowrun-Setup-error.txt");}catch{}
   return 1;
  }
 }
 static void NoLinks(string path){for(string? p=path;p!=null;p=Path.GetDirectoryName(p))if((Directory.Exists(p)||File.Exists(p))&&(File.GetAttributes(p)&FileAttributes.ReparsePoint)!=0)throw new IOException("The installation folder contains a link. No installation was attempted.");}
 static void Install(string Root)
 {
  foreach(var name in new[]{"ShadowrunLauncher","Shadowrun"}){
   var processes=Process.GetProcessesByName(name);
   try{if(processes.Any(p=>p.Id!=Environment.ProcessId))throw new IOException("Close Shadowrun and the launcher, then retry.");}finally{foreach(var p in processes)p.Dispose();}
  }
  try{using var running=Mutex.OpenExisting(@"Global\ShadowrunRE.PlayerClient.A1");throw new IOException("Close Shadowrun before installing.");}catch(WaitHandleCannotBeOpenedException){}
  using var guard=new Mutex(false,"Local\\ShadowrunRE.Setup",out bool created);if(!created)throw new IOException("Another installer is running.");
  if(!Path.IsPathFullyQualified(Root)||!Path.GetFileName(Path.TrimEndingDirectorySeparator(Root)).Equals("Shadowrun",StringComparison.OrdinalIgnoreCase))throw new IOException("Invalid installation folder.");
  if(Path.GetFullPath(Root).Equals(Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory),StringComparison.OrdinalIgnoreCase))throw new IOException("Choose a permanent installation folder.");
  NoLinks(Root);NoLinks(Path.Combine(Root,"release"));
  if(File.Exists(Path.Combine(Root,"Shadowrun.exe")) || Directory.Exists(Path.Combine(Root,"Resources")))throw new IOException("Choose a launcher folder, not your existing game folder. The game belongs in its release subfolder.");
  Directory.CreateDirectory(Root);
  try{var probe=Path.Combine(Root,"write-test-"+Guid.NewGuid().ToString("N"));using(var f=new FileStream(probe,FileMode.CreateNew,FileAccess.Write,FileShare.None,1,FileOptions.DeleteOnClose)){} }
  catch(UnauthorizedAccessException){throw new IOException("Re-run setup normally to prepare folder permissions, or choose another installation folder.");}
var stage=Path.Combine(Root,"setup-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(stage);
  var written=new List<(string path,string? backup)>();var files=new List<string>();bool migratedGame=false, registryTouched=false, preserveRecovery=false;
  var shortcuts=new List<(string path,string? backup)>();
  const string uninstallKey=@"Software\Microsoft\Windows\CurrentVersion\Uninstall\ShadowrunRELauncher";
  var priorRegistry=new Dictionary<string,(object Value,RegistryValueKind Kind)>();
  using(var oldKey=Registry.CurrentUser.OpenSubKey(uninstallKey)){if(oldKey!=null)foreach(var name in oldKey.GetValueNames())priorRegistry[name]=(oldKey.GetValue(name)!,oldKey.GetValueKind(name));}

  try{
   using var stream=Assembly.GetExecutingAssembly().GetManifestResourceStream("ShadowrunLauncher.SetupExtras.zip")??throw new IOException("Setup resources are missing.");
   using var archive=new ZipArchive(stream);
   foreach(var e in archive.Entries){if(!LauncherPayload.InstallEntry(e.FullName))continue;var rel=e.FullName.Replace('/',Path.DirectorySeparatorChar);if(Path.IsPathRooted(rel)||rel.Split(Path.DirectorySeparatorChar).Any(x=>x is ".." or "." or ""))throw new IOException("Invalid installer payload.");var dest=Path.Combine(stage,rel);Directory.CreateDirectory(Path.GetDirectoryName(dest)!);e.ExtractToFile(dest);files.Add(rel);}
   File.Copy(Environment.ProcessPath!,Path.Combine(stage,"ShadowrunLauncher.exe"));files.Add("ShadowrunLauncher.exe");
   File.WriteAllText(Path.Combine(stage,"installed-files.json"),System.Text.Json.JsonSerializer.Serialize(files.Append("installed-files.json")));files.Add("installed-files.json");
   LauncherPayload.RetireLegacyProbe(Root,stage,written);
   foreach(var rel in files){var dst=Path.Combine(Root,rel);NoLinks(dst);Directory.CreateDirectory(Path.GetDirectoryName(dst)!);string? backup=null;if(File.Exists(dst)){backup=Path.Combine(stage,"backup",rel);Directory.CreateDirectory(Path.GetDirectoryName(backup)!);File.Copy(dst,backup);}written.Add((dst,backup));File.Copy(Path.Combine(stage,rel),dst,true);}
   var legacy=Path.Combine(Root,"Shadowrun");var release=Path.Combine(Root,"release");
   if(!Directory.Exists(release)&&Directory.Exists(legacy)&&(File.Exists(Path.Combine(legacy,"Shadowrun.exe"))||File.Exists(Path.Combine(legacy,".shadowrun-launcher","installed.json")))){NoLinks(legacy);Directory.Move(legacy,release);migratedGame=true;}
   registryTouched=true;using var key=Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Uninstall\ShadowrunRELauncher");key.SetValue("DisplayName","Shadowrun Launcher");key.SetValue("DisplayVersion",LauncherSelfUpdate.CurrentVersion);key.SetValue("InstallLocation",Root);key.SetValue("DisplayIcon",Path.Combine(Root,"ShadowrunLauncher.exe"));key.SetValue("UninstallString","\""+Path.Combine(Root,"ShadowrunLauncher.exe")+"\" --uninstall");key.SetValue("NoModify",1);key.SetValue("NoRepair",1);
   var t=Type.GetTypeFromProgID("WScript.Shell")??throw new IOException("Windows shortcut service is unavailable.");dynamic shell=Activator.CreateInstance(t)!;
   foreach(var folder in new[]{Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),Environment.GetFolderPath(Environment.SpecialFolder.Programs)}){
    var link=Path.Combine(folder,"Shadowrun Launcher.lnk");NoLinks(link);string? backup=null;
    if(File.Exists(link)){backup=Path.Combine(stage,"shortcut-"+shortcuts.Count+".lnk");File.Copy(link,backup);}shortcuts.Add((link,backup));
    dynamic shortcut=shell.CreateShortcut(link);shortcut.TargetPath=Path.Combine(Root,"ShadowrunLauncher.exe");shortcut.WorkingDirectory=Root;shortcut.Save();
   }
  }catch(Exception original){
   var errors=new List<Exception>();
   void Restore(Action action){try{action();}catch(Exception error){errors.Add(error);}}
   foreach(var item in shortcuts.AsEnumerable().Reverse())Restore(()=>{if(item.backup!=null)File.Copy(item.backup,item.path,true);else File.Delete(item.path);});
   Restore(()=>{if(registryTouched){Registry.CurrentUser.DeleteSubKeyTree(uninstallKey,false);if(priorRegistry.Count>0){using var restored=Registry.CurrentUser.CreateSubKey(uninstallKey);foreach(var pair in priorRegistry)restored.SetValue(pair.Key,pair.Value.Value,pair.Value.Kind);}}});
   Restore(()=>{if(migratedGame)Directory.Move(Path.Combine(Root,"release"),Path.Combine(Root,"Shadowrun"));});
   foreach(var entry in written.AsEnumerable().Reverse())Restore(()=>{if(entry.backup!=null)File.Copy(entry.backup,entry.path,true);else if(File.Exists(entry.path))File.Delete(entry.path);});
   if(errors.Count>0){preserveRecovery=true;errors.Insert(0,original);throw new AggregateException("Installation failed; some restoration needs attention. Recovery files retained at: "+stage,errors);}
   throw;
  }finally{if(!preserveRecovery){try{Directory.Delete(stage,true);}catch{}}}
 }
}
