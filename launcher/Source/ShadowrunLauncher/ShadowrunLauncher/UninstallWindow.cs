using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using ShadowrunLauncher.Core;
namespace ShadowrunLauncher;
public class UninstallWindow:Window
{
 const string Key=@"Software\Microsoft\Windows\CurrentVersion\Uninstall\ShadowrunRELauncher";
 public static string RegisteredRoot(){using var key=Registry.CurrentUser.OpenSubKey(Key);return key?.GetValue("InstallLocation") as string??throw new IOException("No registered launcher installation was found.");}
 public static void CleanupHelper()
 {
  try{
   var dir=Path.GetDirectoryName(Environment.ProcessPath!)!;var name=Path.GetFileName(dir);
   var prefix=name.StartsWith("Shadowrun-Uninstall-")?"Shadowrun-Uninstall-":name.StartsWith("Shadowrun-Remove-")?"Shadowrun-Remove-":"";
   if(prefix.Length==0||!Guid.TryParseExact(name[prefix.Length..],"N",out _)||!string.Equals(Path.GetDirectoryName(dir),Path.TrimEndingDirectorySeparator(Path.GetTempPath()),StringComparison.OrdinalIgnoreCase))return;
   var script="try { $p=[Diagnostics.Process]::GetProcessById("+Environment.ProcessId+"); if(!$p.WaitForExit(60000)){exit} } catch {} ; Remove-Item -LiteralPath '"+dir.Replace("'","''")+"' -Recurse -Force";
   var info=new ProcessStartInfo("powershell.exe"){UseShellExecute=false,CreateNoWindow=true};foreach(var a in new[]{"-NoProfile","-NonInteractive","-EncodedCommand",Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(script))})info.ArgumentList.Add(a);Process.Start(info)?.Dispose();
  }catch{}
 }

 public static void StartHelper(string root)
 {
  var temp=Path.Combine(Path.GetTempPath(),"Shadowrun-Uninstall-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(temp);
  var target=Path.Combine(temp,"ShadowrunUninstall.exe");File.Copy(Environment.ProcessPath!,target);
  var info=new ProcessStartInfo(target){UseShellExecute=false};info.ArgumentList.Add("--uninstall-at");info.ArgumentList.Add(root);info.ArgumentList.Add(Environment.ProcessId.ToString());Process.Start(info);
 }
 public UninstallWindow(string root,int previous=0)
 {
  Title="Uninstall Shadowrun";var panel=CompactTheme.Apply(this,"UNINSTALL");
  var keep=new RadioButton{Content="Keep preferences",IsChecked=true,Foreground=Foreground,Margin=new Thickness(0,2,0,6)};
  var all=new RadioButton{Content="Delete everything",Foreground=Foreground,Margin=new Thickness(0,2,0,6)};
  panel.Children.Add(keep);panel.Children.Add(all);panel.Children.Add(CompactTheme.Text("Keep controls, FOV, DXVK and profile settings, or remove them too. Saved login is cleared either way."));
  var status=CompactTheme.Text("");panel.Children.Add(status);var remove=new Button{Content="UNINSTALL"};CompactTheme.SetPrimary(this,remove);bool busy=false,done=false;
  Closing+=(_,e)=>{if(busy)e.Cancel=true;};
  remove.Click+=async(_,_)=>{if(done){Close();return;}busy=true;remove.IsEnabled=false;keep.IsEnabled=false;all.IsEnabled=false;
   try{
    if(previous>0){try{using var p=Process.GetProcessById(previous);using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(10));await p.WaitForExitAsync(timeout.Token);}catch(ArgumentException){}}
    if(!Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar).Equals(Path.GetFullPath(RegisteredRoot()).TrimEnd(Path.DirectorySeparatorChar),StringComparison.OrdinalIgnoreCase))throw new IOException("This is no longer the registered installation. No files removed.");
    foreach(var name in new[]{"Shadowrun","ShadowrunLauncher"}){var processes=Process.GetProcessesByName(name);try{if(processes.Any(p=>p.Id!=Environment.ProcessId))throw new IOException("Close Shadowrun and the launcher, then retry.");}finally{foreach(var p in processes)p.Dispose();}}
    try{using var running=Mutex.OpenExisting(@"Global\ShadowrunRE.PlayerClient.A1");throw new IOException("Close the running game before uninstalling.");}catch(WaitHandleCannotBeOpenedException){}
    using var guard=new Mutex(false,"Local\\ShadowrunRE.Setup",out bool created);if(!created)throw new IOException("Setup is currently running.");
    var leaf=Directory.Exists(Path.Combine(root,"release"))?"release":"Shadowrun";
    var data=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"ShadowrunRE");var preserve=keep.IsChecked==true;
    if(preserve)DxvkSetting.SavePreference(Path.Combine(root,leaf));
    var files=RemovalPlan.Build(root,leaf,preserve,data);status.Text="Removing installation…";
    await Task.Run(()=>{foreach(var file in files){SafePath.RejectLinks(file);File.Delete(file);}RemovalPlan.RemoveEmpty(Path.Combine(root,leaf));});
    if(preserve)SavedDiscordSession.Clear();else {RemovalPlan.RemoveEmpty(Path.Combine(data,"Profiles"));RemovalPlan.RemoveEmpty(Path.Combine(data,"Launcher"));}
    foreach(var folder in new[]{Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),Environment.GetFolderPath(Environment.SpecialFolder.Programs)}){var link=Path.Combine(folder,"Shadowrun Launcher.lnk");if(File.Exists(link)){dynamic shell=Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell")!)!;dynamic shortcut=shell.CreateShortcut(link);if(string.Equals((string)shortcut.TargetPath,Path.Combine(root,"ShadowrunLauncher.exe"),StringComparison.OrdinalIgnoreCase))File.Delete(link);}}
    Registry.CurrentUser.DeleteSubKeyTree(Key,false);RemovalPlan.RemoveEmpty(Path.Combine(root,"Audio"));if(Directory.Exists(root)&&!Directory.EnumerateFileSystemEntries(root).Any())Directory.Delete(root);
    status.Text=preserve?"Uninstalled. Your preferences were kept; saved login was cleared.":"Uninstalled. Game files and Shadowrun RE user settings were removed.";done=true;remove.Content="CLOSE";status.BringIntoView();
   }catch(Exception error){var log=Path.Combine(Path.GetTempPath(),"Shadowrun-Uninstall-error.txt");try{File.WriteAllText(log,error.ToString());}catch{}status.Text=error.Message+"\nDetails: "+log;status.BringIntoView();keep.IsEnabled=true;all.IsEnabled=true;}
   finally{busy=false;remove.IsEnabled=true;}
  };
 }
}
