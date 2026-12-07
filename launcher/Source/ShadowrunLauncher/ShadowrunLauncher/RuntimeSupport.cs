using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Reflection;
using ShadowrunLauncher.Core;
namespace ShadowrunLauncher;
public static class RuntimeSupport
{
 public static async Task<int> Probe(string argument,CancellationToken ct=default)
 {
  using var payload=Assembly.GetExecutingAssembly().GetManifestResourceStream("ShadowrunLauncher.SetupExtras.zip")??throw new IOException("Setup resources are missing.");
  return await TemporaryRuntimeProbe.RunAsync(payload,(tool,token)=>{
   var info=new ProcessStartInfo(tool){UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=Path.GetDirectoryName(tool)!};info.ArgumentList.Add(argument);
   return TemporaryRuntimeProbe.RunProcessAsync(info,TimeSpan.FromSeconds(20),token);
  },ct);
 }
 public static async Task RunInstaller(string path,string args)
 {
  using var p=Process.Start(new ProcessStartInfo(path,args){UseShellExecute=true,Verb="runas",WorkingDirectory=Path.GetDirectoryName(path)!})??throw new IOException("Could not start Microsoft setup.");
  await p.WaitForExitAsync();if(p.ExitCode==3010)throw new IOException("Microsoft setup requires a Windows restart. Restart, then try again.");
  if(p.ExitCode!=0&&p.ExitCode!=1638)throw new IOException("Microsoft setup did not complete (code "+p.ExitCode+").");
 }
 public static async Task EnsureSetupDirectX(Action<string> status)
 {
  status("Checking 32-bit DirectX components…");if((await Probe("--dx-only")&1)==0){status("DirectX components are already installed.");return;}
  var temp=Path.Combine(Path.GetTempPath(),"Shadowrun-DirectX-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(temp);
  try{
   status("Downloading Microsoft DirectX runtime…");var exe=Path.Combine(temp,"directx.exe");
   using(var http=new HttpClient{Timeout=TimeSpan.FromMinutes(15)})using(var response=await http.GetAsync("https://download.microsoft.com/download/8/4/a/84a35bf1-dafe-4ae8-82af-ad2ae20b6b14/directx_Jun2010_redist.exe",HttpCompletionOption.ResponseHeadersRead)){response.EnsureSuccessStatusCode();await using var output=File.Create(exe);await response.Content.CopyToAsync(output);}
   await VerifyMicrosoft(exe);var extract=Path.Combine(temp,"extracted");Directory.CreateDirectory(extract);
   using(var process=Process.Start(new ProcessStartInfo(exe,$"/Q /T:\"{extract}\""){UseShellExecute=false,CreateNoWindow=true})!){await process.WaitForExitAsync();if(process.ExitCode!=0)throw new IOException("DirectX extraction failed.");}
   var setup=Path.Combine(extract,"DXSETUP.exe");await VerifyMicrosoft(setup);status("Installing missing DirectX components. Accept the Windows permission prompt.");await RunInstaller(setup,"/silent");
   if((await Probe("--dx-only")&1)!=0)throw new IOException("DirectX setup finished, but required components still cannot load. Restart Windows and retry.");
  }finally{try{Directory.Delete(temp,true);}catch{}}
 }
 static async Task VerifyMicrosoft(string file)
 {
  var script="$s=Get-AuthenticodeSignature -LiteralPath '"+file.Replace("'","''")+"'; if($s.Status -ne 'Valid' -or $s.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation'){exit 1}";
  var info=new ProcessStartInfo("powershell.exe"){UseShellExecute=false,CreateNoWindow=true};foreach(var a in new[]{"-NoProfile","-NonInteractive","-Command",script})info.ArgumentList.Add(a);
  using var p=Process.Start(info)!;await p.WaitForExitAsync();if(p.ExitCode!=0)throw new IOException("Microsoft runtime signature verification failed.");
 }
}
