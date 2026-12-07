using System.IO;
using ShadowrunLauncher.Core;
namespace ShadowrunLauncher;
public static class Prerequisites
{
 public static async Task EnsureAsync(string root,CancellationToken ct)
 {
  ct.ThrowIfCancellationRequested();
  var missing=await RuntimeSupport.Probe(Path.Combine(root,"Shadowrun.exe"),ct);ct.ThrowIfCancellationRequested();if(missing==0)return;
  var names=new List<string>();if((missing&1)!=0)names.Add("DirectX legacy components");if((missing&2)!=0)names.Add("Visual C++ 2005 x86");
  if(System.Windows.MessageBox.Show("Install missing Microsoft runtimes: "+string.Join(", ",names)+"?","Shadowrun compatibility",System.Windows.MessageBoxButton.OKCancel)!=System.Windows.MessageBoxResult.OK)throw new OperationCanceledException();
  ct.ThrowIfCancellationRequested();
  if((missing&2)!=0)await RuntimeSupport.RunInstaller(SafePath.Resolve(root,"Prerequisites/vcredist_x86.exe"),"");
  if((missing&1)!=0)await RuntimeSupport.RunInstaller(SafePath.Resolve(root,"Prerequisites/DirectX/DXSETUP.exe"),"/silent");
  if(await RuntimeSupport.Probe(Path.Combine(root,"Shadowrun.exe"),ct)!=0)throw new IOException("Required runtimes still cannot load. Restart Windows and retry.");
 }
}
