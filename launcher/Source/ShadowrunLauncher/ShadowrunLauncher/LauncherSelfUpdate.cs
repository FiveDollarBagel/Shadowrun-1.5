using System.Diagnostics;
using System.Net.Http;
using System.IO;
using System.Reflection;
using System.Text.Json;
using System.Windows;
using Microsoft.Win32;
using ShadowrunLauncher.Core;
namespace ShadowrunLauncher;
public static class LauncherSelfUpdate
{
    public static readonly string CurrentVersion = typeof(LauncherSelfUpdate).Assembly
        .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0]
        ?? throw new InvalidOperationException("Launcher release version is missing.");
    public static string? Warning {get;private set;}
    private static readonly string Root=Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory);
    private static string[] Args => Environment.GetCommandLineArgs().Skip(1).ToArray();
    private static string StageRoot(string root)=>Path.Combine(root,".launcher-update");
    private static Process Start(string exe,params string[] args) {
        var p=new ProcessStartInfo(exe){UseShellExecute=false,WorkingDirectory=Path.GetDirectoryName(exe)!};
        foreach(var a in args)p.ArgumentList.Add(a);
        return Process.Start(p)??throw new IOException("Windows could not start the updated launcher.");
    }
    public static async Task<bool> CheckAsync(HttpClient http,string manifestUrl,Action<string> status,Action ensureGameClosed,CancellationToken cancellationToken=default) {
        if(Args.Contains("--skip-self-update") || Args.Contains("--update-complete"))return false;
        Warning=null;
        string? stage=null;
        try {
            // Finish an abandoned replacement before staging a different update.
            RecoverPrevious();
            var feed=new Uri(GameManifest.Https(manifestUrl),"launcher-update.json");
            status("Checking for launcher updates…");
            using var deadline=CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);deadline.CancelAfter(TimeSpan.FromMinutes(10));
            using var headerDeadline=CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);headerDeadline.CancelAfter(TimeSpan.FromSeconds(15));
            using var response=await http.GetAsync(feed,HttpCompletionOption.ResponseHeadersRead,headerDeadline.Token);
            if(response.StatusCode==System.Net.HttpStatusCode.NotFound)return false;
            response.EnsureSuccessStatusCode();
            if(response.RequestMessage?.RequestUri!=feed)throw new IOException("Launcher update feed was redirected.");
            await using var body=await response.Content.ReadAsStreamAsync(headerDeadline.Token);
            using var buffer=new MemoryStream();var chunk=new byte[1024];int count;
            while((count=await body.ReadAsync(chunk,headerDeadline.Token))!=0){if(buffer.Length+count>8192)throw new IOException("Launcher update metadata too large.");buffer.Write(chunk,0,count);}
            var release=LauncherRelease.Parse(System.Text.Encoding.UTF8.GetString(buffer.ToArray()),feed);
            if(!release.IsNewerThan(CurrentVersion))return false;
            ensureGameClosed();
            if(new DriveInfo(Path.GetPathRoot(Root)!).AvailableFreeSpace<release.Size*3+64L*1024*1024)throw new IOException("Not enough space for a launcher update.");
            stage=Path.Combine(StageRoot(Root),Guid.NewGuid().ToString("N"));SafePath.RejectLinks(stage);Directory.CreateDirectory(stage);
            var payload=Path.Combine(stage,"ShadowrunLauncher.exe");long last=0;
            await release.DownloadAsync(http,payload,bytes=>{var now=Environment.TickCount64;if(now-last>100||bytes==release.Size){last=now;status($"Updating launcher… {100*bytes/release.Size}%");}},deadline.Token);
            release.Verify(payload);ensureGameClosed();
            File.WriteAllText(Path.Combine(stage,"release.json"),JsonSerializer.Serialize(release,GameManifest.Json));
            status("Restarting launcher…");
            Start(payload,"--apply-launcher-update",Root,Environment.ProcessId.ToString()).Dispose();
            stage=null;return true;
        } catch(Exception e) when(e is IOException or InvalidDataException or UnauthorizedAccessException or System.Net.Http.HttpRequestException or OperationCanceledException or System.ComponentModel.Win32Exception or JsonException) {
            Warning="Launcher update could not finish. Your current launcher was kept. "+e.Message;return false;
        } finally { if(stage!=null)TryRemove(stage); }
    }
    public static void AcknowledgeStartup() {
        var args=Args;
        if(args.Length!=2||args[0]!="--update-complete"||!Guid.TryParseExact(args[1],"N",out _))return;
        var stage=Path.Combine(StageRoot(Root),args[1]);SafePath.RejectLinks(stage);
        var release=ReadRelease(stage,Root);
        if(release.Version!=CurrentVersion)throw new IOException("Updated launcher version did not match.");
        release.Verify(Environment.ProcessPath!);
        File.WriteAllText(Path.Combine(stage,"ready"),CurrentVersion);
    }
    private sealed record UpdateConfig(string ManifestUrl);
    private static LauncherRelease ReadRelease(string stage,string root) {
        var file=Path.Combine(stage,"release.json");SafePath.RejectLinks(file);
        if(new FileInfo(file).Length>8192)throw new IOException("Invalid update journal.");
        var config=JsonSerializer.Deserialize<UpdateConfig>(File.ReadAllText(Path.Combine(root,"launcher-config.json")),GameManifest.Json)!;
        return LauncherRelease.Parse(File.ReadAllText(file),new Uri(GameManifest.Https(config.ManifestUrl),"launcher-update.json"));
    }
    public static async Task<int> ApplyAsync(string root,int parentPid) {
        var stage=Root;
        try {
            root=Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));SafePath.RejectLinks(root);SafePath.RejectLinks(stage);
            if(Path.GetDirectoryName(stage)!=StageRoot(root)||!Guid.TryParseExact(Path.GetFileName(stage),"N",out _))throw new IOException("Invalid launcher update location.");
            var release=ReadRelease(stage,root);release.Verify(Environment.ProcessPath!);
            try {using var parent=Process.GetProcessById(parentPid);await parent.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(60));}catch(ArgumentException){}
            using var mutex=new Mutex(true,"Local\\ShadowrunRELauncher",out var created);
            if(!created)throw new IOException("Close all launchers before applying the update.");
            var games=Process.GetProcessesByName("Shadowrun");try{if(games.Length>0)throw new IOException("Close Shadowrun before updating the launcher.");}finally{foreach(var game in games)game.Dispose();}
            var target=Path.Combine(root,"ShadowrunLauncher.exe");var backup=Path.Combine(stage,"previous.exe");var next=Path.Combine(root,"ShadowrunLauncher.next.exe");
            SafePath.RejectLinks(target);SafePath.RejectLinks(backup);SafePath.RejectLinks(next);
            LauncherReplacement.Install(root,stage,Environment.ProcessPath!,release);
            mutex.ReleaseMutex(); mutex.Dispose();
            Process? child=null;
            try {
                child=Start(target,"--update-complete",Path.GetFileName(stage));
                var watch=Stopwatch.StartNew();
                while(watch.Elapsed<TimeSpan.FromSeconds(45)&&!File.Exists(Path.Combine(stage,"ready"))&&!child.HasExited)await Task.Delay(150);
                if(!File.Exists(Path.Combine(stage,"ready"))) {
                    if(!child.HasExited) { // Do not kill a possibly healthy but slow UI.
                        File.WriteAllText(Path.Combine(stage,"pending"),"Startup was not acknowledged; backup retained until the next launch.");return 1;
                    }
                    throw new IOException("The new launcher did not start successfully.");
                }
                File.Delete(backup);
                using var key=Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Uninstall\ShadowrunRELauncher",true);
                key?.SetValue("DisplayVersion",release.Version);
                TryRemove(stage);return 0;
            } catch {
                if(child==null||child.HasExited){LauncherReplacement.Rollback(root,stage);Start(target,"--skip-self-update").Dispose();}
                throw;
            } finally {child?.Dispose();}
        } catch(Exception e) {
            MessageBox.Show("Launcher update did not finish. "+e.Message,"Shadowrun Launcher");return 1;
        }
    }
    private static void RecoverPrevious() {
        var stages=StageRoot(Root);SafePath.RejectLinks(stages);if(!Directory.Exists(stages))return;
        foreach(var stage in Directory.GetDirectories(stages)) {
            SafePath.RejectLinks(stage);if(!Guid.TryParseExact(Path.GetFileName(stage),"N",out _))continue;
            var backup=Path.Combine(stage,"previous.exe");SafePath.RejectLinks(backup);
            if(File.Exists(backup)) {
                var release=ReadRelease(stage,Root);
                if(release.Version==CurrentVersion){release.Verify(Environment.ProcessPath!);File.Delete(backup);}
                else throw new IOException("A previous launcher update needs recovery. Run the latest setup in this folder.");
            }
            TryRemove(stage);
        }
    }
    private static void TryRemove(string stage) {
        try {SafePath.RejectLinks(stage);foreach(var file in Directory.EnumerateFileSystemEntries(stage)){SafePath.RejectLinks(file);if(File.Exists(file))File.Delete(file);}Directory.Delete(stage);}
        catch(IOException){}catch(UnauthorizedAccessException){}
    }
}
