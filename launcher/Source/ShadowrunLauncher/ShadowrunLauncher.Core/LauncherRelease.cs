using System.Text.Json;
using System.Text.RegularExpressions;
using System.Security.Cryptography;
namespace ShadowrunLauncher.Core;
public sealed record LauncherRelease(int SchemaVersion, string Version, string Url, long Size, string Sha256)
{
    public static LauncherRelease Parse(string text, Uri feed) {
        var r=JsonSerializer.Deserialize<LauncherRelease>(text,GameManifest.Json)??throw new InvalidDataException("Missing launcher release.");
        var uri=GameManifest.Https(r.Url);
        if(r.SchemaVersion!=1 || !System.Version.TryParse(r.Version,out _) ||
           r.Size<1024 || r.Size>256L*1024*1024 || !Regex.IsMatch(r.Sha256??"",@"\A[0-9a-f]{64}\z") ||
           uri.AbsoluteUri!=new Uri(feed,"launcher/"+r.Sha256+"/ShadowrunLauncher.exe").AbsoluteUri)
            throw new InvalidDataException("Invalid launcher update metadata.");
        return r;
    }
    private static Version ComparableVersion(string text)
    {
        var version = new Version(text);
        return new Version(version.Major, version.Minor, Math.Max(0, version.Build), Math.Max(0, version.Revision));
    }
    public bool IsNewerThan(string current) => ComparableVersion(Version) > ComparableVersion(current);
    public async Task DownloadAsync(HttpClient http,string destination,Action<long> progress,CancellationToken ct) {
        using var response=await http.GetAsync(GameManifest.Https(Url),HttpCompletionOption.ResponseHeadersRead,ct);
        response.EnsureSuccessStatusCode();
        if(response.RequestMessage?.RequestUri?.AbsoluteUri!=Url)throw new IOException("Launcher download was redirected.");
        if(response.Content.Headers.ContentLength is long length && length!=Size)throw new IOException("Launcher download size mismatch.");
        await using var input=await response.Content.ReadAsStreamAsync(ct);
        await using var output=new FileStream(destination,FileMode.CreateNew,FileAccess.Write,FileShare.None,131072,true);
        using var hash=IncrementalHash.CreateHash(HashAlgorithmName.SHA256);var buffer=new byte[131072];long received=0;int count;
        while(true){using var idle=CancellationTokenSource.CreateLinkedTokenSource(ct);idle.CancelAfter(TimeSpan.FromSeconds(30)); count=await input.ReadAsync(buffer,idle.Token);if(count==0)break;
            received+=count;if(received>Size)throw new IOException("Launcher download exceeded expected size.");
            hash.AppendData(buffer,0,count);await output.WriteAsync(buffer.AsMemory(0,count),ct);progress(received);
        }
        if(received!=Size || !Convert.ToHexString(hash.GetHashAndReset()).Equals(Sha256,StringComparison.OrdinalIgnoreCase))throw new IOException("Launcher update verification failed.");
        await output.FlushAsync(ct);output.Flush(true);
    }
    public void Verify(string path) {
        SafePath.RejectLinks(path);
        using var f=File.OpenRead(path);
        if(f.Length!=Size||!Convert.ToHexString(SHA256.HashData(f)).Equals(Sha256,StringComparison.OrdinalIgnoreCase))throw new IOException("Launcher update verification failed.");
    }
}
