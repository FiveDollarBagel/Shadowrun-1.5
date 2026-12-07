using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace ShadowrunLauncher.Core;

public sealed record UpdateProgress(string Message, long Completed = 0, long Total = 0, bool CanCancel = true);
public sealed record UpdatePlan(GameManifest Manifest, List<GameFile> Changed)
{
    public long DownloadBytes => Changed.Sum(f => f.Size);
}

// The UI and tests share this implementation; it has no WPF/Windows dependency.
public sealed class UpdateService(HttpClient http)
{
    public async Task<GameManifest> FetchAsync(string url, CancellationToken ct)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(30));
        using var response = await http.GetAsync(GameManifest.Https(url), HttpCompletionOption.ResponseHeadersRead, deadline.Token);
        CheckResponse(response);
        using var stream = await response.Content.ReadAsStreamAsync(deadline.Token);
        using var buffer = new MemoryStream();
        var chunk = new byte[65536];
        int count;
        while ((count = await stream.ReadAsync(chunk, deadline.Token)) != 0)
        {
            if (buffer.Length + count > 16 * 1024 * 1024) throw new InvalidDataException("Release manifest is too large.");
            buffer.Write(chunk, 0, count);
        }
        return GameManifest.Parse(Encoding.UTF8.GetString(buffer.ToArray()));
    }

    public async Task<UpdatePlan> InspectAsync(string root, GameManifest manifest, IProgress<UpdateProgress>? progress, CancellationToken ct)
    {
        manifest.Validate();
        var changed = new List<GameFile>();
        long completed = 0;
        var total = Math.Max(1, manifest.Files.Sum(f => Math.Max(1, f.Size)));
        for (var i = 0; i < manifest.Files.Count; i++)
        {
            ct.ThrowIfCancellationRequested();
            var file = manifest.Files[i];
            var path = SafePath.Resolve(root, TargetPath(root, file));
            var before = completed;
            if (!(file.Mode == "seed" && File.Exists(path)) &&
                !await MatchesAsync(path, file, ct, bytes => progress?.Report(new($"Checking {file.Path}", before + bytes, total)))) changed.Add(file);
            completed += Math.Max(1, file.Size);
            progress?.Report(new($"Checking {file.Path}", completed, total));
        }
        return new(manifest, changed);
    }

    // The disabled filename is a player preference, not a missing game file.
    public static string TargetPath(string root, GameFile file)
    {
        if (!file.Path.Equals("d3d9.dll", StringComparison.OrdinalIgnoreCase)) return file.Path;
        var active = SafePath.Resolve(root, "d3d9.dll");
        var disabled = SafePath.Resolve(root, "d3d9_off.dll");
        if (File.Exists(active) && File.Exists(disabled))
            throw new IOException("Both DXVK filenames exist. Resolve this conflict before updating.");
        return File.Exists(disabled) || (!File.Exists(active) && DxvkSetting.StoredDisabled(root)) ? "d3d9_off.dll" : "d3d9.dll";
    }

    public static string Metadata(string root) => Path.Combine(root, ".shadowrun-launcher");
    public static FileStream Lock(string root)
    {
        SafePath.RejectLinks(root);
        var metadata = Metadata(root);
        SafePath.RejectLinks(metadata);
        Directory.CreateDirectory(metadata);
        var path = Path.Combine(metadata, "lock");
        SafePath.RejectLinks(path);
        return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
    }

    public static GameManifest? Installed(string root)
    {
        var path = Path.Combine(Metadata(root), "installed.json");
        SafePath.RejectLinks(path);
        return File.Exists(path) ? GameManifest.Parse(File.ReadAllText(path)) : null;
    }

    public static bool HasPendingTransaction(string root) => Directory.Exists(Path.Combine(Metadata(root), "transaction"));

    // Caller holds Lock for recovery, inspection, staging and commit.
    public async Task ApplyAsync(string root, UpdatePlan plan, IProgress<UpdateProgress>? progress, CancellationToken ct, Action? beforeCommit = null)
    {
        plan.Manifest.Validate();
        var drive = new DriveInfo(Path.GetPathRoot(Path.GetFullPath(root))!);
        if (drive.AvailableFreeSpace < checked(plan.DownloadBytes + 64L * 1024 * 1024))
            throw new IOException("Not enough free disk space to stage this update safely.");
        Recover(root);
        var txn = Path.Combine(Metadata(root), "transaction");
        Directory.CreateDirectory(Path.Combine(txn, "new"));
        Directory.CreateDirectory(Path.Combine(txn, "backup"));
        var journal = new Journal();
        long received = 0;
        try
        {
            for (var i = 0; i < plan.Changed.Count; i++)
            {
                var file = plan.Changed[i];
                var stage = Path.Combine(txn, "new", i.ToString());
                var before = received;
                await DownloadAsync(file, stage, bytes => progress?.Report(new($"Downloading {file.Path}", before + bytes, plan.DownloadBytes)), ct);
                received += file.Size;
            }
            ct.ThrowIfCancellationRequested();
            beforeCommit?.Invoke();
            progress?.Report(new("Installing verified files…", 0, 0, false));
            // Cancellation is deliberately deferred during this short, recoverable commit.
            for (var i = 0; i < plan.Changed.Count; i++)
            {
                var file = plan.Changed[i];
                var relative = TargetPath(root, file);
                var destination = SafePath.Resolve(root, relative);
                if (file.Mode == "seed" && File.Exists(destination)) continue;
                Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
                var entry = new JournalEntry(relative, File.Exists(destination), i.ToString());
                journal.Entries.Add(entry);
                SaveJson(Path.Combine(txn, "journal.json"), journal);
                if (entry.HadOriginal) File.Move(destination, Path.Combine(txn, "backup", entry.Backup));
                File.Move(Path.Combine(txn, "new", i.ToString()), destination);
            }
            // Installed version participates in the same rollback as the game files.
            var installed = Path.Combine(Metadata(root), "installed.json");
            SafePath.RejectLinks(installed);
            journal.Entries.Add(new("@installed", File.Exists(installed), "installed"));
            SaveJson(Path.Combine(txn, "journal.json"), journal);
            if (File.Exists(installed)) File.Move(installed, Path.Combine(txn, "backup", "installed"));
            SaveJson(installed, plan.Manifest);
            using (var commit = new FileStream(Path.Combine(txn, "committed"), FileMode.CreateNew, FileAccess.Write))
                commit.Flush(true);
        }
        catch
        {
            Recover(root);
            throw;
        }
        ReleaseCleanup.RemoveDevelopmentFiles(root);
        // A cleanup failure must never roll back an already committed update.
        try { Directory.Delete(txn, true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    public static void Recover(string root)
    {
        var txn = Path.Combine(Metadata(root), "transaction");
        SafePath.RejectLinks(txn);
        if (!Directory.Exists(txn)) return;
        var journalPath = Path.Combine(txn, "journal.json");
        SafePath.RejectLinks(journalPath);
        SafePath.RejectLinks(Path.Combine(txn, "committed"));
        if (!File.Exists(Path.Combine(txn, "committed")) && File.Exists(journalPath))
        {
            var journal = JsonSerializer.Deserialize<Journal>(File.ReadAllText(journalPath), GameManifest.Json)
                ?? throw new IOException("The previous update journal cannot be read. Keep the transaction folder for recovery.");
            foreach (var entry in journal.Entries.AsEnumerable().Reverse())
            {
                if (!System.Text.RegularExpressions.Regex.IsMatch(entry.Backup, "\\A([0-9]+|installed)\\z"))
                    throw new InvalidDataException("Invalid update journal.");
                var target = entry.Path == "@installed" ? Path.Combine(Metadata(root), "installed.json") : SafePath.Resolve(root, entry.Path);
                SafePath.RejectLinks(target);
                var backup = Path.Combine(txn, "backup", entry.Backup);
                SafePath.RejectLinks(backup);
                if (File.Exists(backup))
                {
                    // Copy keeps the backup available if recovery itself is interrupted.
                    File.Copy(backup, target, true);
                }
                else if (!entry.HadOriginal && File.Exists(target)) File.Delete(target);
            }
        }
        Directory.Delete(txn, true);
    }

    public static void SaveJson<T>(string path, T value)
    {
        SafePath.RejectLinks(path);
        var temp = path + ".tmp";
        SafePath.RejectLinks(temp);
        using (var stream = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            JsonSerializer.Serialize(stream, value, GameManifest.Json);
            stream.Flush(true);
        }
        File.Move(temp, path, true);
    }

    private async Task DownloadAsync(GameFile file, string path, Action<long> progress, CancellationToken ct)
    {
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                using var headersDeadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
                headersDeadline.CancelAfter(TimeSpan.FromSeconds(60));
                using var response = await http.GetAsync(GameManifest.Https(file.Url), HttpCompletionOption.ResponseHeadersRead, headersDeadline.Token);
                CheckResponse(response);
                if (response.Content.Headers.ContentLength is long length && length != file.Size)
                    throw new InvalidDataException($"Download size did not match for {file.Path}.");
                await using var input = await response.Content.ReadAsStreamAsync(ct);
                await using var output = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None, 131072, true);
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                var buffer = new byte[131072];
                long total = 0;
                while (true)
                {
                    using var idle = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    idle.CancelAfter(TimeSpan.FromSeconds(60));
                    var count = await input.ReadAsync(buffer, idle.Token);
                    if (count == 0) break;
                    total += count;
                    if (total > file.Size) throw new InvalidDataException($"Download exceeded expected size: {file.Path}");
                    hash.AppendData(buffer, 0, count);
                    await output.WriteAsync(buffer.AsMemory(0, count), ct);
                    progress(total);
                }
                if (total != file.Size || !Convert.ToHexString(hash.GetHashAndReset()).Equals(file.Sha256, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException($"Verification failed for {file.Path}. Existing game files were not changed.");
                await output.FlushAsync(ct);
                output.Flush(true);
                return;
            }
            catch (HttpRequestException error) when (attempt < 2 && !ct.IsCancellationRequested &&
                (error.StatusCode is null || error.StatusCode == HttpStatusCode.TooManyRequests || (int)error.StatusCode >= 500))
            {
                await Task.Delay(TimeSpan.FromSeconds(attempt + 1), ct);
            }
        }
    }

    private static void CheckResponse(HttpResponseMessage response)
    {
        response.EnsureSuccessStatusCode();
        if (response.RequestMessage?.RequestUri is Uri final) GameManifest.Https(final.AbsoluteUri);
    }

    private static async Task<bool> MatchesAsync(string path, GameFile file, CancellationToken ct, Action<long>? progress = null)
    {
        if (!File.Exists(path) || new FileInfo(path).Length != file.Size) return false;
        await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 131072, true);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = new byte[131072]; long read = 0, lastReport = 0; int count;
        while ((count = await stream.ReadAsync(buffer, ct)) != 0) {
            hash.AppendData(buffer, 0, count); read += count;
            var now=Environment.TickCount64; if(now-lastReport>=40 || read==file.Size) {lastReport=now;progress?.Invoke(read);}
        }
        return Convert.ToHexString(hash.GetHashAndReset()).Equals(file.Sha256, StringComparison.OrdinalIgnoreCase);
    }

    public sealed class Journal { public List<JournalEntry> Entries { get; set; } = []; }
    public sealed record JournalEntry(string Path, bool HadOriginal, string Backup);
}
