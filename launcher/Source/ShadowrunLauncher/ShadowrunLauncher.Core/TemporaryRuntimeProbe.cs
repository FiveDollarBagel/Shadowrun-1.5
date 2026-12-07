using System.Diagnostics;
using System.IO.Compression;

namespace ShadowrunLauncher.Core;

public static class TemporaryRuntimeProbe
{
    public const string FileName = "RuntimeProbe.exe";

    // The caller supplies the launcher's embedded ZIP, never an installed helper.
    public static async Task<int> RunAsync(Stream payload,
        Func<string, CancellationToken, Task<int>> run, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        using var archive = new ZipArchive(payload, ZipArchiveMode.Read, leaveOpen: true);
        var entry = archive.GetEntry(FileName) ?? throw new IOException("The embedded runtime check is missing.");
        var directory = Directory.CreateTempSubdirectory("Shadowrun-Runtime-").FullName;
        try
        {
            var tool = Path.Combine(directory, FileName);
            entry.ExtractToFile(tool);
            ct.ThrowIfCancellationRequested();
            var code = await run(tool, ct);
            if (code < 0 || code > 3) throw new IOException("Runtime check failed (code " + code + ").");
            return code;
        }
        finally
        {
            // A short retry handles transient antivirus/file-indexer locks.
            for (var attempt = 0; ; attempt++)
            {
                try { Directory.Delete(directory, true); break; }
                catch (IOException) when (attempt < 3) { await Task.Delay(100); }
                catch (UnauthorizedAccessException) when (attempt < 3) { await Task.Delay(100); }
            }
        }
    }

    public static async Task<int> RunProcessAsync(ProcessStartInfo info,
        TimeSpan timeout, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        using var process = Process.Start(info) ?? throw new IOException("Could not start the 32-bit runtime check.");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(timeout);
        try { await process.WaitForExitAsync(deadline.Token); }
        catch (OperationCanceledException)
        {
            // Release the executable before RunAsync removes its temporary folder.
            if (!process.HasExited)
            {
                try { process.Kill(entireProcessTree: true); }
                catch (InvalidOperationException) when (process.HasExited) { }
            }
            await process.WaitForExitAsync();
            ct.ThrowIfCancellationRequested();
            throw new IOException("The runtime check timed out. Please retry installation or Repair.");
        }
        return process.ExitCode;
    }
}
