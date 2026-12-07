using System.Diagnostics;
using System.IO.Compression;
using System.Text.Json;
using ShadowrunLauncher.Core;

int count = 0;
void Check(bool ok, string label) { if (!ok) throw new Exception(label); count++; Console.WriteLine("PASS " + label); }
MemoryStream Payload(bool helper = true, string content = "embedded helper bytes")
{
    var stream = new MemoryStream();
    using (var zip = new ZipArchive(stream, ZipArchiveMode.Create, true))
    {
        if (helper) { using var writer = new StreamWriter(zip.CreateEntry("RuntimeProbe.exe").Open()); writer.Write(content); }
        using var ignored = new StreamWriter(zip.CreateEntry("../not-a-runtime-file").Open()); ignored.Write("do not extract");
    }
    stream.Position = 0; return stream;
}
bool Gone(string tool) => !Directory.Exists(Path.GetDirectoryName(tool));
string path = "";
using (var payload = Payload())
{
    var result = await TemporaryRuntimeProbe.RunAsync(payload, (tool, ct) =>
    {
        path = tool;
        Check(File.ReadAllText(tool) == "embedded helper bytes" && Directory.GetFiles(Path.GetDirectoryName(tool)!).Length == 1,
            "extracts exact embedded helper only, ignoring other ZIP entries");
        return Task.FromResult(3);
    });
    Check(result == 3 && Gone(path), "returns missing-runtime bitmask and removes temporary folder");
}
using (var payload = Payload())
{
    try { await TemporaryRuntimeProbe.RunAsync(payload, (tool, ct) => { path = tool; throw new IOException("start failed"); }); throw new Exception("accepted failure"); }
    catch (IOException) { Check(Gone(path), "process-start failure cleans up extracted helper"); }
}
using (var payload = Payload())
{
    try { await TemporaryRuntimeProbe.RunAsync(payload, (tool, ct) => { path = tool; return Task.FromResult(128); }); throw new Exception("accepted invalid exit"); }
    catch (IOException) { Check(Gone(path), "invalid helper exit code fails and cleans up"); }
}
using (var payload = Payload())
{
    try { await TemporaryRuntimeProbe.RunAsync(payload, (tool, ct) => { path = tool; throw new OperationCanceledException(); }); throw new Exception("accepted cancellation"); }
    catch (OperationCanceledException) { Check(Gone(path), "cancelled check cleans up temporary folder"); }
}
using (var payload = Payload())
using (var cancel = new CancellationTokenSource())
{
    cancel.Cancel(); bool started = false;
    try { await TemporaryRuntimeProbe.RunAsync(payload, (tool, ct) => { started = true; return Task.FromResult(0); }, cancel.Token); throw new Exception("accepted cancelled start"); }
    catch (OperationCanceledException) { Check(!started, "pre-cancelled check never extracts/runs helper"); }
}
using (var payload = Payload(false))
{
    bool started = false;
    try { await TemporaryRuntimeProbe.RunAsync(payload, (tool, ct) => { started = true; return Task.FromResult(0); }); throw new Exception("accepted missing entry"); }
    catch (IOException) { Check(!started, "missing embedded helper fails without running an installed copy"); }
}
using (var first = Payload())
using (var second = Payload())
{
    var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    string a = "", b = "";
    var taskA = TemporaryRuntimeProbe.RunAsync(first, async (tool, ct) => { a = tool; await release.Task; return 0; });
    var taskB = TemporaryRuntimeProbe.RunAsync(second, async (tool, ct) => { b = tool; await release.Task; return 0; });
    Check(a != b && File.Exists(a) && File.Exists(b), "simultaneous checks use separate temporary folders");
    release.SetResult(); await Task.WhenAll(taskA, taskB);
    Check(Gone(a) && Gone(b), "each simultaneous check cleans up only its own folder");
}

// Real process lifetime checks on the build host; Windows executable/UAC tests
// are still required on a Windows machine.
if (!OperatingSystem.IsWindows())
{
    foreach (var cancelled in new[] { false, true })
    {
        using var payload = Payload(content: "echo $$ > \"$0.pid\"\nexec sleep 30\n");
        using var cancel = new CancellationTokenSource();
        int pid = 0; bool expected = false;
        try
        {
            await TemporaryRuntimeProbe.RunAsync(payload, async (tool, ct) =>
            {
                path = tool;
                var info = new ProcessStartInfo("/bin/sh") { UseShellExecute = false, CreateNoWindow = true };
                info.ArgumentList.Add(tool);
                var task = TemporaryRuntimeProbe.RunProcessAsync(info, TimeSpan.FromSeconds(2), ct);
                var timer = Stopwatch.StartNew();
                while (!File.Exists(tool + ".pid") && timer.Elapsed < TimeSpan.FromSeconds(1)) await Task.Delay(10);
                pid = int.Parse(await File.ReadAllTextAsync(tool + ".pid"));
                if (cancelled) cancel.Cancel();
                return await task;
            }, cancel.Token);
        }
        catch (IOException e) when (!cancelled && e.Message.Contains("timed out")) { expected = true; }
        catch (OperationCanceledException) when (cancelled) { expected = true; }
        bool exited;
        try { using var p = Process.GetProcessById(pid); exited = p.HasExited; } catch (ArgumentException) { exited = true; }
        Check(expected && pid > 0 && exited && Gone(path), cancelled
            ? "cancellation terminates real helper process before deleting its folder"
            : "timeout terminates real helper process before deleting its folder");
    }
}

var root = Directory.CreateTempSubdirectory("shadowrun-probe-upgrade-").FullName;
try
{
    var stage = Path.Combine(root, "stage"); Directory.CreateDirectory(stage);
    var tool = Path.Combine(root, "RuntimeProbe.exe"); var manifest = Path.Combine(root, "installed-files.json");
    var journal = new List<(string path, string? backup)>();
    LauncherPayload.RetireLegacyProbe(root, stage, journal);
    Check(journal.Count == 0, "fresh installation has no legacy helper to retire");
    File.WriteAllText(tool, "old helper");
    LauncherPayload.RetireLegacyProbe(root, stage, journal);
    Check(File.Exists(tool) && journal.Count == 0, "untracked file is preserved");
    File.WriteAllText(manifest, JsonSerializer.Serialize(new[] { "ShadowrunLauncher.exe" }));
    LauncherPayload.RetireLegacyProbe(root, stage, journal);
    Check(File.Exists(tool) && journal.Count == 0, "only installer-owned helper is eligible for removal");
    File.WriteAllText(manifest, JsonSerializer.Serialize(new[] { "ShadowrunLauncher.exe", "RuntimeProbe.exe" }));
    LauncherPayload.RetireLegacyProbe(root, stage, journal);
    Check(!File.Exists(tool) && journal.Count == 1 && File.ReadAllText(journal[0].backup!) == "old helper",
        "upgrade removes old helper after recording intact rollback backup");
    foreach (var item in journal.AsEnumerable().Reverse()) File.Copy(item.backup!, item.path, true);
    Check(File.ReadAllText(tool) == "old helper", "same installer rollback journal restores retired helper");
    journal.Clear();
    try { LauncherPayload.RetireLegacyProbe(root, stage, journal); throw new Exception("overwrote backup"); }
    catch (IOException) { Check(File.Exists(tool) && journal.Count == 0, "backup failure leaves old helper untouched"); }
    File.WriteAllText(manifest, "invalid json");
    try { LauncherPayload.RetireLegacyProbe(root, stage, journal); throw new Exception("accepted bad manifest"); }
    catch (JsonException) { Check(File.Exists(tool), "invalid ownership record never deletes helper"); }
    File.Delete(tool);
    var outside = Path.Combine(root, "unrelated"); File.WriteAllText(outside, "untouched");
    File.CreateSymbolicLink(tool, outside);
    try { LauncherPayload.RetireLegacyProbe(root, stage, journal); throw new Exception("accepted helper link"); }
    catch (IOException) { Check(File.ReadAllText(outside) == "untouched", "linked helper rejected without changing its target"); }
    File.Delete(tool);
    var entries = new[] { "RuntimeProbe.exe", "Audio/", "Audio/buttonClick.wav", "installation.json", "launcher-config.json" };
    Check(entries.Where(LauncherPayload.InstallEntry).SequenceEqual(new[] { "Audio/buttonClick.wav", "installation.json", "launcher-config.json" }),
        "installed payload and manifest exclude RuntimeProbe while retaining launcher files");
}
finally { Directory.Delete(root, true); }
Console.WriteLine($"{count} embedded-probe checks passed");
