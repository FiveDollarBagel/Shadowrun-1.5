using ShadowrunLauncher.Core;
using System.Text;

var root = Path.Combine(Path.GetTempPath(), "shadowrun-pkg6-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(root);
var passed = 0;
void Check(bool value, string label) { if (!value) throw new Exception(label); Console.WriteLine("PASS " + label); passed++; }
void Refuses(Action action, string label) { try { action(); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { Check(true, label); return; } throw new Exception(label); }
try
{
    var path = Path.Combine(root, "dxvk.conf");
    File.WriteAllText(Path.Combine(root, "Shadowrun.exe"), "fixture");
    Check(FrameRateSetting.Read(root) == 0, "missing config defaults to unlimited");
    File.WriteAllText(path, "# personal config\r\ndxvk.maxFrameRate = 0 # cap\r\nd3d9.presentInterval = 0\r\n", new UTF8Encoding(false));
    FrameRateSetting.Set(root, 144, () => {});
    Check(FrameRateSetting.Read(root) == 144, "enabled limiter reads back");
    Check(File.ReadAllText(path) == "# personal config\r\nd3d9.maxFrameRate = 144 # cap\r\nd3d9.presentInterval = 0\r\n", "comments, other settings and CRLF preserved");
    Check(!File.ReadAllBytes(path).Take(3).SequenceEqual(new byte[]{239,187,191}), "UTF8 without BOM preserved");
    FrameRateSetting.Set(root, 0, () => {});
    Check(FrameRateSetting.Read(root) == 0, "uncheck restores unlimited");
    File.WriteAllText(path, "# dxvk.maxFrameRate = 30\ndxvk.maxFrameRate=60\ndxvk.maxFrameRate = 90\n", Encoding.Unicode);
    FrameRateSetting.Set(root, 240, () => {});
    Check(File.ReadAllText(path) == "# dxvk.maxFrameRate = 30\nd3d9.maxFrameRate=240\nd3d9.maxFrameRate = 240\n", "duplicate active settings updated, commented setting retained");
    Check(File.ReadAllBytes(path).Take(2).SequenceEqual(new byte[]{255,254}), "UTF16 BOM preserved");
    File.WriteAllText(path, "d3d9.presentInterval = 0");
    FrameRateSetting.Set(root, 120, () => {});
    Check(File.ReadAllText(path) == "d3d9.presentInterval = 0\nd3d9.maxFrameRate = 120\n", "missing setting appended on its own line");
    var original = File.ReadAllBytes(path);
    Refuses(() => FrameRateSetting.Set(root, 1001, () => {}), "invalid cap refused");
    Refuses(() => FrameRateSetting.Set(root, 90, () => throw new IOException("running")), "running game refused");
    using (UpdateService.Lock(root)) Refuses(() => FrameRateSetting.Set(root, 90, () => {}), "concurrent update refused");
    Directory.CreateDirectory(Path.Combine(UpdateService.Metadata(root), "transaction"));
    Refuses(() => FrameRateSetting.Set(root, 90, () => {}), "pending recovery refused");
    Directory.Delete(Path.Combine(UpdateService.Metadata(root), "transaction"));
    int calls = 0;
    Refuses(() => FrameRateSetting.Set(root, 90, () => { if (++calls == 2) throw new IOException("game started"); }), "late game start preserves original config");
    Check(File.ReadAllBytes(path).SequenceEqual(original) && !Directory.GetFiles(root, "*.tmp").Any(), "failed writes leave original and no temp debris");
    File.Delete(path);
    FrameRateSetting.Set(root, 60, () => {});
    Check(FrameRateSetting.Read(root) == 60, "new config can be created");
    File.Delete(path);
    var external = Path.Combine(root, "external.conf"); File.WriteAllText(external, "unchanged");
    File.CreateSymbolicLink(path, external);
    Refuses(() => FrameRateSetting.Set(root, 60, () => {}), "config symlink refused");
    Check(File.ReadAllText(external) == "unchanged", "symlink target untouched");

    var prior = SynchronizationContext.Current;
    var context = new QueuedContext(); SynchronizationContext.SetSynchronizationContext(context);
    try
    {
        var text = "";
        var old = new ScopedProgress<string>(s => text = s);
        old.Report("Checking binkw32.dll"); context.Drain();
        Check(text == "Checking binkw32.dll", "active progress is delivered");
        old.Report("Installing verified files…"); old.Dispose(); text = "Game is up to date."; context.Drain();
        Check(text == "Game is up to date.", "queued progress cannot overwrite completion");
        var next = new ScopedProgress<string>(s => text = s);
        old.Report("stale from previous check"); next.Report("Downloading update…"); context.Drain();
        Check(text == "Downloading update…", "old phase cannot overwrite next phase");
        next.Report("late download"); next.Dispose(); text = "Cancelled."; context.Drain();
        Check(text == "Cancelled.", "queued progress cannot overwrite cancellation");
    }
    finally { SynchronizationContext.SetSynchronizationContext(prior); }
    Console.WriteLine($"{passed} checks passed");
}
finally { Directory.Delete(root, true); }
class QueuedContext : SynchronizationContext
{
    private readonly Queue<Action> queue = new();
    public override void Post(SendOrPostCallback callback, object? state) => queue.Enqueue(() => callback(state));
    public void Drain() { while (queue.TryDequeue(out var action)) action(); }
}
