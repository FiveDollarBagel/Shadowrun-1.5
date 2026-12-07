using System.Net;
using System.Security.Cryptography;
using System.Text;
using ShadowrunLauncher.Core;

var tests = new (string Name, Func<Task> Run)[]
{
    ("fresh install, unchanged files, repair and seed preservation", InstallRepair),
    ("disabled DXVK stays disabled through repair and rollback", DisabledDxvk),
    ("DXVK conflicts and reserved manifest names rejected", DxvkConflict),
    ("hash mismatch leaves existing game untouched", BadHash),
    ("commit failure rolls back earlier replacements", CommitFailure),
    ("interrupted commit is recovered on next launch", Recovery),
    ("committed update is not rolled back during cleanup", CommittedRecovery),
    ("cancellation does not replace game files", Cancel),
    ("game launched during download prevents commit", BeforeCommit),
    ("unsafe manifest paths, URLs and duplicates are rejected", Validate),
    ("symlink game paths are rejected", Symlinks),
    ("failed release fetch leaves local metadata usable", Offline),
    ("install folder lock excludes a second updater", Lock),
    ("wrong content length never commits", WrongLength)
};
var failed = 0;
foreach (var test in tests)
{
    try { await test.Run(); Console.WriteLine($"PASS {test.Name}"); }
    catch (Exception e) { failed++; Console.Error.WriteLine($"FAIL {test.Name}: {e}"); }
}
Console.WriteLine($"{tests.Length - failed}/{tests.Length} passed");
return failed == 0 ? 0 : 1;

static async Task InstallRepair()
{
    using var f = new Fixture();
    var manifest = f.Manifest("1", "game-v1", "dll-v1", "default-settings");
    using var gate = UpdateService.Lock(f.Root);
    var plan = await f.Service.InspectAsync(f.Root, manifest, null, default);
    Assert(plan.Changed.Count == 3, "fresh install plan");
    await f.Service.ApplyAsync(f.Root, plan, null, default);
    Assert(UpdateService.Installed(f.Root)?.Version == "1", "record version");
    f.Write("settings.ini", "player-settings"); f.Write("my-mod.txt", "custom");
    Assert((await f.Service.InspectAsync(f.Root, manifest, null, default)).Changed.Count == 0, "unchanged not downloaded");
    manifest = f.Manifest("2", "game-v1", "dll-v2", "new-default-settings");
    plan = await f.Service.InspectAsync(f.Root, manifest, null, default);
    Assert(plan.Changed.Count == 1 && plan.Changed[0].Path == "xlive.dll", "only changed dll");
    await f.Service.ApplyAsync(f.Root, plan, null, default);
    Assert(f.Read("settings.ini") == "player-settings" && f.Read("my-mod.txt") == "custom", "preserve player files");
    f.Write("xlive.dll", "broken");
    plan = await f.Service.InspectAsync(f.Root, manifest, null, default);
    await f.Service.ApplyAsync(f.Root, plan, null, default);
    Assert(f.Read("xlive.dll") == "dll-v2", "repair");
}
static async Task DisabledDxvk()
{
    using var f = new Fixture();
    var m = f.Manifest("1", "game", "dll");
    var data = Encoding.UTF8.GetBytes("dxvk-release");
    var file = new GameFile("d3d9.dll", "https://test.example/dxvk", data.Length, Convert.ToHexString(SHA256.HashData(data)));
    m.Files.Add(file); f.Handler.Files[file.Url] = data;
    f.Write("d3d9_off.dll", "old-dxvk");
    using var gate = UpdateService.Lock(f.Root);
    var plan = await f.Service.InspectAsync(f.Root,m,null,default);
    await f.Service.ApplyAsync(f.Root,plan,null,default);
    Assert(!File.Exists(Path.Combine(f.Root,"d3d9.dll")), "disabled stays absent");
    Assert(f.Read("d3d9_off.dll")=="dxvk-release", "disabled file updated");
    Assert((await f.Service.InspectAsync(f.Root,m,null,default)).Changed.Count==0,"disabled accepted by inspection");
    f.Write("d3d9_off.dll","corrupted");
    plan=await f.Service.InspectAsync(f.Root,m,null,default);
    Assert(plan.Changed.Count==1,"disabled corruption found");
    await f.Service.ApplyAsync(f.Root,plan,null,default);
    Assert(f.Read("d3d9_off.dll")=="dxvk-release","disabled repaired");
    f.Write("d3d9_off.dll","old-again");
    var txn=Path.Combine(UpdateService.Metadata(f.Root),"transaction");
    Directory.CreateDirectory(Path.Combine(txn,"backup"));
    File.WriteAllText(Path.Combine(txn,"backup","0"),"before-interruption");
    UpdateService.SaveJson(Path.Combine(txn,"journal.json"),new UpdateService.Journal{Entries=[new("d3d9_off.dll",true,"0")]});
    UpdateService.Recover(f.Root);
    Assert(f.Read("d3d9_off.dll")=="before-interruption"&&!File.Exists(Path.Combine(f.Root,"d3d9.dll")),"disabled rollback target correct");
}
static async Task DxvkConflict()
{
    using var f=new Fixture(); var m=f.Manifest("1","game","dll");
    f.Write("d3d9.dll","a");f.Write("d3d9_off.dll","b");
    var file=new GameFile("d3d9.dll","https://test.example/dxvk",1,new string('a',64));
    m.Files.Add(file);
    await Throws<IOException>(()=>f.Service.InspectAsync(f.Root,m,null,default));
    m.Files.Add(file with {Path="d3d9_off.dll"});
    await Throws<InvalidDataException>(()=>Task.Run(()=>m.Validate()));
}
static async Task BadHash()
{
    using var f = new Fixture();
    f.Write("Shadowrun.exe", "old");
    var m = f.Manifest("2", "new", "dll");
    f.Handler.Files[m.Files[1].Url] = Encoding.UTF8.GetBytes("bad");
    await Throws<InvalidDataException>(() => f.Service.ApplyAsync(f.Root, new(m, m.Files), null, default));
    Assert(f.Read("Shadowrun.exe") == "old", "download before any replacements");
    Assert(!File.Exists(Path.Combine(f.Root, "xlive.dll")), "no partial install");
}
static async Task CommitFailure()
{
    using var f = new Fixture();
    f.Write("Shadowrun.exe", "original");
    Directory.CreateDirectory(Path.Combine(f.Root, "xlive.dll")); // A real conflict after the EXE replacement.
    var m = f.Manifest("2", "new", "dll");
    await Throws<IOException>(() => f.Service.ApplyAsync(f.Root, new(m, m.Files), null, default));
    Assert(f.Read("Shadowrun.exe") == "original", "rolled back previous file");
    Assert(UpdateService.Installed(f.Root) is null, "did not record failed version");
}
static Task Recovery()
{
    using var f = new Fixture();
    var txn = Path.Combine(UpdateService.Metadata(f.Root), "transaction");
    Directory.CreateDirectory(Path.Combine(txn, "backup"));
    f.Write("Shadowrun.exe", "half-installed"); f.Write("new.bin", "half-installed");
    File.WriteAllText(Path.Combine(txn, "backup", "0"), "original");
    UpdateService.SaveJson(Path.Combine(txn, "journal.json"), new UpdateService.Journal { Entries =
        [new("Shadowrun.exe", true, "0"), new("new.bin", false, "1")] });
    UpdateService.Recover(f.Root);
    UpdateService.Recover(f.Root); // Idempotent across subsequent starts.
    Assert(f.Read("Shadowrun.exe") == "original" && !File.Exists(Path.Combine(f.Root, "new.bin")), "recover old state");
    return Task.CompletedTask;
}
static Task CommittedRecovery()
{
    using var f = new Fixture();
    var txn = Path.Combine(UpdateService.Metadata(f.Root), "transaction");
    Directory.CreateDirectory(Path.Combine(txn, "backup"));
    f.Write("Shadowrun.exe", "new");
    File.WriteAllText(Path.Combine(txn, "backup", "0"), "old");
    UpdateService.SaveJson(Path.Combine(txn, "journal.json"), new UpdateService.Journal { Entries = [new("Shadowrun.exe", true, "0")] });
    File.WriteAllText(Path.Combine(txn, "committed"), "");
    UpdateService.Recover(f.Root);
    Assert(f.Read("Shadowrun.exe") == "new", "keep committed release");
    return Task.CompletedTask;
}
static async Task Cancel()
{
    using var f = new Fixture();
    f.Write("Shadowrun.exe", "old");
    var m = f.Manifest("2", "new", "dll");
    using var cancel = new CancellationTokenSource();
    f.Handler.OnRequest = () => cancel.Cancel();
    await Throws<OperationCanceledException>(() => f.Service.ApplyAsync(f.Root, new(m, m.Files), null, cancel.Token));
    Assert(f.Read("Shadowrun.exe") == "old", "cancel preserves old game");
}
static async Task BeforeCommit()
{
    using var f = new Fixture();
    f.Write("Shadowrun.exe", "old");
    var m = f.Manifest("2", "new", "dll");
    await Throws<IOException>(() => f.Service.ApplyAsync(f.Root, new(m, m.Files), null, default, () => throw new IOException("Game started")));
    Assert(f.Read("Shadowrun.exe") == "old", "guard after download");
}
static async Task Validate()
{
    using var f = new Fixture();
    foreach (var path in new[] { "../outside", "C:/file", "/absolute", "a\\b", "a/../b", "CON.txt", "NUL", "COM¹", "a./b", "file:stream", ".shadowrun-launcher/installed.json" })
        await Throws<InvalidDataException>(() => { SafePath.Validate(path); return Task.CompletedTask; });
    var m = f.Manifest("1", "a", "b");
    await Throws<InvalidDataException>(() => { (m with { Files = [.. m.Files, m.Files[0] with { Path = "SHADOWRUN.EXE" }] }).Validate(); return Task.CompletedTask; });
    await Throws<InvalidDataException>(() => { (m with { Files = [m.Files[0] with { Url = "http://unsafe.test/game" }, m.Files[1]] }).Validate(); return Task.CompletedTask; });
    await Throws<InvalidDataException>(() => { (m with { Files = [..m.Files, m.Files[1] with { Path = "xlive.dll/child" }] }).Validate(); return Task.CompletedTask; });
    await Throws<InvalidDataException>(() => { GameManifest.Parse("{}"); return Task.CompletedTask; });
}
static async Task Symlinks()
{
    if (OperatingSystem.IsWindows()) return; // Creating symlinks needs privileges on some Windows runners.
    using var f = new Fixture();
    using var outside = new Fixture();
    Directory.CreateSymbolicLink(Path.Combine(f.Root, "escape"), outside.Root);
    await Throws<IOException>(() => { SafePath.Resolve(f.Root, "escape/game.bin"); return Task.CompletedTask; });
    Directory.Delete(Path.Combine(f.Root, "escape"));
}
static async Task Offline()
{
    using var f = new Fixture();
    Directory.CreateDirectory(UpdateService.Metadata(f.Root));
    var m = f.Manifest("1", "a", "b");
    UpdateService.SaveJson(Path.Combine(UpdateService.Metadata(f.Root), "installed.json"), m);
    await Throws<HttpRequestException>(() => f.Service.FetchAsync("https://test.invalid/missing.json", default));
    Assert(UpdateService.Installed(f.Root)?.Version == "1", "offline retains metadata");
}
static async Task Lock()
{
    using var f = new Fixture();
    using var first = UpdateService.Lock(f.Root);
    await Throws<IOException>(() => { using var second = UpdateService.Lock(f.Root); return Task.CompletedTask; });
}
static async Task WrongLength()
{
    using var f = new Fixture();
    f.Write("Shadowrun.exe", "old");
    var m = f.Manifest("2", "new", "dll");
    f.Handler.Files[m.Files[0].Url] = Encoding.UTF8.GetBytes("too much data");
    await Throws<InvalidDataException>(() => f.Service.ApplyAsync(f.Root, new(m, m.Files), null, default));
    Assert(f.Read("Shadowrun.exe") == "old", "length validation");
}
static void Assert(bool value, string message) { if (!value) throw new Exception(message); }
static async Task Throws<T>(Func<Task> action) where T : Exception
{
    try { await action(); } catch (T) { return; }
    throw new Exception($"Expected {typeof(T).Name}");
}
sealed class Fixture : IDisposable
{
    public string Root { get; } = Path.Combine(Path.GetTempPath(), "shadowrun-test-" + Guid.NewGuid());
    public FakeHttp Handler { get; } = new();
    private readonly HttpClient http;
    public UpdateService Service { get; }
    public Fixture() { Directory.CreateDirectory(Root); http = new(Handler); Service = new(http); }
    public GameManifest Manifest(string version, string exe, string dll, string? settings = null)
    {
        var files = new List<GameFile> { File("Shadowrun.exe", exe), File("xlive.dll", dll) };
        if (settings is not null) files.Add(File("settings.ini", settings) with { Mode = "seed" });
        return new(1, version, "Shadowrun.exe", files);
    }
    private GameFile File(string path, string content)
    {
        var data = Encoding.UTF8.GetBytes(content);
        var hash = Convert.ToHexString(SHA256.HashData(data));
        var url = "https://test.invalid/" + hash;
        Handler.Files[url] = data;
        return new(path, url, data.Length, hash);
    }
    public void Write(string path, string value) => System.IO.File.WriteAllText(Path.Combine(Root, path), value);
    public string Read(string path) => System.IO.File.ReadAllText(Path.Combine(Root, path));
    public void Dispose() { http.Dispose(); Directory.Delete(Root, true); }
}
sealed class FakeHttp : HttpMessageHandler
{
    public Dictionary<string, byte[]> Files { get; } = [];
    public Action? OnRequest { get; set; }
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        OnRequest?.Invoke(); ct.ThrowIfCancellationRequested();
        var found = Files.TryGetValue(request.RequestUri!.AbsoluteUri, out var data);
        return Task.FromResult(new HttpResponseMessage(found ? HttpStatusCode.OK : HttpStatusCode.NotFound)
        { Content = new ByteArrayContent(data ?? []), RequestMessage = request });
    }
}
