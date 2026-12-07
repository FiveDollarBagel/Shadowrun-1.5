namespace ShadowrunLauncher.Core;

// Caller holds the game-folder update lock. Keep an interrupted compatibility
// step visible across launcher restarts without probing on startup or Play.
public static class PrerequisiteSetup
{
    private static string Marker(string root)
    {
        // Internal metadata is intentionally excluded from release-manifest paths.
        var path = Path.Combine(UpdateService.Metadata(root), "prerequisites-pending.json");
        SafePath.RejectLinks(path);
        return path;
    }
    public static bool Pending(string root) => File.Exists(Marker(root));
    public static bool Required(string root, bool freshInstall, bool repair) => freshInstall || repair || Pending(root);
    public static void Begin(string root)
    {
        var path = Marker(root);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        UpdateService.SaveJson(path, new { pending = true });
    }
    public static async Task CompleteAsync(string root, Func<CancellationToken, Task> ensure, CancellationToken ct)
    {
        // Also safe for callers retrying this phase directly.
        Begin(root);
        ct.ThrowIfCancellationRequested();
        await ensure(ct);
        ct.ThrowIfCancellationRequested();
        File.Delete(Marker(root));
    }
}
