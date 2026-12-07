using System.Text.Json;

namespace ShadowrunLauncher.Core;

public static class LauncherPayload
{
    public static bool InstallEntry(string name) => !name.EndsWith('/') &&
        !name.Equals(TemporaryRuntimeProbe.FileName, StringComparison.OrdinalIgnoreCase);

    // Runs before the old installed-files.json is overwritten. Use the existing
    // install rollback journal so a later failure restores the previous helper.
    public static void RetireLegacyProbe(string root, string stage,
        List<(string path, string? backup)> journal)
    {
        var tool = SafePath.Resolve(root, TemporaryRuntimeProbe.FileName);
        var manifest = SafePath.Resolve(root, "installed-files.json");
        if (!File.Exists(tool) || !File.Exists(manifest)) return;
        var files = JsonSerializer.Deserialize<string[]>(File.ReadAllText(manifest))
            ?? throw new IOException("The previous launcher installation record is invalid.");
        if (!files.Contains(TemporaryRuntimeProbe.FileName, StringComparer.OrdinalIgnoreCase)) return;
        var backup = SafePath.Resolve(stage, "backup/" + TemporaryRuntimeProbe.FileName);
        Directory.CreateDirectory(Path.GetDirectoryName(backup)!);
        File.Copy(tool, backup);
        journal.Add((tool, backup));
        File.Delete(tool);
    }
}
