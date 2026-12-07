namespace ShadowrunLauncher.Core;
public static class ReleaseCleanup
{
    // Only known development artifacts, after a verified public game commit.
    public static void RemoveDevelopmentFiles(string root) {
        var metadata=UpdateService.Metadata(root);
        foreach(var name in new[]{"local-test.json","local-test.json.tmp"}) {
            var path=Path.Combine(metadata,name);SafePath.RejectLinks(path);File.Delete(path);
        }
        var backups=Path.Combine(metadata,"test-backups");
        SafePath.RejectLinks(backups);
        if(Directory.Exists(backups)) DeleteTree(backups);
    }
    private static void DeleteTree(string path) {
        SafePath.RejectLinks(path);
        foreach(var entry in Directory.EnumerateFileSystemEntries(path)) {
            SafePath.RejectLinks(entry);
            if(Directory.Exists(entry)) DeleteTree(entry);else File.Delete(entry);
        }
        Directory.Delete(path);
    }
}
