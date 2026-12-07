using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace ShadowrunLauncher.Core;

public static class FrameRateSetting
{
    public const int DefaultLimit = 144;
    // DXVK 2.7.1 D3D9 reads d3d9.maxFrameRate. The old launcher wrote the
    // unsupported dxvk key; retain it only as a migration/readback fallback.
    private static readonly Regex Setting = new(@"^(\s*)(d3d9|dxvk)(\.maxFrameRate\s*=\s*)([^#\r\n]*)(.*)$");
    public static int Read(string root)
    {
        var path = SafePath.Resolve(root, "dxvk.conf");
        if (!File.Exists(path)) return 0;
        return ReadLines(File.ReadAllLines(path));
    }
    private static int ReadLines(IEnumerable<string> lines)
    {
        int? modern = null, legacy = null;
        foreach (var line in lines)
        {
            var match = Setting.Match(line);
            if (match.Success && int.TryParse(match.Groups[4].Value.Trim(), CultureInfo.InvariantCulture, out var value))
            {
                if (match.Groups[2].Value == "d3d9") modern = Math.Max(0, value);
                else legacy = Math.Max(0, value);
            }
        }
        return modern ?? legacy ?? 0;
    }
    public static void MigrateLegacy(string root, Action ensureGameClosed) => Write(root, null, ensureGameClosed);
    public static void Set(string root, int limit, Action ensureGameClosed)
    {
        if (limit is < 0 or > 1000) throw new IOException("Enter a frame-rate limit between 1 and 1000 FPS.");
        Write(root, limit, ensureGameClosed);
    }
    private static void Write(string root, int? requestedLimit, Action ensureGameClosed)
    {
        if (!File.Exists(SafePath.Resolve(root, "Shadowrun.exe"))) throw new IOException("Install Shadowrun before changing graphics settings.");
        ensureGameClosed();
        using var folderLock = UpdateService.Lock(root);
        if (UpdateService.HasPendingTransaction(root)) throw new IOException("Finish or repair the interrupted update first.");
        var path = SafePath.Resolve(root, "dxvk.conf");
        var text = "";
        Encoding encoding = new UTF8Encoding(false);
        if (File.Exists(path))
        {
            using var reader = new StreamReader(path, encoding, true);
            text = reader.ReadToEnd();
            encoding = reader.CurrentEncoding;
        }
        var limit = requestedLimit ?? ReadLines(text.Split('\n'));
        if (requestedLimit is null)
        {
            var matches = text.Split('\n').Select(line => Setting.Match(line)).Where(m => m.Success).ToList();
            // Explicit D3D9 settings win over the old UI-only value. Never
            // rewrite a player's manual setting as an automatic migration.
            if (matches.Any(m => m.Groups[2].Value == "d3d9") || !matches.Any(m =>
                m.Groups[2].Value == "dxvk" && int.TryParse(m.Groups[4].Value.Trim(), CultureInfo.InvariantCulture, out var value)
                && value is >= 0 and <= 1000) || limit > 1000) return;
        }
        var newline = text.Contains("\r\n") ? "\r\n" : "\n";
        var found = false;
        var lines = text.Split('\n');
        for (var i = 0; i < lines.Length; i++)
        {
            var line = lines[i].TrimEnd('\r');
            var match = Setting.Match(line);
            if (!match.Success) continue;
            found = true;
            // Update every active occurrence so a later duplicate cannot override it.
            lines[i] = match.Groups[1].Value + "d3d9" + match.Groups[3].Value + limit.ToString(CultureInfo.InvariantCulture) +
                (match.Groups[5].Value.Length > 0 ? " " + match.Groups[5].Value : "") +
                (lines[i].EndsWith('\r') ? "\r" : "");
        }
        text = string.Join('\n', lines);
        if (!found) text += (text.Length > 0 && !text.EndsWith('\n') ? newline : "") + "d3d9.maxFrameRate = " + limit.ToString(CultureInfo.InvariantCulture) + newline;
        var temp = SafePath.Resolve(root, "dxvk.conf." + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                using var writer = new StreamWriter(stream, encoding, leaveOpen: true);
                writer.Write(text); writer.Flush(); stream.Flush(true);
            }
            ensureGameClosed();
            File.Move(temp, path, true);
        }
        finally { if (File.Exists(temp)) File.Delete(temp); }
    }
}
