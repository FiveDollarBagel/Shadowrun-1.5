using System.Text.Json;
using System.Text.RegularExpressions;

namespace ShadowrunLauncher.Core;

public sealed record GameFile(string Path, string Url, long Size, string Sha256, string Mode = "managed");
public sealed record GameManifest(int SchemaVersion, string Version, string Executable, List<GameFile> Files)
{
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { WriteIndented = true };

    public static GameManifest Parse(string json)
    {
        var manifest = JsonSerializer.Deserialize<GameManifest>(json, Json)
            ?? throw new InvalidDataException("The release manifest is empty.");
        manifest.Validate();
        return manifest;
    }

    public void Validate()
    {
        if (SchemaVersion != 1 || string.IsNullOrWhiteSpace(Version) || Version.Length > 80 ||
            Version.Any(char.IsControl) || Files is null || Files.Count is < 2 or > 50000)
            throw new InvalidDataException("This release manifest is not supported.");
        if (!string.Equals(Executable, "Shadowrun.exe", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("The release must launch Shadowrun.exe.");
        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        long total = 0;
        foreach (var file in Files)
        {
            if (file is null) throw new InvalidDataException("Invalid release file.");
            SafePath.Validate(file.Path);
            Https(file.Url);
            if (!paths.Add(file.Path) || file.Size < 0 || file.Size > 40L * 1024 * 1024 * 1024 ||
                file.Sha256 is null || !Regex.IsMatch(file.Sha256, "\\A[0-9a-fA-F]{64}\\z") ||
                file.Mode is not ("managed" or "seed"))
                throw new InvalidDataException($"Invalid or duplicate release file: {file.Path}");
            total = checked(total + file.Size);
        }
        if (total > 200L * 1024 * 1024 * 1024)
            throw new InvalidDataException("The release is too large.");
        if (paths.Contains("d3d9_off.dll")) throw new InvalidDataException("The disabled DXVK name is reserved for player preferences.");
        foreach (var path in paths)
        {
            var parts = path.Split('/');
            for (var i = 1; i < parts.Length; i++)
                if (paths.Contains(string.Join('/', parts.Take(i))))
                    throw new InvalidDataException("Release file and folder paths overlap.");
        }
        foreach (var required in new[] { Executable, "xlive.dll" })
            if (!Files.Any(f => f.Path.Equals(required, StringComparison.OrdinalIgnoreCase) && f.Mode == "managed"))
                throw new InvalidDataException($"The release is missing {required}.");
    }

    public static Uri Https(string value)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) || uri.Scheme != "https" ||
            !string.IsNullOrEmpty(uri.UserInfo) || !string.IsNullOrEmpty(uri.Fragment))
            throw new InvalidDataException("Release downloads must use an HTTPS address.");
        return uri;
    }
}

public static class SafePath
{
    public static void Validate(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || path.Length > 220 || path.Contains('\\'))
            throw new InvalidDataException("Invalid release path.");
        foreach (var part in path.Split('/'))
        {
            if (part is "" or "." or ".." || part.EndsWith(' ') || part.EndsWith('.') ||
                part.Any(c => c < 32 || "<>:\"|?*".Contains(c)) ||
                part.StartsWith(".shadowrun-launcher", StringComparison.OrdinalIgnoreCase) ||
                Regex.IsMatch(part.Split('.')[0], "\\A(CON|PRN|AUX|NUL|COM[0-9¹²³]|LPT[0-9¹²³])\\z", RegexOptions.IgnoreCase))
                throw new InvalidDataException($"Unsafe release path: {path}");
        }
    }

    public static string Resolve(string root, string relative)
    {
        Validate(relative);
        var fullRoot = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        var result = Path.GetFullPath(Path.Combine(fullRoot, relative.Replace('/', Path.DirectorySeparatorChar)));
        if (!result.StartsWith(fullRoot, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Release path is outside the game folder.");
        RejectLinks(result);
        return result;
    }

    public static void RejectLinks(string path)
    {
        for (var current = Path.GetFullPath(path); current is not null; current = Path.GetDirectoryName(current))
        {
            try
            {
                if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                    throw new IOException("Choose a game folder without symbolic links or junctions.");
            }
            catch (FileNotFoundException) { }
            catch (DirectoryNotFoundException) { }
        }
    }
}
