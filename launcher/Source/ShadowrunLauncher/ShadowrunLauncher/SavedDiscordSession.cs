using System.IO;
using System.Security.Cryptography;
using System.Text.Json;

namespace ShadowrunLauncher;

// Only the auth service's random opaque session key is stored on Windows.
// Neither Discord credentials nor membership grants are ever cached locally.
// DPAPI(CurrentUser) prevents other Windows accounts from reading the token.
public static class SavedDiscordSession
{
    private sealed record Record(string Origin, string Token);
    private static readonly string FilePath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "ShadowrunRE", "Launcher", "discord-session.dat");
    private static byte[] Entropy(string origin) => System.Text.Encoding.UTF8.GetBytes("ShadowrunRE login " + origin);

    public static string? Load(string origin)
    {
        if (!File.Exists(FilePath)) return null;
        try
        {
            var raw = ProtectedData.Unprotect(File.ReadAllBytes(FilePath), Entropy(origin), DataProtectionScope.CurrentUser);
            var item = JsonSerializer.Deserialize<Record>(raw);
            return item is not null && item.Origin == origin && System.Text.RegularExpressions.Regex.IsMatch(item.Token, @"\A[0-9A-Fa-f]{64}\z")
                ? item.Token : null;
        }
        catch (Exception e) when (e is CryptographicException or IOException or UnauthorizedAccessException or JsonException)
        {
            // Encrypted state can be invalidated by profile migration or config changes.
            // Do not persist or trust a cached allowed/disallowed membership decision.
            return null;
        }
    }
    public static void Save(string origin, string token)
    {
        if (!System.Text.RegularExpressions.Regex.IsMatch(token, @"\A[0-9A-Fa-f]{64}\z")) throw new ArgumentException("Invalid session token.");
        var data = JsonSerializer.SerializeToUtf8Bytes(new Record(origin, token));
        var encrypted = ProtectedData.Protect(data, Entropy(origin), DataProtectionScope.CurrentUser);
        Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
        var temp = FilePath + ".tmp";
        try
        {
            File.WriteAllBytes(temp, encrypted);
            File.Move(temp, FilePath, true);
        }
        finally { if (File.Exists(temp)) File.Delete(temp); }
    }
    public static void Clear()
    {
        try { if (File.Exists(FilePath)) File.Delete(FilePath); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }
}
