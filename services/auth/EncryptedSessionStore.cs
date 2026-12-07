using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Shadowrun.Auth;

public sealed record SessionSnapshot(string Hash, DiscordIdentity Identity, DateTimeOffset Expires);

// Durable, authenticated encryption for server-side OAuth credentials. Server-side
// key is supplied by the VPS environment (chmod 600), never distributed to clients.
public sealed class EncryptedSessionStore
{
    private readonly byte[] key;
    private readonly byte[] aad;
    private readonly string path;
    public EncryptedSessionStore(string path, byte[] key, string binding)
    {
        if (key.Length != 32) throw new ArgumentException("Expected 256-bit key.", nameof(key));
        if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path)) throw new ArgumentException("Absolute session store path required.");
        this.path = path;
        this.key = key.ToArray();
        aad = Encoding.UTF8.GetBytes("ShadowrunRE/v1/" + binding);
    }
    public static EncryptedSessionStore FromEnvironment(AuthConfig config)
    {
        var path = Environment.GetEnvironmentVariable("AUTH_SESSION_STORE");
        var encodedKey = Environment.GetEnvironmentVariable("AUTH_SESSION_KEY");
        if (string.IsNullOrWhiteSpace(path) || string.IsNullOrWhiteSpace(encodedKey))
            throw new InvalidOperationException("Set AUTH_SESSION_STORE and AUTH_SESSION_KEY in the VPS env. See 0.2.2 setup notes.");
        byte[] key;
        try { key = Convert.FromBase64String(encodedKey); }
        catch (FormatException) { throw new InvalidOperationException("AUTH_SESSION_KEY must be a base64-encoded 32-byte key."); }
        return new EncryptedSessionStore(path, key, config.GuildId);
    }
    public IReadOnlyList<SessionSnapshot> Load()
    {
        if (!File.Exists(path)) return [];
        var blob = File.ReadAllBytes(path);
        if (blob.Length < 4 + 12 + 16 || blob.Length > 16 * 1024 * 1024 ||
            !blob.AsSpan(0, 4).SequenceEqual("SRA1"u8))
            throw new InvalidDataException("Encrypted session store is invalid; refusing to discard sessions silently.");
        var nonce = blob.AsSpan(4, 12);
        var tag = blob.AsSpan(16, 16);
        var ciphertext = blob.AsSpan(32);
        var clear = new byte[ciphertext.Length];
        using (var aes = new AesGcm(key, 16)) aes.Decrypt(nonce, ciphertext, tag, clear, aad);
        var result = JsonSerializer.Deserialize<List<SessionSnapshot>>(clear)
            ?? throw new InvalidDataException("Session data is missing.");
        if (result.Count > 10000) throw new InvalidDataException("Too many stored sessions.");
        return result;
    }
    public void Save(IReadOnlyCollection<SessionSnapshot> sessions)
    {
        if (sessions.Count > 10000) throw new InvalidDataException("Too many sessions.");
        var bytes = JsonSerializer.SerializeToUtf8Bytes(sessions);
        if (bytes.Length > 16 * 1024 * 1024) throw new InvalidDataException("Session store exceeds maximum size.");
        var nonce = RandomNumberGenerator.GetBytes(12);
        var tag = new byte[16];
        var encrypted = new byte[bytes.Length];
        using (var aes = new AesGcm(key, 16)) aes.Encrypt(nonce, bytes, encrypted, tag, aad);
        var blob = new byte[32 + encrypted.Length];
        "SRA1"u8.CopyTo(blob.AsSpan(0, 4));
        nonce.CopyTo(blob, 4);
        tag.CopyTo(blob, 16);
        encrypted.CopyTo(blob, 32);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var temp = path + "." + Convert.ToHexString(RandomNumberGenerator.GetBytes(8)) + ".tmp";
        try
        {
            using (var fs = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            {
                if (OperatingSystem.IsLinux()) File.SetUnixFileMode(temp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                fs.Write(blob);
                fs.Flush(true);
            }
            File.Move(temp, path, true);
        }
        finally { if (File.Exists(temp)) File.Delete(temp); }
    }
}
