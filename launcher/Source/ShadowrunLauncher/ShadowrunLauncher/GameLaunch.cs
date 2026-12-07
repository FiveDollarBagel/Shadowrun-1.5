using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using ShadowrunLauncher.Core;

namespace ShadowrunLauncher;

// A3 HTTPS launch. Keep recovery proof separate from remembered Discord
// login and bind it to both account and auth origin. No plaintext token files.
public static class GameRecovery
{
    private static string Key(string origin, string userId) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(origin + "\n" + userId)));
    private static string PathFor(string key) => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ShadowrunRE", "Launcher", "game-" + key + ".dat");
    public static string? Load(string origin, string userId)
    {
        var key = Key(origin, userId); var path = PathFor(key);
        if (!File.Exists(path)) return null;
        try
        {
            var value = Encoding.ASCII.GetString(ProtectedData.Unprotect(File.ReadAllBytes(path), Encoding.ASCII.GetBytes(key), DataProtectionScope.CurrentUser));
            return System.Text.RegularExpressions.Regex.IsMatch(value, @"\A[0-9A-F]{64}\z") ? value : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException) { return null; }
    }
    public static void Save(string origin, string userId, string value)
    {
        var key = Key(origin, userId); var path = PathFor(key); Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var encrypted = ProtectedData.Protect(Encoding.ASCII.GetBytes(value), Encoding.ASCII.GetBytes(key), DataProtectionScope.CurrentUser);
        var temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try { File.WriteAllBytes(temporary, encrypted); File.Move(temporary, path, true); }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }
}

public static class GameLaunch
{
    public static async Task StartAsync(DiscordAuthClient auth, string folder, string expectedHash, CancellationToken ct)
    {
        // A handle-based lock spans await without thread-affine mutex ownership.
        // Windows closes it if the launcher crashes; it cannot remain locked.
        using var launchLock = new Mutex(false, @"Global\ShadowrunRE.Launch.A1", out var created);
        if (!created) throw new IOException("Another launcher is already starting Shadowrun.");
        EnsureClosed();
        if (auth.ServiceOrigin != DiscordAuthClient.ProductionOrigin)
            throw new AuthException("Use the A3 HTTPS launcher configuration.", "configuration");
        if (!System.Text.RegularExpressions.Regex.IsMatch(expectedHash, @"\A[0-9A-Fa-f]{64}\z"))
            throw new IOException("The verified game DLL fingerprint is missing.");
        using (var file = File.OpenRead(Path.Combine(folder, "xlive.dll")))
        {
            if (!Convert.ToHexString(await SHA256.HashDataAsync(file, ct)).Equals(expectedHash, StringComparison.OrdinalIgnoreCase))
                throw new IOException("Game files changed after verification. Use Repair and try again.");
        }
        var userId = auth.DiscordUserId ?? throw new AuthException("Sign in before playing.");
        var proof = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var reply = await auth.CreateGameTicketAsync(Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(proof))), GameRecovery.Load(auth.ServiceOrigin, userId), ct);
        try
        {
            // Persist before launch: a lost response/launcher crash can be recovered.
            GameRecovery.Save(auth.ServiceOrigin, userId, proof);
            ct.ThrowIfCancellationRequested(); EnsureClosed();
            var start = new ProcessStartInfo(Path.Combine(folder, "Shadowrun.exe")) { WorkingDirectory = folder, UseShellExecute = false };
            start.Environment["SHADOWRUN_GAME_TICKET"] = reply.Ticket;
            start.Environment["SHADOWRUN_GAME_PROOF"] = proof;
            start.Environment.Remove("SHADOWRUN_AUTH_LOOPBACK_TEST");
            var process = Process.Start(start) ?? throw new IOException("Shadowrun could not start.");
            RichPresenceHost.TryStart(process);
            _ = WatchAsync(process, auth.ServiceOrigin, proof);
        }
        catch { await ReleaseAsync(auth.ServiceOrigin, proof); throw; }
    }
    private static void EnsureClosed()
    {
        var processes = Process.GetProcessesByName("Shadowrun");
        try { if (processes.Length != 0) throw new IOException("Close the running Shadowrun game before pressing Play."); }
        finally { foreach (var p in processes) p.Dispose(); }
        // Covers renamed executables and a launch in another Windows session.
        try { using var running = Mutex.OpenExisting(@"Global\ShadowrunRE.PlayerClient.A1"); throw new IOException("Shadowrun is already running."); }
        catch (WaitHandleCannotBeOpenedException) { }
    }
    private static async Task WatchAsync(Process process, string origin, string proof)
    {
        try { await process.WaitForExitAsync(); await ReleaseAsync(origin, proof); }
        catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception) { }
        finally { process.Dispose(); }
    }
    private static async Task ReleaseAsync(string origin, string proof)
    {
        try
        {
            using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(5) };
            using var response = await http.PostAsync(origin + "/v1/game/release", new StringContent(proof, Encoding.ASCII, "application/octet-stream"));
        }
        catch (Exception e) when (e is HttpRequestException or OperationCanceledException) { }
    }
}
