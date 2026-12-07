using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Shadowrun.Auth;

public sealed record AuthConfig(string Origin, string ClientId, string ClientSecret, string GuildId)
{
    public const string Invite = "https://community.example.invalid/join";
    public string Callback => Origin.TrimEnd('/') + "/oauth/discord/callback";
    public static AuthConfig FromEnvironment()
    {
        string Env(string name) => Environment.GetEnvironmentVariable(name) ?? "";
        var c = new AuthConfig(Env("AUTH_ORIGIN"), Env("DISCORD_CLIENT_ID"), Env("DISCORD_CLIENT_SECRET"), Env("DISCORD_GUILD_ID"));
        var testLoopback = Environment.GetEnvironmentVariable("AUTH_DEV_LOOPBACK") == "1" &&
            c.Origin == "http://127.0.0.1:8787";
        if (!Uri.TryCreate(c.Origin, UriKind.Absolute, out var u) || (u.Scheme != "https" && !testLoopback) || u.AbsolutePath != "/" ||
            u.Query.Length != 0 || u.Fragment.Length != 0 || u.UserInfo.Length != 0 ||
            !Regex.IsMatch(c.ClientId, @"\A[0-9]{17,20}\z") || !Regex.IsMatch(c.GuildId, @"\A[0-9]{17,20}\z") || c.ClientSecret.Length < 16)
            throw new InvalidOperationException("Set AUTH_ORIGIN (HTTPS origin), DISCORD_CLIENT_ID, DISCORD_CLIENT_SECRET and DISCORD_GUILD_ID. See SETUP.md.");
        return c with { Origin = c.Origin.TrimEnd('/') };
    }
}
public sealed class AuthFailure(int status, string code) : Exception(code)
{
    public int Status { get; } = status;
    public string Code { get; } = code;
}
public sealed record DiscordIdentity(string AccessToken, DateTimeOffset Expires, string UserId, string DisplayName, string? RefreshToken = null);
public interface IDiscord
{
    Task<DiscordIdentity> ExchangeAsync(string code, CancellationToken ct);
    Task<bool> IsMemberAsync(DiscordIdentity identity, CancellationToken ct);
    Task<string> ReadUsernameAsync(DiscordIdentity identity, CancellationToken ct);
    Task<DiscordIdentity> RefreshAsync(DiscordIdentity identity, CancellationToken ct) =>
        throw new AuthFailure(401, "expired");
}
public sealed class DiscordApi(HttpClient http, AuthConfig config) : IDiscord
{
    private const string Api = "https://discord.com/api/v10/";
    public async Task<DiscordIdentity> ExchangeAsync(string code, CancellationToken ct) =>
        await ExchangeTokenAsync(new Dictionary<string, string>
        {
            ["client_id"] = config.ClientId, ["client_secret"] = config.ClientSecret,
            ["grant_type"] = "authorization_code", ["code"] = code,
            ["redirect_uri"] = config.Callback
        }, null, ct);

    public async Task<DiscordIdentity> RefreshAsync(DiscordIdentity previous, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(previous.RefreshToken)) throw new AuthFailure(401, "expired");
        return await ExchangeTokenAsync(new Dictionary<string, string>
        {
            ["client_id"] = config.ClientId, ["client_secret"] = config.ClientSecret,
            ["grant_type"] = "refresh_token", ["refresh_token"] = previous.RefreshToken
        }, previous.UserId, ct);
    }
    private async Task<DiscordIdentity> ExchangeTokenAsync(Dictionary<string, string> fields, string? expectedUserId, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, Api + "oauth2/token")
        {
            Content = new FormUrlEncodedContent(fields)
        };
        using var response = await http.SendAsync(request, ct);
        Ensure(response);
        using var json = await ReadAsync(response, ct);
        var root = json.RootElement;
        var scopes = root.GetProperty("scope").GetString()?.Split(' ') ?? [];
        if (!scopes.Contains("identify") || !scopes.Contains("guilds.members.read")) throw new AuthFailure(401, "scope_missing");
        var access = root.GetProperty("access_token").GetString() ?? throw new AuthFailure(502, "invalid_discord_response");
        if (!string.Equals(root.GetProperty("token_type").GetString(), "Bearer", StringComparison.OrdinalIgnoreCase) || access.Length is < 10 or > 2048)
            throw new AuthFailure(502, "invalid_discord_response");
        var refresh = root.TryGetProperty("refresh_token", out var r) && r.ValueKind == JsonValueKind.String ? r.GetString() : null;
        if (string.IsNullOrWhiteSpace(refresh) || refresh.Length > 4096) throw new AuthFailure(502, "invalid_discord_response");
        var seconds = root.GetProperty("expires_in").GetInt32();
        if (seconds < 60) throw new AuthFailure(401, "expired");
        using var userRequest = Authorized("users/@me", access);
        using var userResponse = await http.SendAsync(userRequest, ct);
        Ensure(userResponse);
        using var user = await ReadAsync(userResponse, ct);
        var id = user.RootElement.GetProperty("id").GetString()!;
        // Shadowrun's public player name is the Discord @username, not a
        // mutable nickname/global display name. UserId is the real account key.
        var name = user.RootElement.GetProperty("username").GetString();
        if (string.IsNullOrWhiteSpace(id) || string.IsNullOrWhiteSpace(name) ||
            (expectedUserId is not null && id != expectedUserId)) throw new AuthFailure(401, "account_changed");
        return new(access, DateTimeOffset.UtcNow.AddSeconds(seconds - 30), id, name, refresh);
    }
    public async Task<string> ReadUsernameAsync(DiscordIdentity identity, CancellationToken ct)
    {
        using var request = Authorized("users/@me", identity.AccessToken);
        using var response = await http.SendAsync(request, ct);
        Ensure(response);
        using var json = await ReadAsync(response, ct);
        var id = json.RootElement.GetProperty("id").GetString();
        var username = json.RootElement.GetProperty("username").GetString();
        if (id != identity.UserId || string.IsNullOrWhiteSpace(username) || username.Length > 32)
            throw new AuthFailure(401, "account_changed");
        return username;
    }
    public async Task<bool> IsMemberAsync(DiscordIdentity identity, CancellationToken ct)
    {
        using var request = Authorized($"users/@me/guilds/{config.GuildId}/member", identity.AccessToken);
        using var response = await http.SendAsync(request, ct);
        if (response.StatusCode == HttpStatusCode.NotFound) return false;
        Ensure(response);
        using var json = await ReadAsync(response, ct);
        var root = json.RootElement;
        // Do not accept a successful but malformed response, or someone else's identity.
        if (!root.TryGetProperty("user", out var user) || !user.TryGetProperty("id", out var id) || id.GetString() != identity.UserId)
            throw new AuthFailure(502, "invalid_discord_response");
        return true;
    }
    private static HttpRequestMessage Authorized(string path, string token)
    {
        var r = new HttpRequestMessage(HttpMethod.Get, Api + path);
        r.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return r;
    }
    private static async Task<JsonDocument> ReadAsync(HttpResponseMessage response, CancellationToken ct) =>
        JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
    private static void Ensure(HttpResponseMessage r)
    {
        if (r.StatusCode == HttpStatusCode.Unauthorized) throw new AuthFailure(401, "unauthorized");
        if (r.StatusCode == HttpStatusCode.TooManyRequests) throw new AuthFailure(429, "rate_limited");
        if (!r.IsSuccessStatusCode) throw new AuthFailure(503, "discord_unavailable");
    }
}
public sealed record BeginReply(string FlowId, string BrowserUrl);
public sealed record PollReply(string Status, string? SessionToken = null, string? DisplayName = null);
// Stable ID for eventual xlive.dll identity integration; username may change.
public sealed record VerifyReply(bool Allowed, string DisplayName, string UserId);

// No cached membership decisions. Sessions are persisted encrypted on the server
// only when an explicit EncryptedSessionStore is configured; client keeps an
// opaque session, never a Discord access or refresh token.
public sealed class AuthService(AuthConfig config, IDiscord discord, TimeProvider? time = null, EncryptedSessionStore? store = null)
{
    private readonly TimeProvider clock = time ?? TimeProvider.System;
    private readonly object gate = new();
    private readonly Dictionary<string, LoginFlow> flows = [];
    private readonly Dictionary<string, Session> sessions = Restore(store);
    private static Dictionary<string, Session> Restore(EncryptedSessionStore? state)
    {
        var loaded = new Dictionary<string, Session>(StringComparer.Ordinal);
        if (state is not null)
            foreach (var entry in state.Load())
            {
                if (!Regex.IsMatch(entry.Hash, @"\A[0-9A-F]{64}\z")) throw new InvalidDataException("Invalid stored session key.");
                loaded.Add(entry.Hash, new Session(entry.Identity, entry.Expires));
            }
        return loaded;
    }
    private void Persist() => store?.Save(sessions.Select(pair => new SessionSnapshot(pair.Key, pair.Value.Identity, pair.Value.Expires)).ToArray());
    private DateTimeOffset Now => clock.GetUtcNow();
    public static string Random() => Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    public static string Hash(string value) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
    private static bool Valid(string? value) => value is not null && Regex.IsMatch(value, @"\A[0-9A-Fa-f]{64}\z");
    private static bool Equal(string a, string b) => CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(a), Encoding.ASCII.GetBytes(b));
    public BeginReply Begin(string? challenge)
    {
        if (!Valid(challenge)) throw new AuthFailure(400, "invalid_challenge");
        lock (gate)
        {
            Clean();
            if (flows.Count >= 1000 || sessions.Count >= 10000) throw new AuthFailure(503, "busy");
            var id = Random();
            flows.Add(id, new LoginFlow(challenge!.ToUpperInvariant(), Now.AddMinutes(5)));
            return new(id, config.Origin + "/v1/login/browser?flow=" + id);
        }
    }
    public (string Cookie, string AuthorizationUrl) OpenBrowser(string id)
    {
        lock (gate)
        {
            var f = Flow(id);
            if (f.Started) throw new AuthFailure(410, "already_started");
            f.Started = true;
            var cookie = Random(); f.CookieHash = Hash(cookie);
            var query = new Dictionary<string, string>
            {
                ["client_id"] = config.ClientId, ["redirect_uri"] = config.Callback,
                ["response_type"] = "code", ["scope"] = "identify guilds.members.read",
                ["state"] = id, ["prompt"] = "consent"
            };
            return (cookie, "https://discord.com/oauth2/authorize?" + string.Join("&", query.Select(p => p.Key + "=" + Uri.EscapeDataString(p.Value))));
        }
    }
    public async Task CompleteAsync(string state, string? cookie, string? code, string? error, CancellationToken ct)
    {
        LoginFlow f;
        lock (gate)
        {
            f = Flow(state);
            if (!f.Started || f.CallbackUsed || !Valid(cookie) || !Equal(f.CookieHash!, Hash(cookie!))) throw new AuthFailure(400, "invalid_state");
            f.CallbackUsed = true;
            if (error is not null || string.IsNullOrWhiteSpace(code) || code.Length > 2048)
            { f.Error = "cancelled"; throw new AuthFailure(410, "cancelled"); }
        }
        try
        {
            var identity = await discord.ExchangeAsync(code!, ct);
            lock (gate)
            {
                if (!flows.TryGetValue(state, out var current) || !ReferenceEquals(f, current) || f.Expires <= Now) throw new AuthFailure(410, "expired");
                f.Identity = identity;
            }
        }
        catch
        {
            lock (gate) f.Error = "login_failed";
            throw;
        }
    }
    public PollReply Poll(string id, string? verifier)
    {
        lock (gate)
        {
            var f = Prove(id, verifier);
            if (f.Error is not null) throw new AuthFailure(410, f.Error);
            if (f.Identity is null) return new("pending");
            if (f.Identity.Expires <= Now) throw new AuthFailure(410, "expired");
            Clean();
            if (sessions.Count >= 10000) throw new AuthFailure(503, "busy");
            var token = Random();
            sessions.Add(Hash(token), new Session(f.Identity, Now.AddDays(30)));
            Persist();
            flows.Remove(id); // Consume the exchange exactly once.
            return new("complete", token, f.Identity.DisplayName);
        }
    }
    public void Cancel(string id, string? verifier)
    {
        lock (gate)
        {
            if (!flows.ContainsKey(id)) return;
            Prove(id, verifier);
            flows.Remove(id);
        }
    }
    public async Task<VerifyReply> VerifyAsync(string? token, CancellationToken ct)
    {
        Session s; string key;
        lock (gate)
        {
            Clean();
            if (!Valid(token) || !sessions.TryGetValue(key = Hash(token!), out s!)) throw new AuthFailure(401, "unauthorized");
        }
        if (!await s.Check.WaitAsync(0, ct)) throw new AuthFailure(429, "rate_limited");
        try
        {
            // An expired Discord ACCESS token is refreshed on the server using
            // its encrypted-at-rest refresh token; browser sign-in is unnecessary.
            if (s.Identity.Expires <= Now.AddMinutes(2))
            {
                var renewed = await discord.RefreshAsync(s.Identity, ct);
                if (renewed.UserId != s.Identity.UserId || renewed.Expires <= Now)
                    throw new AuthFailure(401, "account_changed");
                lock (gate)
                {
                    EnsureActive();
                    s.Identity = renewed;
                    Persist();
                }
            }
            // Fresh Discord membership check at startup AND before every Play;
            // not-member and upstream outage must both fail closed.
            var allowed = await discord.IsMemberAsync(s.Identity, ct);
            if (!allowed)
            {
                lock (gate) EnsureActive();
                return new(false, s.Identity.DisplayName, s.Identity.UserId);
            }
            // Do not freeze an old Discord username in the saved session.
            // Read the authoritative @username on each successful verification.
            var username = await discord.ReadUsernameAsync(s.Identity, ct);
            lock (gate)
            {
                EnsureActive();
                var changed = false;
                if (s.Identity.DisplayName != username)
                {
                    s.Identity = s.Identity with { DisplayName = username };
                    changed = true;
                }
                // Sliding 30-day remembered session. A player who keeps returning
                // remains linked; 30 days of inactivity or revoked OAuth requires login.
                if (s.Expires < Now.AddDays(29))
                {
                    s.Expires = Now.AddDays(30);
                    changed = true;
                }
                if (changed) Persist();
                return new(true, s.Identity.DisplayName, s.Identity.UserId);
            }
        }
        catch (AuthFailure e) when (e.Status == 401)
        {
            lock (gate) { sessions.Remove(key); Persist(); }
            throw;
        }
        finally { s.Check.Release(); }

        void EnsureActive()
        {
            if (!sessions.TryGetValue(key, out var current) || !ReferenceEquals(s, current) || s.Expires <= Now)
                throw new AuthFailure(401, "unauthorized");
        }
    }
    public void Logout(string? token)
    {
        if (!Valid(token)) return;
        lock (gate) if (sessions.Remove(Hash(token!))) Persist();
    }
    private LoginFlow Prove(string id, string? verifier)
    {
        var f = Flow(id);
        if (!Valid(verifier) || !Equal(f.Challenge, Hash(verifier!))) throw new AuthFailure(401, "unauthorized");
        return f;
    }
    private LoginFlow Flow(string id)
    {
        if (!Valid(id) || !flows.TryGetValue(id, out var f) || f.Expires <= Now) throw new AuthFailure(410, "expired");
        return f;
    }
    private void Clean()
    {
        foreach (var id in flows.Where(p => p.Value.Expires <= Now).Select(p => p.Key).ToArray()) flows.Remove(id);
        var expired = sessions.Where(p => p.Value.Expires <= Now).Select(p => p.Key).ToArray();
        foreach (var id in expired) sessions.Remove(id);
        if (expired.Length != 0) Persist();
    }
    private sealed class LoginFlow(string challenge, DateTimeOffset expires)
    {
        public string Challenge = challenge;
        public DateTimeOffset Expires = expires;
        public bool Started, CallbackUsed;
        public string? CookieHash, Error;
        public DiscordIdentity? Identity;
    }
    private sealed class Session(DiscordIdentity identity, DateTimeOffset expires)
    {
        public DiscordIdentity Identity = identity;
        public DateTimeOffset Expires = expires;
        public SemaphoreSlim Check = new(1, 1);
    }
}
