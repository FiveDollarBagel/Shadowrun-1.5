using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace ShadowrunLauncher.Core;

public sealed class AuthException(string message, string code = "unavailable") : Exception(message)
{
    public string Code { get; } = code;
}

// Discord credentials remain on the auth service. The launcher keeps only an
// opaque session in RAM; WPF stores only that opaque value via Windows DPAPI.
public sealed class DiscordAuthClient(HttpClient http, string serviceUrl)
{
    public const string ProductionOrigin = "https://auth.example.invalid";
    public const string InviteUrl = "https://community.example.invalid/join";
    private readonly Uri service = ValidateService(serviceUrl);
    private string? session;
    public bool HasSession => session is not null;
    public string ServiceOrigin => service.GetLeftPart(UriPartial.Authority);
    public string? SessionToken => session;
    public void RestoreSession(string token)
    {
        if (!System.Text.RegularExpressions.Regex.IsMatch(token, @"\A[0-9A-Fa-f]{64}\z"))
            throw new AuthException("Saved Discord login is invalid.", "unauthorized");
        session = token;
        DisplayName = null; DiscordUserId = null; AvatarUrl = null; // A restored token grants no UI access.
    }
    // Populated only from a fresh, server-verified Discord account response.
    // Never used as an authority for in-game identity without game-side checks.
    public string? DisplayName { get; private set; }
    public string? DiscordUserId { get; private set; }
    public string? AvatarUrl { get; private set; }

    public static Uri ValidateService(string value)
    {
        var uri = GameManifest.Https(value);
        if (uri.AbsolutePath != "/" || uri.Query.Length != 0 || uri.GetLeftPart(UriPartial.Authority) != ProductionOrigin)
            throw new AuthException("Use https://auth.example.invalid as the login service. This launcher does not use an SSH tunnel.", "configuration");
        return uri;
    }

    public async Task SignInAsync(Action<Uri> openBrowser, CancellationToken ct)
    {
        await SignOutAsync(CancellationToken.None);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromMinutes(5));
        var token = deadline.Token;
        var verifier = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var challenge = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(verifier)));
        string? flowId = null;
        try
        {
            var begin = await PostAsync<BeginReply>("v1/login/start", new { challenge }, false, token);
            flowId = begin.FlowId;
            var browser = new Uri(begin.BrowserUrl, UriKind.Absolute);
            if (browser.GetLeftPart(UriPartial.Authority) != service.GetLeftPart(UriPartial.Authority) ||
                browser.AbsolutePath != "/v1/login/browser" || !string.IsNullOrEmpty(browser.UserInfo) || !string.IsNullOrEmpty(browser.Fragment))
                throw new AuthException("The login service returned an invalid browser address.");
            openBrowser(browser);
            while (true)
            {
                await Task.Delay(TimeSpan.FromSeconds(2), token);
                var result = await PostAsync<PollReply>("v1/login/poll", new { flowId, verifier }, false, token);
                if (result.Status == "pending") continue;
                if (result.Status != "complete" || string.IsNullOrWhiteSpace(result.SessionToken) || string.IsNullOrWhiteSpace(result.DisplayName))
                    throw new AuthException("Discord sign-in did not complete. Please try again.");
                session = result.SessionToken;
                DisplayName = null; DiscordUserId = null; AvatarUrl = null; // Wait for fresh membership check.
                return;
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new AuthException("Discord sign-in timed out. Please try again.", "expired");
        }
        finally
        {
            if (flowId is not null)
            {
                using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                try { await PostAsync<JsonElement>("v1/login/cancel", new { flowId, verifier }, false, cleanup.Token); }
                catch (Exception error) when (error is AuthException or OperationCanceledException) { }
            }
        }
    }

    // Establish current membership when opening the launcher or signing in.
    // Play uses the server-verified game ticket instead; cached UI state never authorizes launch.
    public async Task VerifyLaunchAsync(CancellationToken ct)
    {
        if (!HasSession) throw new AuthException("Sign in with Discord before playing.", "unauthorized");
        var reply = await PostAsync<VerifyReply>("v1/session/verify", new { }, true, ct);
        if (!reply.Allowed) throw new AuthException("Join the Discord server, then try Play again.", "not_member");
        if (string.IsNullOrWhiteSpace(reply.DisplayName) ||
            reply.UserId is null || !System.Text.RegularExpressions.Regex.IsMatch(reply.UserId, @"\A[0-9]{17,20}\z"))
            throw new AuthException("The login service returned an incomplete identity check.");
        DisplayName = reply.DisplayName;
        DiscordUserId = reply.UserId;
        AvatarUrl = CommunityClient.ValidAvatar(reply.AvatarUrl, reply.UserId) ? reply.AvatarUrl : null;
    }

    public sealed record GameTicket(string Ticket, uint PlayerTag, string Username, int ExpiresIn);
    public async Task<GameTicket> CreateGameTicketAsync(string proofHash, string? recoverToken, CancellationToken ct)
    {
        var reply = await PostAsync<GameTicket>("v1/game/issue", new { proofHash, recoverToken, nameFormat = "ascii-spaces-v1" }, true, ct);
        if (!System.Text.RegularExpressions.Regex.IsMatch(reply.Ticket ?? "", @"\A[0-9A-F]{64}\z") ||
            reply.PlayerTag < 0x20000000 || reply.PlayerTag >= 0x60000000 || reply.ExpiresIn != 60 || string.IsNullOrWhiteSpace(reply.Username))
            throw new AuthException("The login service returned an invalid game ticket.");
        DisplayName = reply.Username;
        return reply;
    }

    public async Task SignOutAsync(CancellationToken ct)
    {
        try
        {
            if (HasSession) await PostAsync<JsonElement>("v1/session/logout", new { }, true, ct);
        }
        catch (Exception error) when (error is AuthException or OperationCanceledException) { }
        finally { session = null; DisplayName = null; DiscordUserId = null; AvatarUrl = null; }
    }

    private async Task<T> PostAsync<T>(string path, object body, bool authenticated, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(service, path)) { Content = JsonContent.Create(body) };
        if (authenticated) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", session);
        try
        {
            using var response = await http.SendAsync(request, ct);
            if (!response.IsSuccessStatusCode)
            {
                if (response.StatusCode == HttpStatusCode.Unauthorized && authenticated) { session = null; DisplayName = null; DiscordUserId = null; AvatarUrl = null; }
                var code = response.StatusCode switch
                {
                    HttpStatusCode.Unauthorized => "unauthorized",
                    HttpStatusCode.Forbidden => "not_member",
                    HttpStatusCode.Gone => "expired",
                    HttpStatusCode.Conflict => "game_already_running",
                    HttpStatusCode.UnprocessableEntity => "unsupported_username",
                    HttpStatusCode.TooManyRequests => "rate_limited",
                    _ => "unavailable"
                };
                throw new AuthException(code switch
                {
                    "unauthorized" => "Your Discord session expired. Please sign in again.",
                    "not_member" => "Join the Discord server, then try Play again.",
                    "game_already_running" => "This Discord account already has a running game on another PC. Close it, or wait up to three minutes after a crash.",
                    "unsupported_username" => "Your Discord name could not be displayed by the game. Ask in the Shadowrun Discord for help.",
                    "expired" => "Discord sign-in expired or was cancelled. Please try again.",
                    "rate_limited" => "Too many login checks. Please wait a minute and try again.",
                    _ => "Could not verify Discord membership. Check your connection and try again."
                }, code);
            }
            return await response.Content.ReadFromJsonAsync<T>(GameManifest.Json, ct)
                ?? throw new AuthException("The login service returned an empty response.");
        }
        catch (HttpRequestException) { throw new AuthException("Could not reach the Discord login service. Check your connection and try again."); }
        catch (JsonException) { throw new AuthException("The Discord login service returned an invalid response."); }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { throw new AuthException("The Discord login service timed out. Please try again."); }
    }

    private sealed record BeginReply(string FlowId, string BrowserUrl);
    private sealed record PollReply(string Status, string? SessionToken, string? DisplayName);
    private sealed record VerifyReply(bool Allowed, string? DisplayName, string? UserId, string? AvatarUrl = null);
}
