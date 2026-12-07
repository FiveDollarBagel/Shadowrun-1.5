using System.Net;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.HttpOverrides;
using Shadowrun.Auth;

var builder = WebApplication.CreateBuilder(args);
// Do not enable request logging: OAuth callback URLs contain temporary codes.
builder.Logging.ClearProviders();
builder.Logging.AddSimpleConsole();
builder.Logging.SetMinimumLevel(LogLevel.Warning);
builder.WebHost.ConfigureKestrel(o => o.Limits.MaxRequestBodySize = 4096);
var listenPort = Environment.GetEnvironmentVariable("AUTH_LISTEN_PORT") ?? "8787";
if (!int.TryParse(listenPort, out var port) || port < 1024 || port > 65535) throw new InvalidOperationException("Invalid AUTH_LISTEN_PORT");
builder.WebHost.UseUrls($"http://127.0.0.1:{port}");
var config = AuthConfig.FromEnvironment();
using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
{ Timeout = TimeSpan.FromSeconds(15), MaxResponseContentBufferSize = 128 * 1024 };
http.DefaultRequestHeaders.UserAgent.ParseAdd("ShadowrunREAuth/0.3.1-A1a");
var store = EncryptedSessionStore.FromEnvironment(config);
var service = new AuthService(config, new DiscordApi(http, config), store: store);
var admissionKeyHex = Environment.GetEnvironmentVariable("SHADOWRUN_ADMISSION_KEY");
byte[]? admissionKey = null;
if (admissionKeyHex is not null)
{
    if (!System.Text.RegularExpressions.Regex.IsMatch(admissionKeyHex, @"\A[0-9A-F]{64}\z"))
        throw new InvalidOperationException("Invalid SHADOWRUN_ADMISSION_KEY; preserve the existing key when reinstalling.");
    admissionKey = Convert.FromHexString(admissionKeyHex);
}
using var games = new GameAccessService(service, Environment.GetEnvironmentVariable("AUTH_SESSION_STORE")! + ".games.json");
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = 429;
    options.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(context =>
    {
        var start = context.Request.Path == "/v1/login/start";
        var key = (context.Connection.RemoteIpAddress?.ToString() ?? "unknown") + (start ? ":start" : ":other");
        return RateLimitPartition.GetFixedWindowLimiter(key, _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = start ? 20 : 240,
            Window = start ? TimeSpan.FromMinutes(10) : TimeSpan.FromMinutes(1),
            QueueLimit = 0, AutoReplenishment = true
        });
    });
});
var app = builder.Build();
// Temporary SOLO test only. The server is still bound exclusively to VPS 127.0.0.1;
// an SSH -L tunnel carries all browser and launcher traffic encrypted over the internet.
var localTunnel = config.Origin == "http://127.0.0.1:8787" &&
    Environment.GetEnvironmentVariable("AUTH_DEV_LOOPBACK") == "1";
var forwarded = new ForwardedHeadersOptions { ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto, ForwardLimit = 1 };
forwarded.KnownIPNetworks.Clear();
forwarded.KnownProxies.Clear();
forwarded.KnownProxies.Add(IPAddress.Loopback);
forwarded.KnownProxies.Add(IPAddress.IPv6Loopback);
app.UseForwardedHeaders(forwarded);
app.Use(async (context, next) =>
{
    context.Response.Headers.CacheControl = "no-store";
    context.Response.Headers["Pragma"] = "no-cache";
    context.Response.Headers["Referrer-Policy"] = "no-referrer";
    context.Response.Headers["X-Content-Type-Options"] = "nosniff";
    context.Response.Headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
    if (!context.Request.IsHttps && !localTunnel) { context.Response.StatusCode = 400; return; }
    if (localTunnel && !IPAddress.IsLoopback(context.Connection.RemoteIpAddress ?? IPAddress.None))
    { context.Response.StatusCode = 400; return; }
    if (!string.Equals(context.Request.Host.Value, new Uri(config.Origin).Authority, StringComparison.OrdinalIgnoreCase))
    { context.Response.StatusCode = 400; return; }
    try { await next(context); }
    catch (AuthFailure error)
    {
        context.Response.StatusCode = error.Status;
        if (error.Status == 429) context.Response.Headers.RetryAfter = "60";
        await context.Response.WriteAsJsonAsync(new { error = error.Code });
    }
    catch (BadHttpRequestException) { context.Response.StatusCode = 400; }
    catch (Exception error) when (error is HttpRequestException or TaskCanceledException or System.Text.Json.JsonException or KeyNotFoundException or InvalidOperationException or FormatException)
    {
        context.Response.StatusCode = 503;
        await context.Response.WriteAsJsonAsync(new { error = "discord_unavailable" });
    }
});
app.UseRateLimiter();
app.MapGet("/health", () => Results.Json(new { status = "ok", version = "0.4.0-A2", admission = admissionKey is not null }));
app.MapPost("/v1/login/start", (BeginRequest body) => service.Begin(body.Challenge));
app.MapGet("/v1/login/browser", (string flow, HttpContext context) =>
{
    var start = service.OpenBrowser(flow);
    context.Response.Cookies.Append(CookieName(flow, localTunnel), start.Cookie, CookieOptions(localTunnel));
    return Results.Redirect(start.AuthorizationUrl);
});
app.MapGet("/oauth/discord/callback", async (HttpContext context) =>
{
    var state = context.Request.Query["state"].ToString();
    // Require a correctly formed state before using it in the cookie name.
    if (!System.Text.RegularExpressions.Regex.IsMatch(state, @"\A[0-9A-F]{64}\z")) return Page("Sign-in expired", "Return to the launcher and start sign-in again.");
    context.Request.Cookies.TryGetValue(CookieName(state, localTunnel), out var cookie);
    context.Response.Cookies.Delete(CookieName(state, localTunnel), CookieOptions(localTunnel));
    try
    {
        var code = context.Request.Query["code"].ToString();
        var error = context.Request.Query.ContainsKey("error") ? "denied" : null;
        await service.CompleteAsync(state, cookie, code, error, context.RequestAborted);
        return Page("Discord sign-in complete", "Return to the launcher. It will check your server membership before enabling play.");
    }
    catch (Exception error) when (error is AuthFailure or HttpRequestException or OperationCanceledException or System.Text.Json.JsonException or KeyNotFoundException or InvalidOperationException or FormatException)
    {
        return Page("Sign-in did not complete", "Return to the launcher and try again. If you cancelled the Discord request, approve it to sign in.");
    }
});
app.MapPost("/v1/login/poll", (ProofRequest body) => service.Poll(body.FlowId ?? "", body.Verifier));
app.MapPost("/v1/login/cancel", (ProofRequest body) => { service.Cancel(body.FlowId ?? "", body.Verifier); return Results.Json(new { ok = true }); });
// This HttpContext-only async handler is a RequestDelegate. Explicitly write
// its response: returning a DTO from an expression lambda silently loses it.
app.MapPost("/v1/session/verify", async (HttpContext c) =>
{
    var reply = await service.VerifyAsync(Bearer(c), c.RequestAborted);
    await c.Response.WriteAsJsonAsync(reply, c.RequestAborted);
});
app.MapPost("/v1/session/logout", (HttpContext c) => { service.Logout(Bearer(c)); return Results.Json(new { ok = true }); });
app.MapPost("/v1/game/issue", async (LaunchRequest body, HttpContext c) =>
    await games.IssueAsync(Bearer(c), body, c.RequestAborted));
app.MapPost("/v1/game/redeem", async (HttpContext c) =>
{
    var body = await GameBody(c, 129);
    if (body[64] != '\n') throw new AuthFailure(400, "invalid_game_request");
    return Results.Bytes(games.Redeem(body[..64], body[65..]), "application/octet-stream");
});
app.MapPost("/v1/game/heartbeat", async (HttpContext c) =>
{ games.Heartbeat(await GameBody(c, 64)); return Results.Bytes("OK"u8.ToArray(), "application/octet-stream"); });
app.MapPost("/v1/game/release", async (HttpContext c) =>
{ games.Release(await GameBody(c, 64)); return Results.Json(new { ok = true }); });
app.MapPost("/v2/game/admission-proof", async (HttpContext c) =>
{
    if (admissionKey is null) throw new AuthFailure(503, "admission_unavailable");
    var data = new byte[178]; var n = 0;
    while (n < data.Length)
    {
        var read = await c.Request.Body.ReadAsync(data.AsMemory(n), c.RequestAborted);
        if (read == 0) break; n += read;
    }
    if (n != 177 || data[64] != 10 || data.AsSpan(0, 64).ContainsAnyExceptInRange((byte)'0', (byte)'F'))
        throw new AuthFailure(400, "invalid_admission_request");
    return Results.Bytes(games.AdmissionProof(System.Text.Encoding.ASCII.GetString(data, 0, 64),
        data.AsSpan(65, 112).ToArray(), admissionKey), "application/octet-stream");
});
app.Run();

static string? Bearer(HttpContext c)
{
    var value = c.Request.Headers.Authorization.ToString();
    return value.StartsWith("Bearer ", StringComparison.Ordinal) ? value[7..] : null;
}
// __Host- cookies require HTTPS. Use a different cookie name for the SSH-only loopback test.
static string CookieName(string state, bool localTunnel) => (localTunnel ? "sr-local-" : "__Host-sr-") + state;
static CookieOptions CookieOptions(bool localTunnel) => new() { HttpOnly = true, Secure = !localTunnel, SameSite = SameSiteMode.Lax, Path = "/", MaxAge = TimeSpan.FromMinutes(5), IsEssential = true };
static IResult Page(string title, string message) => Results.Content($$"""
<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Shadowrun RE · Discord</title><style>body{background:#0d1526;color:#e0e5f1;font:18px system-ui;max-width:560px;margin:12vh auto;padding:24px}h1{font-size:28px}a{color:#9ebdff}</style>
<h1>{{WebUtility.HtmlEncode(title)}}</h1><p>{{WebUtility.HtmlEncode(message)}}</p>
<p><a href="https://community.example.invalid/join" rel="noreferrer">Join the Shadowrun Discord server</a></p></html>
""", "text/html; charset=utf-8");


static async Task<string> GameBody(HttpContext c, int size)
{
    // Fixed protocol, bounded read, no secret in query strings or diagnostic logs.
    var data = new byte[size + 1]; var n = 0;
    while (n < data.Length)
    {
        var read = await c.Request.Body.ReadAsync(data.AsMemory(n), c.RequestAborted);
        if (read == 0) break; n += read;
    }
    if (n != size || data.Take(n).Any(b => b > 127)) throw new AuthFailure(400, "invalid_game_request");
    return System.Text.Encoding.ASCII.GetString(data, 0, n);
}

public sealed record BeginRequest(string? Challenge);
public sealed record ProofRequest(string? FlowId, string? Verifier);
