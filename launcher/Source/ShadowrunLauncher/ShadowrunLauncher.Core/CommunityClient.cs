using System.Net.Http.Json;
using System.Text.RegularExpressions;

namespace ShadowrunLauncher.Core;

// Separate public/cosmetic HTTP client. Never attach the saved login or game proof.
public sealed class CommunityClient(HttpClient http, TimeProvider? time = null)
{
    private readonly TimeProvider clock = time ?? TimeProvider.System;
    public static bool ValidAvatar(string? url, string? userId)
    {
        if (url is null || userId is null || !Regex.IsMatch(userId, @"\A[0-9]{17,20}\z")) return false;
        return Regex.IsMatch(url, @"\Ahttps://cdn\.discordapp\.com/avatars/" + userId + @"/(a_)?[0-9a-f]{32}\.png\?size=64\z") ||
            Regex.IsMatch(url, @"\Ahttps://cdn\.discordapp\.com/embed/avatars/[0-5]\.png\z");
    }
    public async Task<int> OnlineAsync(CancellationToken ct)
    {
        var value = await http.GetFromJsonAsync<OnlineReply>(DiscordAuthClient.ProductionOrigin + "/v1/community/online", ct);
        if (value is null || value.OnlinePlayers is null or < 0 or > 10000 || value.LeaseGraceSeconds != 180 ||
            value.GeneratedAt > clock.GetUtcNow().AddMinutes(2) || value.GeneratedAt < clock.GetUtcNow().AddMinutes(-2))
            throw new InvalidDataException("Online count is unavailable.");
        return value.OnlinePlayers.Value;
    }
    public async Task<byte[]> AvatarAsync(string url, string userId, CancellationToken ct)
    {
        if (!ValidAvatar(url, userId)) throw new InvalidDataException("Invalid profile image address.");
        using var response = await http.GetAsync(url, ct);
        response.EnsureSuccessStatusCode();
        var bytes = await response.Content.ReadAsByteArrayAsync(ct);
        if (bytes.Length is < 24 or > 262144 || !bytes.AsSpan(0, 8).SequenceEqual(new byte[] {137,80,78,71,13,10,26,10}))
            throw new InvalidDataException("Invalid profile image.");
        return bytes;
    }
    private sealed record OnlineReply(int? OnlinePlayers, DateTimeOffset GeneratedAt, int LeaseGraceSeconds);
}
