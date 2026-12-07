using System.IO;
using System.Net.Http;
using System.Windows.Media.Imaging;
using ShadowrunLauncher.Core;

namespace ShadowrunLauncher;

public partial class MainWindow
{
    private readonly CancellationTokenSource communityClosed = new();
    private readonly HttpClient communityHttp = new(new HttpClientHandler { AllowAutoRedirect = false })
    { Timeout = TimeSpan.FromSeconds(8), MaxResponseContentBufferSize = 262144 };
    private CommunityClient? community;
    private bool communityStarted, onlinePending, avatarPending;
    private DateTime nextOnline, nextAvatar;
    private string? avatarKey, loadedAvatarKey;
    private int avatarGeneration;

    private void StartCommunity()
    {
        community = new CommunityClient(communityHttp);
        communityStarted = true;
        RefreshCommunity();
    }
    private void RefreshCommunity()
    {
        if (!communityStarted || communityClosed.IsCancellationRequested) return;
        var desired = authenticatedMember && auth is { DiscordUserId: not null, AvatarUrl: not null }
            ? auth.DiscordUserId + "|" + auth.AvatarUrl : null;
        if (desired != avatarKey)
        {
            avatarKey = desired; avatarGeneration++; loadedAvatarKey = null;
            AvatarImage.Source = null; nextAvatar = DateTime.MinValue;
        }
        if (!onlinePending && DateTime.UtcNow >= nextOnline) _ = RefreshOnlineAsync();
        if (!avatarPending && desired is not null && loadedAvatarKey != desired && DateTime.UtcNow >= nextAvatar)
            _ = RefreshAvatarAsync(auth!.DiscordUserId!, auth.AvatarUrl!, desired, avatarGeneration);
    }
    private async Task RefreshOnlineAsync()
    {
        onlinePending = true;
        try
        {
            var count = await community!.OnlineAsync(communityClosed.Token);
            if (!communityClosed.IsCancellationRequested) OnlineCountText.Text = count.ToString("N0");
        }
        catch (Exception)
        {
            // Never show a stale count or pretend an unavailable backend means zero.
            if (!communityClosed.IsCancellationRequested) OnlineCountText.Text = "—";
        }
        finally { nextOnline = DateTime.UtcNow.AddSeconds(30); onlinePending = false; }
    }
    private async Task RefreshAvatarAsync(string id, string url, string key, int generation)
    {
        avatarPending = true;
        try
        {
            var bytes = await community!.AvatarAsync(url, id, communityClosed.Token);
            using var input = new MemoryStream(bytes, writable: false);
            var bitmap = new BitmapImage();
            bitmap.BeginInit(); bitmap.CacheOption = BitmapCacheOption.OnLoad;
            bitmap.DecodePixelWidth = 64; bitmap.StreamSource = input; bitmap.EndInit(); bitmap.Freeze();
            if (!communityClosed.IsCancellationRequested && generation == avatarGeneration && key == avatarKey &&
                authenticatedMember && auth?.DiscordUserId == id && auth.AvatarUrl == url)
            { AvatarImage.Source = bitmap; loadedAvatarKey = key; }
        }
        catch (Exception) { /* Keep the neutral profile silhouette. Login/Play are unaffected. */ }
        finally { nextAvatar = DateTime.UtcNow.AddSeconds(60); avatarPending = false; }
    }
    private void CloseCommunity()
    {
        communityClosed.Cancel(); communityHttp.Dispose();
    }
}
