using Microsoft.Win32;
using ShadowrunLauncher.Core;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Media.Imaging;
using System.Windows.Threading;

namespace ShadowrunLauncher;

public partial class MainWindow : Window
{
    private readonly HttpClient http = new() { Timeout = TimeSpan.FromMinutes(30) };
    private readonly UpdateService updater;
    private readonly HttpClient authHttp = new(new HttpClientHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(20), MaxResponseContentBufferSize = 64 * 1024 };
    private DiscordAuthClient? auth;
    private readonly MediaPlayer hover = new(), click = new();
    private readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromSeconds(2) };
    private readonly string settingsDirectory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ShadowrunRE", "Launcher");
    private string gameFolder = Path.Combine(AppContext.BaseDirectory, "release");
    private string? manifestUrl;
    private bool existingGameOnly;
    private string expectedGameDllHash = "";
    private GameManifest? installed;
    private UpdatePlan? plan;
    private CancellationTokenSource? operation;
    private bool busy, canCancel = true, closeAfterOperation, pendingRecovery, authenticatedMember;
    private long lastProgress;
    private string progressPhase = "";
    private double progressTarget;
    private bool restoringLogin = true;
    private bool prerequisitesPending;

    public MainWindow(string? smokePath = null)
    {
        InitializeComponent();
        LauncherVersionText.Text = "Launcher " + LauncherSelfUpdate.CurrentVersion;
        http.DefaultRequestHeaders.UserAgent.ParseAdd("ShadowrunRELauncher/0.2");
        updater = new(http);
        ((Storyboard)Resources["GlowAnimation"]).Begin(this);
        OpenSound(hover, "buttonHover.wav");
        OpenSound(click, "buttonClick.wav");
        AddHandler(Button.ClickEvent, new RoutedEventHandler((_, _) => PlaySound(click)));
        Loaded += async (_, _) =>
        {
            foreach (var button in FindButtons(this)) button.MouseEnter += (_, _) => PlaySound(hover);
            if (smokePath is not null)
            {
                await CaptureSmokeAsync(smokePath);
                return;
            }
            try
            {
                try { LoadSettings(); LauncherSelfUpdate.AcknowledgeStartup(); }
                catch(Exception startupError) {
                    if(Environment.GetCommandLineArgs().Contains("--update-complete")) {
                        StartupDiagnostics.Write(startupError,"Updated launcher startup"); Application.Current.Shutdown(-1); return;
                    }
                    throw;
                }
                if (await LauncherSelfUpdate.CheckAsync(http, manifestUrl!,
                    message => LoginStatusText.Text = message, EnsureGameClosed)) { Application.Current.Shutdown(); return; }
                LoginStatusText.Text = auth is null ? "Discord login service is not configured." : "Connect your Discord account to continue.";
                StartCommunity();
                // Cached identity never unlocks the UI until a fresh online check.
                RefreshControls();
                try { await RestoreLoginAsync(); }
                finally { restoringLogin = false; RefreshControls(); }
                if (authenticatedMember && !existingGameOnly && HasGame()) await RunAsync(CheckAsync);
                else if (!HasGame()) StatusText.Text = "";
                if(LauncherSelfUpdate.Warning is string warning) StatusText.Text = warning;
            }
            catch (Exception error) { restoringLogin = false; ShowError(error); RefreshControls(); }
        };
        timer.Tick += (_, _) => { if (!busy) RefreshControls(); };
        timer.Start();
    }

    private void LoadSettings()
    {
        var configPath = Path.Combine(AppContext.BaseDirectory, "launcher-config.json");
        var config = JsonSerializer.Deserialize<LauncherConfig>(File.ReadAllText(configPath), GameManifest.Json)
            ?? throw new InvalidDataException("The launcher configuration is missing.");
        existingGameOnly = config.ExistingGameOnly;
        expectedGameDllHash = config.ExpectedGameDllSha256 ?? "";
        manifestUrl = existingGameOnly ? null : GameManifest.Https(config.ManifestUrl).AbsoluteUri;
        if (!string.IsNullOrWhiteSpace(config.AuthServiceUrl))
            auth = new DiscordAuthClient(authHttp, config.AuthServiceUrl);
        LoginStatusText.Text = auth is null
            ? "Discord login service is not configured. Contact the server administrator."
            : "Connect your Discord account to continue.";
        // PKG2a: the chosen setup folder determines this installation's game folder.
        // Do not import a previous launcher's global game-folder preference.
        SafePath.RejectLinks(gameFolder);
        RefreshInstalled();
    }

    private async Task RestoreLoginAsync()
    {
        if (auth is null) return;
        var cached = SavedDiscordSession.Load(auth.ServiceOrigin);
        if (cached is null) return;
        auth.RestoreSession(cached);
        LoginStatusText.Text = "Checking Discord server membership…";
        RefreshControls();
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            await auth.VerifyLaunchAsync(timeout.Token);
            authenticatedMember = true;
            StatusText.Text = $"Welcome back, {auth.DisplayName}.";
            RefreshControls();
            // The user sees the normal launcher after this ONLINE check,
            // without reopening the Discord authorization page.
        }
        catch (AuthException error)
        {
            authenticatedMember = false;
            LoginStatusText.Text = error.Message;
            LoginJoinButton.Visibility = error.Code == "not_member" ? Visibility.Visible : Visibility.Collapsed;
            if (error.Code == "unauthorized") SavedDiscordSession.Clear();
        }
        catch (OperationCanceledException)
        {
            LoginStatusText.Text = "Membership check timed out. Press TRY AGAIN when online.";
            RefreshControls();
        }
    }

    private void RefreshInstalled()
    {
        pendingRecovery = UpdateService.HasPendingTransaction(gameFolder);
        prerequisitesPending = PrerequisiteSetup.Pending(gameFolder);
        installed = pendingRecovery ? null : UpdateService.Installed(gameFolder);
        FolderText.Text = gameFolder;
        VersionText.Text = installed is null ? (HasGame() ? "Existing game · version not verified" : "Game not installed") : $"Installed: {installed.Version}";
    }

    private async Task CheckAsync(CancellationToken ct)
    {
        if (existingGameOnly) throw new IOException("This package uses your existing installation; updates are disabled.");
        if (HasGame() && !GameRunning() && !UpdateService.HasPendingTransaction(gameFolder)) FrameRateSetting.MigrateLegacy(gameFolder, EnsureGameClosed);
        plan = null;
        using var folderLock = UpdateService.Lock(gameFolder);
        if (UpdateService.HasPendingTransaction(gameFolder))
        {
            EnsureGameClosed();
            UpdateService.Recover(gameFolder);
        }
        RefreshInstalled();
        StatusText.Text = "Checking for updates…";
        using var progress = Reporter(summary: true);
        using var fetchTimeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        fetchTimeout.CancelAfter(TimeSpan.FromSeconds(15));
        var manifest = await updater.FetchAsync(manifestUrl ?? throw new InvalidDataException("No release feed is configured."), fetchTimeout.Token);
        plan = await Task.Run(() => updater.InspectAsync(gameFolder, manifest, progress, ct), ct);
        if (plan.Changed.Count == 0 && !GameRunning())
        {
            await updater.ApplyAsync(gameFolder, plan, progress, ct, EnsureGameClosed);
            RefreshInstalled();
        }
        progress.Dispose();
        StatusText.Text = plan.Changed.Count == 0 ? (prerequisitesPending ? "Game files are up to date. Select Finish Install to complete compatibility setup." : "Game is up to date.") :
            installed is null ? $"Ready to install {manifest.Version} · {Size(plan.DownloadBytes)}" :
            $"Update available: {manifest.Version} · {Size(plan.DownloadBytes)}";
    }

    private async Task InstallAsync(CancellationToken ct, bool repair = false)
    {
        if (existingGameOnly) throw new IOException("Select your existing Shadowrun folder and install the supplied A3 DLL.");
        EnsureGameClosed();
        using var folderLock = UpdateService.Lock(gameFolder);
        UpdateService.Recover(gameFolder);
        // Always fetch and inspect again; a check from earlier must not authorize stale files.
        StatusText.Text = repair ? "Checking game files…" : "Checking for updates…";
        var updating = HasGame();
        var checkPrerequisites = PrerequisiteSetup.Required(gameFolder, freshInstall: !updating, repair: repair);
        using var progress = Reporter(summary: !repair, installing: !updating);
        using var fetchTimeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        fetchTimeout.CancelAfter(TimeSpan.FromSeconds(15));
        var manifest = await updater.FetchAsync(manifestUrl ?? throw new InvalidDataException("No release feed is configured."), fetchTimeout.Token);
        plan = await Task.Run(() => updater.InspectAsync(gameFolder, manifest, progress, ct), ct);
        EnsureGameClosed();
        if (checkPrerequisites) PrerequisiteSetup.Begin(gameFolder);
        await updater.ApplyAsync(gameFolder, plan, progress, ct, EnsureGameClosed);
        plan = new(manifest, []);
        RefreshInstalled();
        ReadGraphicsSetting();
        progress.Dispose();
        if (checkPrerequisites)
        {
            // Files are committed. Do not report Ready until compatibility setup
            // succeeds. A persistent marker lets a cancelled setup be retried.
            canCancel = false;
            CancelButton.IsEnabled = false;
            StatusText.Text = "Checking required Microsoft components…";
            Progress.IsIndeterminate = true;
            try
            {
                EnsureGameClosed();
                await PrerequisiteSetup.CompleteAsync(gameFolder,
                    token => Prerequisites.EnsureAsync(gameFolder, token), ct);
            }
            catch (OperationCanceledException)
            {
                throw new IOException("Game files are installed. Compatibility setup was cancelled. Select Finish Install or Repair to continue.");
            }
            catch (Exception error) when (error is IOException or System.ComponentModel.Win32Exception)
            {
                throw new IOException("Compatibility setup is incomplete. " + error.Message + " Select Finish Install or Repair to retry.", error);
            }
            RefreshInstalled();
        }
        StatusText.Text = repair ? "Repair check completed." : updating ? "Game is up to date." : "Ready to play.";
    }

    private ScopedProgress<UpdateProgress> Reporter(bool summary = false, bool installing = false) => new(p =>
    {
        if (!busy) return;
        canCancel = p.CanCancel;
        CancelButton.IsEnabled = canCancel;
        var now = Environment.TickCount64;
        if (p.CanCancel && now - lastProgress < 70) return;
        lastProgress = now;
        StatusText.Text = summary ? (p.Message.StartsWith("Downloading ") ? (installing ? "Downloading game…" : "Downloading update…") :
            !p.CanCancel ? (installing ? "Finishing installation…" : "Finishing update…") : "Checking for updates…") : p.Message;
        Progress.IsIndeterminate = p.Total == 0;
        if (p.Total > 0) {
            var phase = p.Message.StartsWith("Downloading ") ? "download" : "check";
            if (phase != progressPhase) { progressPhase = phase; progressTarget = 0; Progress.BeginAnimation(System.Windows.Controls.Primitives.RangeBase.ValueProperty, null); Progress.Value = 0; }
            var target = Math.Max(progressTarget, Math.Clamp(100.0 * p.Completed / p.Total, 0, 100));
            progressTarget = target;
            Progress.BeginAnimation(System.Windows.Controls.Primitives.RangeBase.ValueProperty,
                new DoubleAnimation(Progress.Value, target, TimeSpan.FromMilliseconds(120)) { FillBehavior = FillBehavior.HoldEnd });
        }
    });

    private async Task RunAsync(Func<CancellationToken, Task> action)
    {
        if (busy) return;
        busy = true;
        progressPhase = ""; progressTarget = 0;
        canCancel = true;
        operation = new();
        Progress.IsIndeterminate = true;
        RefreshControls();
        try { await action(operation.Token); }
        catch (OperationCanceledException)
        {
            plan = null;
            StatusText.Text = operation.IsCancellationRequested ? "Cancelled. Your existing game was kept." : "The connection timed out. Try again.";
        }
        catch (Exception error) { plan = null; ShowError(error); }
        finally
        {
            busy = false;
            operation.Dispose();
            operation = null;
            Progress.IsIndeterminate = false;
            Progress.BeginAnimation(System.Windows.Controls.Primitives.RangeBase.ValueProperty, null);
            Progress.Value = 0;
            try { RefreshInstalled(); } catch (Exception error) { installed = null; ShowError(error); }
            RefreshControls();
            if (closeAfterOperation) Close();
        }
    }

    private void RefreshControls()
    {
        RefreshCommunity();
        // A cached OAuth token is NOT evidence of membership. Only a successful
        // /v1/session/verify response may reveal the installer or game launch UI.
        MainPanel.Visibility = authenticatedMember ? Visibility.Visible : Visibility.Collapsed;
        LoginPanel.Visibility = authenticatedMember || HelpPanel.Visibility == Visibility.Visible ? Visibility.Collapsed : Visibility.Visible;
        IdentityPanel.Visibility = authenticatedMember ? Visibility.Visible : Visibility.Collapsed;
        LoginButton.Visibility = restoringLogin || busy ? Visibility.Collapsed : Visibility.Visible;
        LoginButton.IsEnabled = !busy && !restoringLogin; // Explains missing backend when clicked; never unlocks offline.
        LoginCancelButton.Visibility = busy && !restoringLogin && !authenticatedMember ? Visibility.Visible : Visibility.Collapsed;
        LoginCancelButton.IsEnabled = canCancel;
        LoginButton.Content = auth?.HasSession == true ? "TRY AGAIN" : "LOGIN";
        LoginJoinButton.IsEnabled = !busy;
        if (authenticatedMember || restoringLogin) LoginJoinButton.Visibility = Visibility.Collapsed;
        var hasLoginButton = LoginButton.Visibility == Visibility.Visible ||
            LoginJoinButton.Visibility == Visibility.Visible || LoginCancelButton.Visibility == Visibility.Visible;
        LoginStatusText.Margin = hasLoginButton ? new Thickness(0, 17, 0, 4) : new Thickness(0);
        LoginStatusText.MinHeight = hasLoginButton ? 31 : 0;
        if (authenticatedMember) AccountText.Text = $"Discord: {auth?.DisplayName}";

        var running = GameRunning();
        var playable = HasGame() && !pendingRecovery;
        // The timer already refreshes the Play button after exit. Clear only
        // our stale running message; preserve errors and active operation text.
        if (!busy && !running && StatusText.Text == "Shadowrun is running.")
            StatusText.Text = playable ? "Ready to play." : "Select your Shadowrun game folder.";
        PrimaryButton.Content = running ? "Running" : !playable ? "Install" : prerequisitesPending ? "Finish Install" : plan?.Changed.Count > 0 ? "Update" : "Play";
        PrimaryButton.IsEnabled = authenticatedMember && !busy && !running && (manifestUrl is not null || plan is not null || playable);
        SignOutButton.IsEnabled = !busy;
        CheckButton.IsEnabled = authenticatedMember && !busy && manifestUrl is not null && !running;
        RepairButton.IsEnabled = authenticatedMember && !busy && manifestUrl is not null && !running &&
            (installed is not null || File.Exists(Path.Combine(gameFolder, "Shadowrun.exe")));
        FolderButton.IsEnabled = authenticatedMember && !busy && !running;
        SettingsButton.IsEnabled = authenticatedMember;
        if (!authenticatedMember) SettingsPanel.Visibility = Visibility.Collapsed;
        RefreshSettingsAvailability(running);
        CancelButton.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        CancelButton.IsEnabled = canCancel;
    }

    private async void LoginClick(object sender, RoutedEventArgs e) => await RunAsync(async ct =>
    {
        if (auth is null) throw new AuthException("Discord login service setup is required.", "configuration");
        authenticatedMember = false;
        LoginJoinButton.Visibility = Visibility.Collapsed;
        LoginStatusText.Text = auth.HasSession
            ? "Checking your Discord server membership…"
            : "Authorizing with Discord in your browser…";

        // If an already-linked Discord account just joined the server, retry
        // membership without asking the player to authorize OAuth a second time.
        if (!auth.HasSession)
        {
            await auth.SignInAsync(uri => Process.Start(new ProcessStartInfo(uri.AbsoluteUri)
                { UseShellExecute = true })?.Dispose(), ct);
            // Persist the opaque session even for a non-member. They can join the
            // Discord server and press TRY AGAIN without authorizing twice.
            if (auth.SessionToken is { } newToken)
                SavedDiscordSession.Save(auth.ServiceOrigin, newToken);
        }
        try { await auth.VerifyLaunchAsync(ct); }
        catch (AuthException error) when (error.Code == "unauthorized")
        {
            SavedDiscordSession.Clear();
            throw;
        }
        authenticatedMember = true;
        StatusText.Text = $"Signed in as {auth.DisplayName}.";
        RefreshControls();
        // The updater is not required for login or for launching an existing game.
        // Check for game updates now that the member has access.
        try { if (HasGame()) await CheckAsync(ct); else StatusText.Text = ""; }
        catch (Exception error) when (error is HttpRequestException or IOException or OperationCanceledException)
        {
            StatusText.Text = "Signed in. The download service is unavailable. Retry Check before playing.";
        }
    });

    private async void SignOutClick(object sender, RoutedEventArgs e) => await RunAsync(async ct =>
    {
        authenticatedMember = false;
        SavedDiscordSession.Clear();
        if (auth is not null) await auth.SignOutAsync(ct);
        plan = null;
        LoginJoinButton.Visibility = Visibility.Collapsed;
        LoginStatusText.Text = "Signed out. Connect your Discord account to continue.";
        RefreshControls();
    });

    private async void PrimaryClick(object sender, RoutedEventArgs e)
    {
        if (!authenticatedMember) { RefreshControls(); return; }
        if (HasGame() && !pendingRecovery && !prerequisitesPending && plan?.Changed.Count is not > 0)
        {
            await RunAsync(async ct =>
            {
                if (auth is null) throw new AuthException("Discord login service setup is required.", "configuration");
                EnsureGameClosed();
                if (!existingGameOnly)
                {
                    await CheckAsync(ct);
                    if (plan is null || plan.Changed.Count != 0) return;
                }
                using var folderLock = UpdateService.Lock(gameFolder);
                if (UpdateService.HasPendingTransaction(gameFolder)) throw new IOException("Repair the interrupted update before playing.");
                StatusText.Text = "Verifying Discord server membership…";
                // LC1: /v1/game/issue verifies membership on the server and returns
                // the current name. Do not make a duplicate /session/verify here.
                try {
                    var hash = existingGameOnly ? expectedGameDllHash :
                        plan!.Manifest.Files.Single(f => f.Path.Equals("xlive.dll", StringComparison.OrdinalIgnoreCase)).Sha256;
                    await GameLaunch.StartAsync(auth, gameFolder, hash, ct); }
                catch (AuthException error) when (error.Code is "not_member" or "unauthorized")
                {
                    authenticatedMember = false;
                    if (error.Code == "unauthorized") SavedDiscordSession.Clear();
                    LoginStatusText.Text = error.Message;
                    LoginJoinButton.Visibility = error.Code == "not_member" ? Visibility.Visible : Visibility.Collapsed;
                    throw;
                }
                StatusText.Text = "Shadowrun is running.";
            });
        }
        else await RunAsync(ct => InstallAsync(ct));
    }

    private void JoinClick(object sender, RoutedEventArgs e)
    {
        try { Process.Start(new ProcessStartInfo(DiscordAuthClient.InviteUrl) { UseShellExecute = true })?.Dispose(); }
        catch { LoginStatusText.Text = "Could not open the browser. Use the configured community link to join."; }
    }

    private async void CheckClick(object sender, RoutedEventArgs e)
    {
        if (authenticatedMember) await RunAsync(async ct =>
        {
            if(await LauncherSelfUpdate.CheckAsync(http,manifestUrl!,message=>StatusText.Text=message,EnsureGameClosed,ct)) { Application.Current.Shutdown(); return; }
            await InstallAsync(ct);
            if(LauncherSelfUpdate.Warning is string warning) StatusText.Text=warning;
        });
    }
    private async void RepairClick(object sender, RoutedEventArgs e)
    {
        if (authenticatedMember) await RunAsync(ct => InstallAsync(ct, repair: true));
    }
    private void FolderClick(object sender, RoutedEventArgs e)
    {
        if (!authenticatedMember || busy) return;
        try
        {
            SafePath.RejectLinks(gameFolder);
            Directory.CreateDirectory(gameFolder);
            Process.Start(new ProcessStartInfo(gameFolder) { UseShellExecute = true })?.Dispose();
        }
        catch (Exception error) { ShowError(error); }
    }

    private void CancelClick(object sender, RoutedEventArgs e) { if (canCancel) operation?.Cancel(); }
    private void CloseClick(object sender, RoutedEventArgs e) => Close();
    private void MinimizeClick(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;
    private void DragHeader(object sender, MouseButtonEventArgs e) { if (e.ButtonState == MouseButtonState.Pressed) DragMove(); }
    private void HelpClick(object sender, RoutedEventArgs e)
    {
        if (HelpPanel.Visibility == Visibility.Visible) { CloseHelp(); return; }
        SettingsPanel.Visibility = Visibility.Collapsed;
        HelpPanel.Visibility = Visibility.Visible;
        RefreshControls();
    }
    private void CloseHelpClick(object sender, RoutedEventArgs e) => CloseHelp();
    private void CloseHelp()
    {
        HelpPanel.Visibility = Visibility.Collapsed;
        RefreshControls();
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (busy)
        {
            e.Cancel = true;
            closeAfterOperation = true;
            if (canCancel) operation?.Cancel();
            StatusText.Text = canCancel ? "Cancelling before closing…" : "Finishing installation before closing…";
        }
        base.OnClosing(e);
    }
    protected override void OnClosed(EventArgs e)
    {
        CloseCommunity();
        timer.Stop(); hover.Close(); click.Close(); http.Dispose(); authHttp.Dispose();
        base.OnClosed(e);
    }

    private void ShowError(Exception error)
    {
        StatusText.Text = error switch
        {
            HttpRequestException { StatusCode: HttpStatusCode.NotFound } => "The game release has not been published yet. Try Check Updates later.",
            HttpRequestException => !HasGame() ? "Could not reach the download service. Check your connection and retry." : "The download service is unavailable. Retry before playing.",
            UnauthorizedAccessException => "Cannot write to this folder. Choose a folder in your user account.",
            _ => error.Message
        };
        if (!authenticatedMember)
        {
            if (error is AuthException { Code: "unauthorized" }) SavedDiscordSession.Clear();
            LoginStatusText.Text = StatusText.Text;
            LoginJoinButton.Visibility = error is AuthException { Code: "not_member" }
                ? Visibility.Visible : Visibility.Collapsed;
        }
        try
        {
            Directory.CreateDirectory(settingsDirectory);
            File.AppendAllText(Path.Combine(settingsDirectory, "launcher.log"), $"{DateTimeOffset.UtcNow:u} {error}\n");
        }
        catch (IOException) { } catch (UnauthorizedAccessException) { }
    }
    private static bool GameRunning()
    {
        var processes = Process.GetProcessesByName("Shadowrun");
        try { return processes.Length != 0; } finally { foreach (var process in processes) process.Dispose(); }
    }
    private bool HasGame() => File.Exists(Path.Combine(gameFolder, "Shadowrun.exe")) && File.Exists(Path.Combine(gameFolder, "xlive.dll"));
    private static void EnsureGameClosed()
    {
        if (GameRunning()) throw new IOException("Close Shadowrun before installing or repairing files.");
    }
    private static string Size(long bytes) => bytes >= 1024L * 1024 * 1024 ? $"{bytes / (1024.0 * 1024 * 1024):0.00} GB" : $"{bytes / (1024.0 * 1024):0.0} MB";
    private static void OpenSound(MediaPlayer player, string file)
    {
        var path = Path.Combine(AppContext.BaseDirectory, "Audio", file);
        if (File.Exists(path)) { player.Open(new Uri(path)); player.Volume = 0.4; }
    }
    private static void PlaySound(MediaPlayer player) { player.Position = TimeSpan.Zero; player.Play(); }
    private static IEnumerable<Button> FindButtons(DependencyObject parent)
    {
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(parent); i++)
        {
            var child = VisualTreeHelper.GetChild(parent, i);
            if (child is Button button) yield return button;
            foreach (var descendant in FindButtons(child)) yield return descendant;
        }
    }

    // Offline screenshot mode. No network requests, no saved session, no Play.
    // The second picture is an illustrative layout only, NOT authorization.
    private async Task CaptureSmokeAsync(string path)
    {
        try
        {
            timer.Stop();
            restoringLogin = false;
            LoginStatusText.Text = "Connect your Discord account to continue.";
            RefreshControls();
            StatusText.Text = "Install Shadowrun RE to begin.";
            VersionText.Text = "Game not installed";
            FolderText.Text = gameFolder;
            await Task.Delay(250);
            await RenderLayoutAsync(path);

            // Only inside the screenshot-only path. No authentication is granted.
            // ALL gameplay and updater actions remain disabled, and the app exits.
            LoginPanel.Visibility = Visibility.Collapsed;
            MainPanel.Visibility = Visibility.Visible;
            IdentityPanel.Visibility = Visibility.Visible;
            AccountText.Text = "Discord: exampleplayer";
            OnlineCountText.Text = "12";
            StatusText.Text = "Illustrative preview — Discord server not connected.";
            foreach (var button in FindButtons(MainPanel)) button.IsEnabled = false;
            SignOutButton.IsEnabled = false;
            var memberPath = Path.Combine(Path.GetDirectoryName(path)!,
                Path.GetFileNameWithoutExtension(path) + "-member-preview.png");
            await RenderLayoutAsync(memberPath);
            Application.Current.Shutdown(0);
        }
        catch (Exception error)
        {
            File.WriteAllText(path + ".error.txt", error.ToString());
            Application.Current.Shutdown(1);
        }
    }

    private async Task RenderLayoutAsync(string path)
    {
        await Task.Delay(100);
        UpdateLayout();
        foreach (var button in FindButtons(this))
        {
            var point = button.TranslatePoint(new Point(), this);
            if (button.IsVisible && (point.X < 0 || point.Y < 0 ||
                point.X + button.ActualWidth > ActualWidth || point.Y + button.ActualHeight > ActualHeight))
                throw new InvalidOperationException("A launcher button is outside the window.");
        }
        var bitmap = new RenderTargetBitmap(730, 550, 96, 96, PixelFormats.Pbgra32);
        bitmap.Render((Visual)Content);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        using var stream = File.Create(path);
        encoder.Save(stream);
    }
    private sealed record LauncherConfig(string ManifestUrl, string? AuthServiceUrl, bool ExistingGameOnly = false, string? ExpectedGameDllSha256 = null);
    private sealed record LauncherSettings(string GameFolder);
}
