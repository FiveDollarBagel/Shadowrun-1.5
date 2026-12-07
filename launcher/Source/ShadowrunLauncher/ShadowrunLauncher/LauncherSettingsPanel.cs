using System.IO;
using System.Windows;
using System.Windows.Input;
using ShadowrunLauncher.Core;

namespace ShadowrunLauncher;

public partial class MainWindow
{
    private DxvkState dxvkState = DxvkState.Missing;
    private string? dxvkError;
    private int savedFrameRate;
    private void SettingsClick(object sender, RoutedEventArgs e)
    {
        if (!authenticatedMember) return;
        if (SettingsPanel.Visibility == Visibility.Visible) { SettingsPanel.Visibility = Visibility.Collapsed; return; }
        HelpPanel.Visibility = Visibility.Collapsed;
        SettingsPanel.Visibility = Visibility.Visible;
        ReadGraphicsSetting();
    }
    private void CloseSettingsClick(object sender, RoutedEventArgs e) => SettingsPanel.Visibility = Visibility.Collapsed;
    protected override void OnPreviewKeyDown(KeyEventArgs e)
    {
        if (e.Key == Key.Escape && HelpPanel.Visibility == Visibility.Visible)
        { CloseHelp(); HelpButton.Focus(); e.Handled = true; }
        else if (e.Key == Key.Escape && SettingsPanel.Visibility == Visibility.Visible)
        { SettingsPanel.Visibility = Visibility.Collapsed; SettingsButton.Focus(); e.Handled = true; }
        base.OnPreviewKeyDown(e);
    }
    private void ReadGraphicsSetting()
    {
        dxvkError = null;
        try { dxvkState = DxvkSetting.Inspect(gameFolder); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        { dxvkState = DxvkState.Unrecognized; dxvkError = "Cannot inspect DXVK files. Check the game folder and file permissions."; }
        DxvkCheck.IsChecked = dxvkState == DxvkState.Enabled;
        try
        {
            FpsCheck.IsChecked = FpsHudSetting.Read(gameFolder);
            savedFrameRate = FrameRateSetting.Read(gameFolder);
            FrameRateCheck.IsChecked = savedFrameRate > 0;
            FrameRateInput.Text = (savedFrameRate > 0 ? savedFrameRate : FrameRateSetting.DefaultLimit).ToString();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        { dxvkError = "Cannot read the frame-rate setting. " + e.Message; }
        RefreshSettingsAvailability(GameRunning());
    }
    private void RefreshSettingsAvailability(bool running)
    {
        DxvkCheck.IsEnabled = authenticatedMember && !busy && !running &&
            dxvkState is DxvkState.Enabled or DxvkState.Disabled;
        FrameRateCheck.IsEnabled = authenticatedMember && !busy && !running && HasGame() && !pendingRecovery && dxvkState == DxvkState.Enabled;
        FpsCheck.IsEnabled = FrameRateCheck.IsEnabled;
        FrameRateInput.IsEnabled = FrameRateCheck.IsEnabled && FrameRateCheck.IsChecked == true;
        DxvkStatusText.Text = running ? "Close Shadowrun to change graphics settings." :
            busy ? "Wait for the current operation to finish." : dxvkError ?? DxvkSetting.Describe(dxvkState);
    }
    private void DxvkClick(object sender, RoutedEventArgs e)
    {
        if (!authenticatedMember || busy) { ReadGraphicsSetting(); return; }
        string? error = null;
        try
        {
            // Use the same start exclusion as Play while changing the graphics DLL.
            using var launchLock = new Mutex(false, @"Global\ShadowrunRE.Launch.A1", out var created);
            if (!created) throw new IOException("Another launcher is starting Shadowrun. Try again when it is closed.");
            DxvkSetting.SetEnabled(gameFolder, DxvkCheck.IsChecked == true, EnsureGraphicsGameClosed);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        { error = ex is UnauthorizedAccessException ? "Cannot rename DXVK. Check the game folder permissions." : ex.Message; }
        ReadGraphicsSetting();
        if (error is not null) { dxvkError = error; RefreshSettingsAvailability(GameRunning()); }
    }
    private void FrameRateClick(object sender, RoutedEventArgs e) => SaveFrameRate();
    private void FrameRateLostFocus(object sender, KeyboardFocusChangedEventArgs e)
    {
        if (FrameRateCheck.IsChecked == true) SaveFrameRate();
    }
    private void FrameRateKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter) { SaveFrameRate(); e.Handled = true; }
    }
    private void SaveFrameRate()
    {
        if (!authenticatedMember || busy || GameRunning() || dxvkState != DxvkState.Enabled) return;
        string? error = null;
        try
        {
            var limit = 0;
            if (FrameRateCheck.IsChecked == true &&
                (!int.TryParse(FrameRateInput.Text, out limit) || limit is < 1 or > 1000))
                throw new IOException("Enter a frame-rate limit between 1 and 1000 FPS.");
            if (limit != savedFrameRate)
            {
                using var launchLock = new Mutex(false, @"Global\ShadowrunRE.Launch.A1", out var created);
                if (!created) throw new IOException("Another launcher is starting Shadowrun. Try again when it is closed.");
                FrameRateSetting.Set(gameFolder, limit, EnsureGraphicsGameClosed);
                savedFrameRate = limit;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            error = ex.Message;
            FrameRateCheck.IsChecked = savedFrameRate > 0;
            FrameRateInput.Text = (savedFrameRate > 0 ? savedFrameRate : FrameRateSetting.DefaultLimit).ToString();
        }
        dxvkError = error;
        RefreshSettingsAvailability(GameRunning());
    }
    private void FpsClick(object sender, RoutedEventArgs e)
    {
        if (!authenticatedMember || busy || GameRunning() || dxvkState != DxvkState.Enabled) return;
        string? error = null;
        try {
            using var launchLock = new Mutex(false, @"Global\ShadowrunRE.Launch.A1", out var created);
            if (!created) throw new IOException("Another launcher is starting Shadowrun.");
            FpsHudSetting.Set(gameFolder, FpsCheck.IsChecked == true, EnsureGraphicsGameClosed);
        } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { error = ex.Message; }
        ReadGraphicsSetting();
        if (error is not null) { dxvkError = error; RefreshSettingsAvailability(GameRunning()); }
    }
    private static void EnsureGraphicsGameClosed()
    {
        EnsureGameClosed();
        try
        {
            using var running = Mutex.OpenExisting(@"Global\ShadowrunRE.PlayerClient.A1");
            throw new IOException("Close Shadowrun before changing DXVK.");
        }
        catch (WaitHandleCannotBeOpenedException) { }
    }
}
