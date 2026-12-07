using System.Threading;
using System.Windows;

namespace ShadowrunLauncher;

public partial class App : Application
{
    private Mutex? instance;
    public App()
    {
        DispatcherUnhandledException+=(_,e)=>{StartupDiagnostics.Fail(e.Exception,"Launcher");e.Handled=true;Shutdown(-1);};
        AppDomain.CurrentDomain.UnhandledException+=(_,e)=>{if(e.ExceptionObject is Exception error)StartupDiagnostics.Write(error,"Launcher");};
    }
    protected override async void OnStartup(StartupEventArgs e)
    {
        if(e.Args.Length==3 && e.Args[0]=="--apply-launcher-update") {
            ShutdownMode=ShutdownMode.OnExplicitShutdown; base.OnStartup(e);
            SynchronizationContext.SetSynchronizationContext(new System.Windows.Threading.DispatcherSynchronizationContext(Dispatcher));
            Shutdown(await LauncherSelfUpdate.ApplyAsync(e.Args[1],int.Parse(e.Args[2])));return;
        }
        if(e.Args.Length==2 && e.Args[0]=="--install-to")
        {
            ShutdownMode=ShutdownMode.OnExplicitShutdown;
            base.OnStartup(e);
            SynchronizationContext.SetSynchronizationContext(new System.Windows.Threading.DispatcherSynchronizationContext(Dispatcher));
            int code=await BootstrapInstall.Run(e.Args[1]);
            Shutdown(code);return;
        }
        if (e.Args.Length > 0 && e.Args[0] == RichPresenceHost.Switch)
        {
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            base.OnStartup(e);
            // Keep mutex acquisition/release on the dispatcher thread across awaits.
            SynchronizationContext.SetSynchronizationContext(new System.Windows.Threading.DispatcherSynchronizationContext(Dispatcher));
            try { await RichPresenceHost.RunAsync(e.Args); }
            finally { Shutdown(); }
            return;
        }
        if(e.Args.Length>0 && e.Args[0]=="--uninstall")
        {
            try { UninstallWindow.StartHelper(UninstallWindow.RegisteredRoot()); }
            catch(Exception error){MessageBox.Show(error.Message,"Shadowrun uninstall");}
            Shutdown();return;
        }
        if(e.Args.Length>=2 && e.Args[0]=="--uninstall-at")
        {
            base.OnStartup(e);var uninstall=new UninstallWindow(e.Args[1],e.Args.Length>2?int.Parse(e.Args[2]):0);MainWindow=uninstall;uninstall.Show();return;
        }
        instance = new Mutex(true, "Local\\ShadowrunRELauncher", out var created);
        if (!created)
        {
            MessageBox.Show("The Shadowrun launcher is already open.", "Shadowrun RE");
            Shutdown();
            return;
        }
        base.OnStartup(e);
        var smokePath = e.Args.Length == 2 && e.Args[0] == "--ui-smoke" ? e.Args[1] : null;
        var window = new MainWindow(smokePath);
        MainWindow = window;
        window.Show();
    }
    protected override void OnExit(ExitEventArgs e)
    {
        instance?.Dispose();
        UninstallWindow.CleanupHelper();
        base.OnExit(e);
    }
}
