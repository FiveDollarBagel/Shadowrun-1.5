using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using ShadowrunLauncher.Core;

namespace ShadowrunLauncher;

// Runs in a windowless mode of this executable, bound to one launched game.
// It survives closing the launcher UI, but never survives the game's exit.
internal static class RichPresenceHost
{
    internal const string Switch = "--rich-presence";
    private static string lastStatus = "";

    internal static void TryStart(Process game)
    {
        try
        {
            var start = new ProcessStartInfo(Environment.ProcessPath!)
            { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = AppContext.BaseDirectory };
            start.ArgumentList.Add(Switch);
            start.ArgumentList.Add(game.Id.ToString(CultureInfo.InvariantCulture));
            start.ArgumentList.Add(game.StartTime.ToUniversalTime().Ticks.ToString(CultureInfo.InvariantCulture));
            start.Environment.Remove("SHADOWRUN_GAME_TICKET");
            start.Environment.Remove("SHADOWRUN_GAME_PROOF");
            using var helper = Process.Start(start);
        }
        catch (Exception) { Status("Presence helper could not start; game continues normally."); }
    }

    internal static async Task RunAsync(string[] args)
    {
        if (args.Length != 3 || !int.TryParse(args[1], out var pid) || pid <= 0 ||
            !long.TryParse(args[2], out var ticks)) return;
        try
        {
            using var game = Process.GetProcessById(pid);
            using var self = Process.GetCurrentProcess();
            if (!game.ProcessName.Equals("Shadowrun", StringComparison.OrdinalIgnoreCase) ||
                game.SessionId != self.SessionId || game.StartTime.ToUniversalTime().Ticks != ticks || game.HasExited) return;
            // Same lock as the manual RPRES1 test: never publish from both at once.
            using var mutex = new Mutex(false, @"Local\Shadowrun-RPRES1");
            var owns = false;
            try
            {
                try { owns = mutex.WaitOne(0); } catch (AbandonedMutexException) { owns = true; }
                if (!owns) { Status("Another Rich Presence helper is running; close the RPRES1 test window before next launch."); return; }
                using var ended = new CancellationTokenSource();
                var exit = WatchExitAsync(game, ended);
                var seconds = new DateTimeOffset(new DateTime(ticks, DateTimeKind.Utc)).ToUnixTimeSeconds();
                using var probe = new GamePresenceProbe(game, Status);
                Status("Presence started for the launched game.");
                while (!ended.IsCancellationRequested)
                {
                    for (var i = 0; i < 10 && !ended.IsCancellationRequested; i++)
                    {
                        try
                        {
                            using var pipe = new NamedPipeClientStream(".", "discord-ipc-" + i,
                                PipeDirection.InOut, PipeOptions.Asynchronous);
                            await pipe.ConnectAsync(100, ended.Token);
                            await using var rpc = new DiscordPresence(pipe);
                            await rpc.RunAsync(pid, seconds, ended.Token, () => Status("Presence confirmed by Discord."),
                                TimeSpan.FromSeconds(5), probe.Capture);
                        }
                        catch (Exception) when (!ended.IsCancellationRequested) { }
                        catch (OperationCanceledException) when (ended.IsCancellationRequested) { break; }
                    }
                    if (!ended.IsCancellationRequested)
                    {
                        Status("Waiting for Discord; game continues normally.");
                        try { await Task.Delay(TimeSpan.FromSeconds(10), ended.Token); }
                        catch (OperationCanceledException) { }
                    }
                }
                await exit;
                Status("Game exited; presence stopped.");
            }
            finally { if (owns) mutex.ReleaseMutex(); }
        }
        catch (Exception) { Status("Presence stopped; game and login are unaffected."); }
    }

    private static async Task WatchExitAsync(Process game, CancellationTokenSource ended)
    {
        try { await game.WaitForExitAsync(); }
        finally { ended.Cancel(); }
    }

    private static void Status(string message)
    {
        if (lastStatus == message) return;
        lastStatus = message;
        try
        {
            var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ShadowrunRE", "Launcher");
            Directory.CreateDirectory(dir);
            var path = Path.Combine(dir, "rich-presence.log");
            if (File.Exists(path) && new FileInfo(path).Length > 262144) File.Move(path, path + ".previous", true);
            File.AppendAllText(path, $"{DateTimeOffset.UtcNow:u} RPRES4: {message}\n");
        }
        catch (Exception) { }
    }
}
