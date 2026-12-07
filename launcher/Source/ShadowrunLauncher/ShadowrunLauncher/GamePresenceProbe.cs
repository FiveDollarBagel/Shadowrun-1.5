using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;
using ShadowrunLauncher.Core;

namespace ShadowrunLauncher;

// A process-scoped, read-only handle. No debug privilege, injection, suspension,
// remote calls, memory writes, or native game locks. Unknown builds use RPRES2.
internal sealed class GamePresenceProbe(Process game, Action<string> status) : IDisposable
{
    private SafeProcessHandle? handle;
    private NativePresenceReader? reader;
    private bool refused;
    private DateTime nextAttempt;
    private string lastState = "";
    private readonly long startTicks = game.StartTime.ToUniversalTime().Ticks;
    private const string AcceptedExe = "c03c4e4e5b04ed972b013b5a124c8e37b339b5c58a1ae82ff1f2c0df95e6d567";

    internal PresenceDisplay Capture()
    {
        try
        {
            if (refused || game.HasExited) return PresenceDisplay.Basic;
            if (reader is null && DateTime.UtcNow >= nextAttempt)
            {
                nextAttempt = DateTime.UtcNow.AddSeconds(10);
                var module = game.MainModule ?? throw new IOException();
                using var file = File.OpenRead(module.FileName);
                if (!Convert.ToHexString(SHA256.HashData(file)).Equals(AcceptedExe, StringComparison.OrdinalIgnoreCase))
                {
                    refused = true;
                    status("Detailed presence unavailable for this executable; using basic presence.");
                    return PresenceDisplay.Basic;
                }
                long address = module.BaseAddress.ToInt64();
                if (address < 0x10000 || address + NativePresenceReader.ImageSize > 0x100000000L) throw new IOException();
                handle?.Dispose();
                handle = OpenProcess(0x1010, false, game.Id); // VM_READ + QUERY_LIMITED_INFORMATION
                if (handle.IsInvalid) throw new IOException();
                if (!GetProcessTimes(handle, out var created, out _, out _, out _) ||
                    DateTime.FromFileTimeUtc(created).Ticks != startTicks || game.HasExited) throw new IOException();
                var candidate = new NativePresenceReader(Read, (uint)address);
                candidate.ValidateImage();
                reader = candidate;
                status("Read-only game-state reader verified.");
            }
            var result = reader?.Capture() ?? PresenceDisplay.Basic;
            // Log stage changes only: never player names, IDs, addresses, raw
            // memory, map-resource strings, or game/auth credentials.
            string stage = result.State.Split(" · ")[0];
            if (stage != lastState) { lastState = stage; status("Game state: " + stage + "."); }
            return result;
        }
        catch (Exception)
        {
            if (lastState != "unavailable") { lastState = "unavailable"; status("Game state unavailable; using basic presence."); }
            return PresenceDisplay.Basic;
        }
    }

    private byte[] Read(uint address, int size)
    {
        var result = new byte[size];
        if (handle is null || handle.IsInvalid || !ReadProcessMemory(handle, (nint)(long)address, result, (nuint)size, out var read) || read != (nuint)size)
            throw new IOException();
        return result;
    }
    public void Dispose() { handle?.Dispose(); }
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, int processId);
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetProcessTimes(SafeProcessHandle process, out long created, out long exited, out long kernel, out long user);
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ReadProcessMemory(SafeProcessHandle process, nint address, [Out] byte[] buffer, nuint size, out nuint read);
}
