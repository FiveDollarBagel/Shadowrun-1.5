using System.Buffers.Binary;

namespace ShadowrunLauncher.Core;

public enum DxvkState { Enabled, Disabled, Missing, Conflict, Unrecognized }

// The filename is the saved setting. Never overwrite, delete, download, or auto-enable a DLL.
public static class DxvkSetting
{
    public const string PreferenceName = "Shadowrun_Preferences.json";
    public static void SavePreference(string root)
    {
        var active=SafePath.Resolve(root,ActiveName);var disabled=SafePath.Resolve(root,DisabledName);
        if(File.Exists(active)&&File.Exists(disabled))throw new IOException("Both DXVK filenames exist. Resolve the conflict before preserving preferences.");
        if(File.Exists(active)||File.Exists(disabled)) UpdateService.SaveJson(SafePath.Resolve(root,PreferenceName),new { dxvkEnabled=File.Exists(active) });
    }
    public static bool StoredDisabled(string root)
    {
        var path=SafePath.Resolve(root,PreferenceName);if(!File.Exists(path))return false;
        using var doc=System.Text.Json.JsonDocument.Parse(File.ReadAllText(path));
        return doc.RootElement.GetProperty("dxvkEnabled").GetBoolean()==false;
    }
    public const string ActiveName = "d3d9.dll", DisabledName = "d3d9_off.dll";
    public static DxvkState Inspect(string root)
    {
        var active = Path.Combine(root, ActiveName); var disabled = Path.Combine(root, DisabledName);
        SafePath.RejectLinks(active); SafePath.RejectLinks(disabled);
        if (Directory.Exists(active) || Directory.Exists(disabled)) return DxvkState.Conflict;
        bool a = File.Exists(active), d = File.Exists(disabled);
        if (a && d) return DxvkState.Conflict;
        if (!a && !d) return DxvkState.Missing;
        if (!Recognized(a ? active : disabled)) return DxvkState.Unrecognized;
        return a ? DxvkState.Enabled : DxvkState.Disabled;
    }
    public static void SetEnabled(string root, bool enabled, Action ensureGameClosed)
    {
        if (!Directory.Exists(root) || !File.Exists(Path.Combine(root, "Shadowrun.exe")))
            throw new IOException("Select your Shadowrun game folder first.");
        ensureGameClosed();
        using var folderLock = UpdateService.Lock(root);
        if (UpdateService.HasPendingTransaction(root))
            throw new IOException("Finish or repair the interrupted update before changing DXVK.");
        var state = Inspect(root);
        if (state is not (DxvkState.Enabled or DxvkState.Disabled))
            throw new IOException(Describe(state));
        if ((state == DxvkState.Enabled) == enabled) return;
        ensureGameClosed();
        File.Move(Path.Combine(root, enabled ? DisabledName : ActiveName),
            Path.Combine(root, enabled ? ActiveName : DisabledName), overwrite: false);
    }
    public static string Describe(DxvkState state) => state switch
    {
        DxvkState.Enabled => "Enabled. Shadowrun will use DXVK.",
        DxvkState.Disabled => "Disabled. Shadowrun will use native Direct3D 9.",
        DxvkState.Missing => "DXVK is not installed in this game folder.",
        DxvkState.Conflict => "Both DXVK filenames are occupied. No files were changed.",
        _ => "The local Direct3D DLL was not recognized as DXVK. No files were changed."
    };
    private static bool Recognized(string path)
    {
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (file.Length is < 128 or > 67108864) return false;
        var header = new byte[64]; file.ReadExactly(header);
        if (header[0] != 'M' || header[1] != 'Z') return false;
        var pe = BinaryPrimitives.ReadInt32LittleEndian(header.AsSpan(60));
        if (pe < 64 || pe > file.Length - 24) return false;
        file.Position = pe; file.ReadExactly(header.AsSpan(0,24));
        if (!header.AsSpan(0,4).SequenceEqual("PE\0\0"u8) ||
            BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(4)) != 0x14c ||
            (BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(22)) & 0x2000) == 0) return false;
        // DXVK releases contain their diagnostic/product marker. This is only a
        // conservative compatibility guard, not a cryptographic trust assertion.
        file.Position = 0; var buffer = new byte[65540]; var carry = 0;
        while (true)
        {
            var n = file.Read(buffer, carry, 65536);
            if (n == 0) return false;
            var span = buffer.AsSpan(0, n + carry);
            if (span.IndexOf("DXVK"u8) >= 0 || span.IndexOf("dxvk"u8) >= 0) return true;
            carry = Math.Min(3, span.Length); span[^carry..].CopyTo(buffer);
        }
    }
}
