using System.Text;
using System.Text.RegularExpressions;
namespace ShadowrunLauncher.Core;
public static class FpsHudSetting
{
    private static readonly Regex Setting = new(@"^\s*dxvk\.hud\s*=\s*([^#\r\n]*)(.*)$");
    private static string[] Tokens(string value) => value.Trim().Trim('"').Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    public static bool Read(string root) {
        var path = SafePath.Resolve(root, "dxvk.conf");
        if (!File.Exists(path)) return false;
        var value = "";
        foreach (var line in File.ReadAllLines(path)) { var m = Setting.Match(line); if(m.Success) value = m.Groups[1].Value; }
        return Tokens(value).Any(t => t.Equals("fps", StringComparison.OrdinalIgnoreCase) || t.Equals("full", StringComparison.OrdinalIgnoreCase));
    }
    public static void Set(string root, bool enabled, Action ensureGameClosed) {
        ensureGameClosed();
        using var gate = UpdateService.Lock(root);
        if (UpdateService.HasPendingTransaction(root)) throw new IOException("Finish the interrupted update first.");
        if (!File.Exists(SafePath.Resolve(root,"Shadowrun.exe"))) throw new IOException("Install Shadowrun first.");
        var path = SafePath.Resolve(root,"dxvk.conf");
        var text = File.Exists(path) ? File.ReadAllText(path) : "";
        var lines = text.Replace("\r\n","\n").Split('\n').ToList();
        var value = "";
        foreach(var line in lines) { var m=Setting.Match(line); if(m.Success) value=m.Groups[1].Value; }
        var tokens=Tokens(value).Where(t=>!t.Equals("fps",StringComparison.OrdinalIgnoreCase)&&t!="0").ToList();
        // Expand DXVK's full preset so switching FPS off really removes FPS.
        if(tokens.RemoveAll(t=>t.Equals("full",StringComparison.OrdinalIgnoreCase))>0)
            tokens.AddRange(new[]{"devinfo","frametimes","submissions","drawcalls","pipelines","descriptors","memory","gpuload","version","api","cs","compiler"});
        if(enabled) tokens.Add("fps");
        value=string.Join(',',tokens.Distinct(StringComparer.OrdinalIgnoreCase));
        if(value.Length==0) value="0";
        bool found=false;
        for(int i=0;i<lines.Count;i++){ var m=Setting.Match(lines[i]); if(!m.Success)continue; lines[i]="dxvk.hud = "+value+(m.Groups[2].Value.Length>0?" "+m.Groups[2].Value:""); found=true; }
        if(!found)lines.Add("dxvk.hud = "+value);
        var temp=SafePath.Resolve(root,"dxvk.conf."+Guid.NewGuid().ToString("N")+".tmp");
        try { File.WriteAllText(temp,string.Join(text.Contains("\r\n")?"\r\n":"\n",lines),new UTF8Encoding(false)); ensureGameClosed(); File.Move(temp,path,true); }
        finally {if(File.Exists(temp))File.Delete(temp);}
    }
}
