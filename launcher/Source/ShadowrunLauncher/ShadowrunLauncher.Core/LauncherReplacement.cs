namespace ShadowrunLauncher.Core;
public static class LauncherReplacement
{
    public static string Install(string root,string stage,string payload,LauncherRelease release) {
        var target=Path.Combine(root,"ShadowrunLauncher.exe");
        var backup=Path.Combine(stage,"previous.exe");
        var next=Path.Combine(root,"ShadowrunLauncher.next.exe");
        foreach(var path in new[]{root,stage,payload,target,backup,next})SafePath.RejectLinks(path);
        release.Verify(payload);
        File.Copy(target,backup,false);
        try {File.Copy(payload,next,true);release.Verify(next);File.Move(next,target,true);}
        finally{if(File.Exists(next))File.Delete(next);}
        return backup;
    }
    public static void Rollback(string root,string stage) {
        var target=Path.Combine(root,"ShadowrunLauncher.exe");
        var backup=Path.Combine(stage,"previous.exe");
        var next=Path.Combine(root,"ShadowrunLauncher.next.exe");
        foreach(var path in new[]{target,backup,next})SafePath.RejectLinks(path);
        File.Copy(backup,next,true);File.Move(next,target,true);File.Delete(backup);
    }
}
