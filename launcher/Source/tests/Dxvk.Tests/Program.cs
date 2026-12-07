using ShadowrunLauncher.Core;
using System.Buffers.Binary;

static void Check(bool value, string message) { if (!value) throw new Exception(message); }
static void Reject(Action f) { try { f(); } catch (IOException) { return; } throw new Exception("Expected rejection"); }
static byte[] Dll(int size = 256, int marker = 128)
{
    var b = new byte[size]; b[0] = (byte)'M'; b[1] = (byte)'Z';
    BinaryPrimitives.WriteInt32LittleEndian(b.AsSpan(60),64); "PE\0\0"u8.CopyTo(b.AsSpan(64));
    BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(68),0x14c);
    BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(86),0x2000); "DXVK"u8.CopyTo(b.AsSpan(marker)); return b;
}
var tests = new (string,Action<string>)[] {
 ("enable/disable preserves exact bytes and survives a new read", root => {
    var bytes=Dll();File.WriteAllBytes(Path.Combine(root,"d3d9.dll"),bytes);
    Check(DxvkSetting.Inspect(root)==DxvkState.Enabled,"enabled by existing installed DLL");
    DxvkSetting.SetEnabled(root,false,()=>{});
    Check(!File.Exists(Path.Combine(root,"d3d9.dll")) && File.ReadAllBytes(Path.Combine(root,"d3d9_off.dll")).SequenceEqual(bytes),"disable rename");
    Check(DxvkSetting.Inspect(root)==DxvkState.Disabled,"persistent disabled state");
    DxvkSetting.SetEnabled(root,true,()=>{});
    Check(File.ReadAllBytes(Path.Combine(root,"d3d9.dll")).SequenceEqual(bytes) && !File.Exists(Path.Combine(root,"d3d9_off.dll")),"enable restores original");
 }),
 ("collision never overwrites either file", root => {
    File.WriteAllBytes(Path.Combine(root,"d3d9.dll"),Dll()); File.WriteAllText(Path.Combine(root,"d3d9_off.dll"),"keep");
    Check(DxvkSetting.Inspect(root)==DxvkState.Conflict,"conflict state"); Reject(()=>DxvkSetting.SetEnabled(root,false,()=>{}));
    Check(File.ReadAllText(Path.Combine(root,"d3d9_off.dll"))=="keep","destination preserved");
 }),
 ("missing DXVK cannot be enabled and creates no fake DLL", root => {
    Check(DxvkSetting.Inspect(root)==DxvkState.Missing,"missing");Reject(()=>DxvkSetting.SetEnabled(root,true,()=>{}));
    Check(!File.Exists(Path.Combine(root,"d3d9.dll")),"no fake DLL");
 }),
 ("unrecognized DLL left untouched", root => {
    var bytes=Dll(); Array.Clear(bytes,128,4); File.WriteAllBytes(Path.Combine(root,"d3d9.dll"),bytes);
    Check(DxvkSetting.Inspect(root)==DxvkState.Unrecognized,"marker missing");Reject(()=>DxvkSetting.SetEnabled(root,false,()=>{}));
    Check(File.ReadAllBytes(Path.Combine(root,"d3d9.dll")).SequenceEqual(bytes),"preserved");
 }),
 ("64-bit or non-DLL PE cannot be renamed", root => {
    var bytes=Dll();BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(68),0x8664);File.WriteAllBytes(Path.Combine(root,"d3d9.dll"),bytes);
    Check(DxvkSetting.Inspect(root)==DxvkState.Unrecognized,"64bit rejected");bytes=Dll();bytes[87]=0;File.WriteAllBytes(Path.Combine(root,"d3d9.dll"),bytes);
    Check(DxvkSetting.Inspect(root)==DxvkState.Unrecognized,"nonDLL rejected");
 }),
 ("running game prevents first mutation", root => {
    File.WriteAllBytes(Path.Combine(root,"d3d9.dll"),Dll());Reject(()=>DxvkSetting.SetEnabled(root,false,()=>throw new IOException("running")));
    Check(File.Exists(Path.Combine(root,"d3d9.dll")),"active retained");
 }),
 ("game starting before rename is rechecked", root => {
    File.WriteAllBytes(Path.Combine(root,"d3d9.dll"),Dll());int calls=0;
    Reject(()=>DxvkSetting.SetEnabled(root,false,()=>{if(++calls==2)throw new IOException("running");}));
    Check(calls==2 && File.Exists(Path.Combine(root,"d3d9.dll")),"second guard");
 }),
 ("folder lock excludes concurrent updater", root => {
    File.WriteAllBytes(Path.Combine(root,"d3d9.dll"),Dll());using var held=UpdateService.Lock(root);
    Reject(()=>DxvkSetting.SetEnabled(root,false,()=>{}));Check(File.Exists(Path.Combine(root,"d3d9.dll")),"locked retained");
 }),
 ("destination appearing late is never overwritten", root => {
    File.WriteAllBytes(Path.Combine(root,"d3d9.dll"),Dll());int calls=0;
    Reject(()=>DxvkSetting.SetEnabled(root,false,()=>{if(++calls==2)File.WriteAllText(Path.Combine(root,"d3d9_off.dll"),"late-file");}));
    Check(File.ReadAllText(Path.Combine(root,"d3d9_off.dll"))=="late-file" && File.Exists(Path.Combine(root,"d3d9.dll")),"both intact");
 }),
 ("directory at destination is a conflict", root => {
    File.WriteAllBytes(Path.Combine(root,"d3d9.dll"),Dll());Directory.CreateDirectory(Path.Combine(root,"d3d9_off.dll"));
    Check(DxvkSetting.Inspect(root)==DxvkState.Conflict,"directory conflict");Reject(()=>DxvkSetting.SetEnabled(root,false,()=>{}));
 }),
 ("marker spanning read blocks is recognized", root => {
    File.WriteAllBytes(Path.Combine(root,"d3d9.dll"),Dll(70000,65534));Check(DxvkSetting.Inspect(root)==DxvkState.Enabled,"boundary");
 }),
 ("linked DLL is refused", root => {
    var target=Path.Combine(root,"keep.dll");File.WriteAllBytes(target,Dll());File.CreateSymbolicLink(Path.Combine(root,"d3d9.dll"),target);
    Reject(()=>DxvkSetting.SetEnabled(root,false,()=>{}));Check(File.Exists(target),"target untouched");
 })
};
int passed=0;
foreach(var (name,test) in tests)
{
 var root=Path.Combine(Path.GetTempPath(),"sr-dxvk-test-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(root);File.WriteAllText(Path.Combine(root,"Shadowrun.exe"),"fixture");
 try { test(root);Console.WriteLine("PASS "+name);passed++; } finally { Directory.Delete(root,true); }
}
Console.WriteLine($"{passed}/{tests.Length} DXVK tests passed");
