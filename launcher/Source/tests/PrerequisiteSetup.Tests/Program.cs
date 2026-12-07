using ShadowrunLauncher.Core;

var root = Path.Combine(Path.GetTempPath(), "shadowrun-prereq-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(root);
int count=0, probes=0;
void Check(bool condition,string label) { if(!condition)throw new Exception(label);Console.WriteLine("PASS "+label);count++; }
try
{
    Check(PrerequisiteSetup.Required(root,true,false),"fresh game install requires compatibility check");
    Check(PrerequisiteSetup.Required(root,false,true),"Repair requires compatibility check");
    Check(!PrerequisiteSetup.Required(root,false,false),"ordinary update of existing game does not check runtimes");
    PrerequisiteSetup.Begin(root);
    Check(PrerequisiteSetup.Pending(root),"pending step is persisted to disk");
    Directory.CreateDirectory(Path.Combine(UpdateService.Metadata(root),"transaction","new"));
    File.WriteAllText(Path.Combine(UpdateService.Metadata(root),"transaction","new","partial"),"partial download");
    UpdateService.Recover(root);
    Check(PrerequisiteSetup.Pending(root),"update cancellation/recovery retains pending prerequisite step");
    try { await PrerequisiteSetup.CompleteAsync(root,_=>throw new IOException("runtime setup failed"),default); }
    catch(IOException) {}
    Check(PrerequisiteSetup.Pending(root),"failed runtime installation remains pending");
    using(var cancelled = new CancellationTokenSource())
    {
        cancelled.Cancel();
        try { await PrerequisiteSetup.CompleteAsync(root,_=>{probes++;return Task.CompletedTask;},cancelled.Token); }
        catch(OperationCanceledException) {}
        Check(probes==0 && PrerequisiteSetup.Pending(root),"pre-cancelled setup never probes and remains retryable");
    }
    try { await PrerequisiteSetup.CompleteAsync(root,_=>throw new OperationCanceledException(),default); }
    catch(OperationCanceledException) {}
    Check(PrerequisiteSetup.Pending(root),"cancelled Microsoft setup remains pending");
    Check(PrerequisiteSetup.Required(root,false,false),"explicit install retry resumes pending compatibility setup");
    await PrerequisiteSetup.CompleteAsync(root,_=>{probes++;return Task.CompletedTask;},default);
    Check(probes==1 && !PrerequisiteSetup.Pending(root),"successful retry clears marker only after compatibility succeeds");
    Check(!PrerequisiteSetup.Required(root,false,false),"subsequent ordinary update does not probe again");
    Console.WriteLine($"{count} checks passed");
}
finally { Directory.Delete(root,true); }
