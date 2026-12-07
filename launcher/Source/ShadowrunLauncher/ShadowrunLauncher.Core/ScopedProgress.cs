namespace ShadowrunLauncher.Core;

// Invalidate queued UI callbacks when a phase ends, including on cancellation.
public sealed class ScopedProgress<T>(Action<T> report) : IProgress<T>, IDisposable
{
    private readonly SynchronizationContext? context = SynchronizationContext.Current;
    private bool active = true;
    public void Report(T value)
    {
        if (context is null) { if (active) report(value); }
        else context.Post(_ => { if (active) report(value); }, null);
    }
    public void Dispose() => active = false;
}
