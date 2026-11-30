using GrapeTD.Storage;

namespace GrapeTD.Client;

internal sealed class SnapshotWriter(ISessionStore store, Func<AccountSnapshot?> capture, TimeProvider time,
    TimeSpan interval, Action<Exception> reportError)
{
    internal async Task RunAsync(CancellationToken stop)
    {
        using var timer = new PeriodicTimer(interval, time);
        try
        {
            while (await timer.WaitForNextTickAsync(stop).ConfigureAwait(false))
            {
                try { await SaveAsync(stop).ConfigureAwait(false); }
                catch (OperationCanceledException) when (stop.IsCancellationRequested) { break; }
                catch (Exception error) { reportError(error); }
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
    }

    internal async ValueTask SaveAsync(CancellationToken stop)
    {
        if (capture() is { } snapshot)
            await store.SaveAsync(snapshot, stop).ConfigureAwait(false);
    }
}
