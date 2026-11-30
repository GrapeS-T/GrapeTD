namespace GrapeTD.Client;

/// <summary>Shares a single initialization per data center without letting one waiting call cancel it.</summary>
internal sealed class AccountSessions<TSession>(Func<int, CancellationToken, ValueTask<TSession>> initialize)
    : IAsyncDisposable where TSession : IAsyncDisposable
{
    private readonly Lock _sync = new();
    private readonly Dictionary<int, Task<TSession>> _sessions = [];
    private readonly CancellationTokenSource _lifetime = new();
    private bool _disposed;

    internal async ValueTask<TSession> GetAsync(int dcId, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        TaskCompletionSource<TSession>? source = null;
        Task<TSession> result;
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_sessions.TryGetValue(dcId, out result!))
            {
                source = new(TaskCreationOptions.RunContinuationsAsynchronously);
                result = source.Task;
                _sessions.Add(dcId, result);
            }
        }
        if (source is not null)
            _ = InitializeAsync(dcId, source);
        return await result.WaitAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task InitializeAsync(int dcId, TaskCompletionSource<TSession> source)
    {
        try
        {
            source.SetResult(await initialize(dcId, _lifetime.Token).ConfigureAwait(false));
        }
        catch (Exception error)
        {
            lock (_sync)
            {
                source.SetException(error);
                _ = source.Task.Exception; // Initialization can outlive all current waiters.
                _sessions.Remove(dcId);
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        Task<TSession>[] sessions;
        lock (_sync)
        {
            if (_disposed)
                return;
            _disposed = true;
            sessions = [.. _sessions.Values];
            _sessions.Clear();
        }
        using (_lifetime)
        {
            await _lifetime.CancelAsync().ConfigureAwait(false);
            List<Exception>? errors = null;
            foreach (var task in sessions)
            {
                TSession session;
                try { session = await task.ConfigureAwait(false); }
                catch { continue; } // Initialization already failed before opening a session.
                try { await session.DisposeAsync().ConfigureAwait(false); }
                catch (Exception error) { (errors ??= []).Add(error); }
            }
            if (errors is not null)
                throw new AggregateException("Telegram session shutdown failed.", errors);
        }
    }
}
