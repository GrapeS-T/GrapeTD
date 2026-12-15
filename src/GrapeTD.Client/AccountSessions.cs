namespace GrapeTD.Client;

/// <summary>Identifies one Telegram data-center connection by its role.</summary>
internal enum DcRole
{
    /// <summary>The home or a migrated ordinary DC connection (interactive RPCs and updates).</summary>
    Ordinary,
    /// <summary>An auxiliary home-DC connection for heavy read-only background queries; shares the ordinary auth key and does not receive updates.</summary>
    Background,
    /// <summary>A file or media connection; it may use a media-only endpoint.</summary>
    Media,
    /// <summary>A CDN connection with its own authorization key and no account authorization.</summary>
    Cdn,
}

/// <summary>One session slot: a raw DC id plus the connection role.</summary>
internal readonly record struct SessionKey(int DcId, DcRole Role);

/// <summary>Shares a single initialization per session key without letting one waiting call cancel it.</summary>
internal sealed class AccountSessions<TSession>(Func<SessionKey, CancellationToken, ValueTask<TSession>> initialize)
    : IAsyncDisposable where TSession : IAsyncDisposable
{
    private readonly Lock _sync = new();
    private readonly Dictionary<SessionKey, Task<TSession>> _sessions = [];
    private readonly CancellationTokenSource _lifetime = new();
    private bool _disposed;

    internal ValueTask<TSession> GetAsync(int dcId, CancellationToken cancellationToken) =>
        GetAsync(new SessionKey(dcId, DcRole.Ordinary), cancellationToken);

    internal async ValueTask<TSession> GetAsync(SessionKey key, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        TaskCompletionSource<TSession>? source = null;
        Task<TSession> result;
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_sessions.TryGetValue(key, out result!))
            {
                source = new(TaskCreationOptions.RunContinuationsAsynchronously);
                result = source.Task;
                _sessions.Add(key, result);
            }
        }
        if (source is not null)
            _ = InitializeAsync(key, source);
        return await result.WaitAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Drops one session slot so the next call establishes a fresh session and key.</summary>
    internal async ValueTask ForgetAsync(SessionKey key)
    {
        Task<TSession>? task;
        lock (_sync)
        {
            if (_disposed || !_sessions.Remove(key, out task))
                return;
        }
        try
        {
            TSession session = await task.ConfigureAwait(false);
            await session.DisposeAsync().ConfigureAwait(false);
        }
        catch
        {
            // Initialization failed or the session was already unusable; the slot is gone either way.
        }
    }

    private async Task InitializeAsync(SessionKey key, TaskCompletionSource<TSession> source)
    {
        try
        {
            source.SetResult(await initialize(key, _lifetime.Token).ConfigureAwait(false));
        }
        catch (Exception error)
        {
            lock (_sync)
            {
                source.SetException(error);
                _ = source.Task.Exception; // Initialization can outlive all current waiters.
                _sessions.Remove(key);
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
