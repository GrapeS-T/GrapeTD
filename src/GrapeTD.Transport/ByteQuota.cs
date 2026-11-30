namespace GrapeTD.Transport;

/// <summary>
/// Byte budget for pooled receive buffers. A reservation is taken before an array is rented and is
/// released when the frame lease is disposed, so the reader waits instead of keeping more pooled
/// memory in flight than the configured limit.
/// </summary>
internal sealed class ByteQuota
{
    private readonly object _sync = new();
    private long _available;
    private TaskCompletionSource? _space;
    private bool _closed;

    internal ByteQuota(int capacity)
    {
        _available = capacity;
    }

    internal async ValueTask ReserveAsync(int bytes, CancellationToken ct)
    {
        while (true)
        {
            Task wait;
            lock (_sync)
            {
                ThrowIfClosed();
                if (_available >= bytes)
                {
                    _available -= bytes;
                    return;
                }

                wait = (_space ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously)).Task;
            }

            await wait.WaitAsync(ct).ConfigureAwait(false);
        }
    }

    internal void Release(int bytes)
    {
        TaskCompletionSource? wake;
        lock (_sync)
        {
            _available += bytes;
            wake = _space;
            _space = null;
            if (_closed)
            {
                wake = null;
            }
        }

        wake?.TrySetResult();
    }

    internal void Complete()
    {
        TaskCompletionSource? wake;
        lock (_sync)
        {
            if (_closed)
            {
                return;
            }

            _closed = true;
            wake = _space;
            _space = null;
        }

        wake?.TrySetException(new ObjectDisposedException(nameof(TransportLink), "The transport link is closed."));
    }

    private void ThrowIfClosed()
    {
        if (_closed)
        {
            throw new ObjectDisposedException(nameof(TransportLink), "The transport link is closed.");
        }
    }
}
