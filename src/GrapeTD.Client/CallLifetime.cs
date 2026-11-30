namespace GrapeTD.Client;

internal sealed class CallLifetime
{
    private readonly Lock _gate = new();
    private readonly TaskCompletionSource _drained = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int _active;
    private bool _closed;

    internal void Enter()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_closed, typeof(RawAccountClient));
            ++_active;
        }
    }

    internal void Exit()
    {
        lock (_gate)
        {
            if (--_active == 0 && _closed)
                _drained.TrySetResult();
        }
    }

    internal Task Close()
    {
        lock (_gate)
        {
            _closed = true;
            if (_active == 0)
                _drained.TrySetResult();
            return _drained.Task;
        }
    }
}
