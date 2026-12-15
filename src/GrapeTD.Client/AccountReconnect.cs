using GrapeTD.MtProto;

namespace GrapeTD.Client;

public sealed partial class RawAccountClient
{
    private readonly Lock _reconnectGate = new();
    private readonly CancellationTokenSource _reconnectStop = new();
    private readonly List<Task> _reconnectLoops = [];
    private bool _reconnectClosing;

    private void MonitorLink(int dcId, MtSession session, bool signalUpdates)
    {
        lock (_reconnectGate)
        {
            if (!_reconnectClosing)
                _reconnectLoops.Add(RunReconnectAsync(dcId, session, signalUpdates, _reconnectStop.Token));
        }
    }

    private async Task RunReconnectAsync(int dcId, MtSession session, bool signalUpdates, CancellationToken ct)
    {
        using var wake = new SemaphoreSlim(0, 1);
        void OnDetached()
        {
            try
            {
                if (wake.CurrentCount == 0)
                    wake.Release();
            }
            catch (ObjectDisposedException) { }
            catch (SemaphoreFullException) { }
        }

        session.LinkDetached += OnDetached;
        try
        {
            var retryDelay = TimeSpan.Zero;
            while (!ct.IsCancellationRequested)
            {
                if (session.IsConnected)
                {
                    retryDelay = TimeSpan.Zero;
                    await wake.WaitAsync(ct).ConfigureAwait(false);
                    continue;
                }
                if (retryDelay > TimeSpan.Zero)
                    await Task.Delay(retryDelay, _options.TimeProvider, ct).ConfigureAwait(false);
                if (session.IsConnected)
                {
                    retryDelay = TimeSpan.Zero;
                    continue;
                }
                try
                {
                    using var deadline = new CancellationTokenSource(_options.DefaultTimeout, _options.TimeProvider);
                    using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct, deadline.Token);
                    await session.ReconnectAsync(stop.Token).ConfigureAwait(false);
                    retryDelay = TimeSpan.Zero;
                    if (signalUpdates && IsAuthorizedOn(dcId) && dcId == HomeDcId)
                    {
                        _updates.SignalGap();
                        _updates.SignalPriorityChannelGap();
                    }
                }
                catch (Exception error) when (!ct.IsCancellationRequested && error is IOException or InvalidDataException or
                    System.Net.Sockets.SocketException or OperationCanceledException)
                {
                    retryDelay = retryDelay == TimeSpan.Zero
                        ? TimeSpan.FromMilliseconds(250)
                        : TimeSpan.FromMilliseconds(Math.Min(retryDelay.TotalMilliseconds * 2, 5000));
                }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (ObjectDisposedException) { }
        finally
        {
            session.LinkDetached -= OnDetached;
        }
    }

    private async Task StopReconnectAsync()
    {
        Task[] loops;
        lock (_reconnectGate)
        {
            _reconnectClosing = true;
            loops = [.. _reconnectLoops];
            _reconnectLoops.Clear();
        }
        await _reconnectStop.CancelAsync().ConfigureAwait(false);
        try { await Task.WhenAll(loops).ConfigureAwait(false); }
        finally { _reconnectStop.Dispose(); }
    }
}
