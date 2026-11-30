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
        try
        {
            var delay = TimeSpan.FromMilliseconds(250);
            while (true)
            {
                await Task.Delay(delay, _options.TimeProvider, ct).ConfigureAwait(false);
                if (session.IsConnected)
                {
                    delay = TimeSpan.FromMilliseconds(250);
                    continue;
                }
                try
                {
                    using var deadline = new CancellationTokenSource(_options.DefaultTimeout, _options.TimeProvider);
                    using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct, deadline.Token);
                    await session.ReconnectAsync(stop.Token).ConfigureAwait(false);
                    delay = TimeSpan.FromMilliseconds(250);
                    if (signalUpdates && IsAuthorizedOn(dcId) && dcId == HomeDcId)
                        _updates.SignalGap();
                }
                catch (Exception error) when (!ct.IsCancellationRequested && error is IOException or InvalidDataException or
                    System.Net.Sockets.SocketException or OperationCanceledException)
                {
                    delay = TimeSpan.FromMilliseconds(Math.Min(delay.TotalMilliseconds * 2, 5000));
                }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (ObjectDisposedException) { }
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
