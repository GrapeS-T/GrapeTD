using GrapeTD.Api.Schema;
using GrapeTD.MtProto;
using GrapeTD.Storage;
using GrapeTD.Updates;

namespace GrapeTD.Client;

public sealed partial class RawAccountClient
{
    private readonly UpdateEngine _updates;
    private readonly Lock _updateStartGate = new();
    private readonly CancellationTokenSource _updateStop = new();
    private Task? _updateStart;
    private bool _stoppingUpdates;

    public UpdateEngine Updates => _updates;

    /// <summary>Reports failure to establish or decode the incoming updates stream.</summary>
    public event Action<Exception>? UpdateStreamFailed;

    /// <summary>Server-assigned message ID for a send random ID, including late RPC results.</summary>
    public event Action<UpdateMessageID>? MessageIdAssigned;

    private void EnsureUpdateRecoveryStarted()
    {
        lock (_updateStartGate)
        {
            if (_stoppingUpdates || _updateStart is { IsCompletedSuccessfully: true } or { IsCompleted: false })
                return;
            _updateStart = Task.Run(StartUpdatesAsync);
        }
    }

    private async Task StartUpdatesAsync()
    {
        try { await _updates.StartAsync(_updateStop.Token).ConfigureAwait(false); }
        catch (OperationCanceledException) when (_updateStop.IsCancellationRequested) { }
        catch (Exception error)
        {
            ReportUpdateError(error);
            throw;
        }
    }

    private void OnIncoming(int dc, MtIncomingMessage message)
    {
        if (dc != HomeDcId || !IsAuthorizedOn(dc))
            return;
        try { Deliver(UpdatesBase.Read(message.Body.Span)); }
        catch (InvalidDataException error)
        {
            _updates.SignalGap();
            ReportUpdateError(error);
        }
    }

    private void ObserveResult(int dc, MtResult message)
    {
        ObserveAuthorization(dc, message.Value);
        if (message.Value is not UpdatesBase)
            ObservePeers(message.Value);
        if (!IsAuthorizedOn(dc))
            return;
        EnsureUpdateRecoveryStarted();
        if (message.Value is UpdatesBase updates)
            Deliver(updates);
    }

    private void OnSessionGap(int dc, MtSessionGap gap)
    {
        if (dc == HomeDcId && IsAuthorizedOn(dc))
            _updates.SignalGap();
    }

    private void Deliver(UpdatesBase updates)
    {
        ObservePeers(updates);
        if (updates is UpdatesTooLong)
        {
            _updates.SignalGap();
            return;
        }

        var envelope = UpdateProjection.Envelope(updates);
        foreach (var update in envelope.Updates)
        {
            switch (update.Payload)
            {
                case UpdateNewMessage item: ObserveMessageContext(item.Message); break;
                case UpdateNewChannelMessage item: ObserveMessageContext(item.Message); break;
                case UpdateEditMessage item: ObserveMessageContext(item.Message); break;
                case UpdateEditChannelMessage item: ObserveMessageContext(item.Message); break;
            }
            if (update.Payload is UpdateMessageID assigned && MessageIdAssigned is { } handlers)
            {
                foreach (Action<UpdateMessageID> handler in handlers.GetInvocationList())
                {
                    try { handler(assigned); }
                    catch (Exception error) { ReportUpdateError(error); }
                }
            }
            if (update.Payload is UpdateChannelTooLong channel)
                _updates.SignalGap(channel.ChannelId);
            if (update.Payload is UpdateNewEncryptedMessage or UpdateEncryption)
            {
                ReportUpdateError(new NotSupportedException("Secret Chat updates are not supported."));
                if (update.Payload is UpdateNewEncryptedMessage)
                {
                    _updates.SignalGap();
                    return;
                }
            }
        }
        _updates.AcceptAsync(envelope).GetAwaiter().GetResult();
    }

    private void RestoreUpdateCheckpoint(AccountSnapshot snapshot)
    {
        var global = snapshot.Global;
        if (global == default && snapshot.Channels.Count == 0)
            return;
        var pts = new Dictionary<long, int>(snapshot.Channels.Count);
        var broken = new HashSet<long>();
        var gaps = new HashSet<long>();
        var resets = new HashSet<long>();
        foreach (var channel in snapshot.Channels)
        {
            pts.Add(channel.ChannelId, channel.Pts);
            if (channel.HasGap)
                gaps.Add(channel.ChannelId);
            if (channel.PeerResolutionRequired)
                broken.Add(channel.ChannelId);
            if (channel.ResetRequired)
                resets.Add(channel.ChannelId);
        }
        _updates.Restore(new UpdateCheckpoint
        {
            Global = new(global.Pts, global.Qts, global.Seq, global.Date),
            ChannelPts = pts,
            GlobalGap = global.HasGap,
            BrokenChannels = broken,
            ChannelsInGap = gaps,
            ChannelsRequiringReset = resets,
        });
    }

    private (GlobalCheckpoint Global, ChannelCheckpoint[] Channels, IReadOnlyList<PeerRecord> Peers) CaptureUpdateCheckpoint()
    {
        var checkpoint = _updates.CaptureCheckpoint();
        var global = checkpoint.Global;
        var channels = new ChannelCheckpoint[checkpoint.ChannelPts.Count];
        int i = 0;
        foreach (var (channel, pts) in checkpoint.ChannelPts)
            channels[i++] = new(channel, pts, checkpoint.ChannelsInGap.Contains(channel),
                checkpoint.BrokenChannels.Contains(channel), checkpoint.ChannelsRequiringReset.Contains(channel));
        return (new(global.Pts, global.Qts, global.Seq, global.Date, checkpoint.GlobalGap), channels, checkpoint.Peers);
    }

    private async Task StopUpdatesAsync()
    {
        Task? start;
        lock (_updateStartGate)
        {
            _stoppingUpdates = true;
            start = _updateStart;
        }
        await _updateStop.CancelAsync().ConfigureAwait(false);
        if (start is not null)
        {
            try { await start.ConfigureAwait(false); }
            catch { /* Startup already reported the error. */ }
        }
        await _updates.DisposeAsync().ConfigureAwait(false);
        _updateStop.Dispose();
    }

    private void ReportUpdateError(Exception error)
    {
        var handler = UpdateStreamFailed;
        if (handler is null)
            return;
        foreach (Action<Exception> report in handler.GetInvocationList())
        {
            try { report(error); }
            catch { /* Subscription errors do not stop dispatch. */ }
        }
    }
}

public sealed partial class TelegramClient
{
    public UpdateEngine Updates => Raw.Updates;
    public IDisposable On<T>(Func<T, ValueTask> handler, UpdateSubscriptionOptions? options = null) where T : class => Updates.On(handler, options);
    public IDisposable On<T>(Action<T> handler, UpdateSubscriptionOptions? options = null) where T : class => Updates.On(handler, options);
}
