using GrapeTD.Api.Schema;
using GrapeTD.MtProto;
using GrapeTD.Storage;
using GrapeTD.Updates;

namespace GrapeTD.Client;

public sealed partial class RawAccountClient
{
    private static readonly TimeSpan UpdateIdleTime = TimeSpan.FromMinutes(15);
    private readonly UpdateEngine _updates;
    private readonly Lock _updateStartGate = new();
    private readonly CancellationTokenSource _updateStop = new();
    private Task? _updateStart;
    private Task? _updateIdleMonitor;
    private long _lastUpdate;
    private bool _stoppingUpdates;

    public UpdateEngine Updates => _updates;

    /// <summary>Reports failure to establish or decode the incoming updates stream.</summary>
    public event Action<Exception>? UpdateStreamFailed;

    /// <summary>Login token and sent-code notifications, including before account authorization.</summary>
    public event Action<UpdateBase>? AuthorizationUpdateReceived;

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
        try
        {
            await _updates.StartAsync(_updateStop.Token).ConfigureAwait(false);
            Volatile.Write(ref _lastUpdate, _options.TimeProvider.GetTimestamp());
            _updateIdleMonitor = MonitorUpdateIdleAsync(_updateStop.Token);
        }
        catch (OperationCanceledException) when (_updateStop.IsCancellationRequested) { }
        catch (Exception error)
        {
            ReportUpdateError(error);
            throw;
        }
    }

    private async Task MonitorUpdateIdleAsync(CancellationToken ct)
    {
        var time = _options.TimeProvider;
        try
        {
            while (true)
            {
                long last = Volatile.Read(ref _lastUpdate);
                TimeSpan remaining = UpdateIdleTime - time.GetElapsedTime(last);
                if (remaining > TimeSpan.Zero)
                    await Task.Delay(remaining, time, ct).ConfigureAwait(false);
                else if (Interlocked.CompareExchange(ref _lastUpdate, time.GetTimestamp(), last) == last &&
                    IsAuthorizedOn(HomeDcId))
                    _updates.SignalGap();
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
    }

    private void OnIncoming(int dc, MtIncomingMessage message)
    {
        if (dc != HomeDcId)
            return;
        bool authorized = IsAuthorizedOn(dc);
        try
        {
            var updates = UpdatesBase.Read(message.Body.Span);
            if (authorized)
                Deliver(updates);
            else
                DeliverAuthorizationUpdates(updates);
        }
        catch (InvalidDataException error)
        {
            if (authorized)
                _updates.SignalGap();
            ReportUpdateError(error);
        }
    }

    private void DeliverAuthorizationUpdates(UpdatesBase updates)
    {
        switch (updates)
        {
            case UpdateShort one:
                ObserveControlUpdate(one.Update);
                break;
            case GrapeTD.Api.Schema.Updates batch:
                foreach (var update in batch.UpdatesValue)
                    ObserveControlUpdate(update);
                break;
            case UpdatesCombined batch:
                foreach (var update in batch.Updates)
                    ObserveControlUpdate(update);
                break;
        }
    }

    private void ObserveControlUpdate(UpdateBase update)
    {
        if (update is UpdateDcOptions endpoints)
        {
            _directory.ApplyOptions(endpoints.DcOptions, _options.PreferIpv6);
            return;
        }
        if (update is not (UpdateLoginToken or UpdateSentPhoneCode) || AuthorizationUpdateReceived is not { } handlers)
            return;
        foreach (Action<UpdateBase> handler in handlers.GetInvocationList())
        {
            try { handler(update); }
            catch (Exception error) { ReportUpdateError(error); }
        }
    }

    private void ObserveResult(int dc, MtResult message) =>
        ObserveRpcResult(dc, message.Method, message.Value, message.Late);

    private void ObserveRpcResult(int dc, string method, object? value, bool late)
    {
        ObserveAuthorization(dc, value);
        var updates = ExtractEmbeddedUpdates(value);
        // A non-late result was already observed by the dispatching call; only a late result, whose
        // caller has stopped waiting, needs this path.
        if (updates is null && late)
            ObservePeers(value);
        if (!IsAuthorizedOn(dc))
        {
            if (updates is not null && dc == HomeDcId)
                DeliverAuthorizationUpdates(updates);
            return;
        }
        if (dc == HomeDcId)
            EnsureUpdateRecoveryStarted();
        if (updates is not null)
            Deliver(updates);
        else if (dc == HomeDcId)
            ObserveAffectedGlobalPts(method, value);
    }

    private static UpdatesBase? ExtractEmbeddedUpdates(object? value) => value switch
    {
        UpdatesBase standalone => standalone,
        PaymentsPaymentResult payment => payment.Updates,
        MessagesInvitedUsers invited => invited.Updates,
        MessagesChatInviteJoinResultOk joined => joined.Updates,
        _ => null,
    };

    private void ObserveAffectedGlobalPts(string method, object? value)
    {
        if (value is MessagesAffectedMessages { Pts: > 0, PtsCount: > 0 } affected &&
            method is "messages.readHistory" or "messages.deleteMessages" or "messages.readMessageContents"
                or "messages.readMentions" or "messages.readReactions")
        {
            _updates.AcceptGlobalPts(affected.Pts, affected.PtsCount);
        }
        else if (value is MessagesAffectedHistory { Pts: > 0, PtsCount: > 0 } affectedHistory &&
            method == "messages.deleteHistory")
        {
            _updates.AcceptGlobalPts(affectedHistory.Pts, affectedHistory.PtsCount);
        }
    }

    private void ObserveAffectedPeerPts(object method, object? result)
    {
        if (method is ChannelsDeleteMessages { Channel: InputChannel channel } &&
            result is MessagesAffectedMessages { Pts: > 0, PtsCount: > 0 } chDeleted)
        {
            _updates.AcceptChannelPts(channel.ChannelId, chDeleted.Pts, chDeleted.PtsCount);
        }
        else if (method is MessagesUnpinAllMessages unpin &&
            result is MessagesAffectedHistory { Pts: > 0, PtsCount: > 0 } unpinned)
        {
            if (unpin.Peer is InputPeerChannel ipc)
                _updates.AcceptChannelPts(ipc.ChannelId, unpinned.Pts, unpinned.PtsCount);
            else
                _updates.AcceptGlobalPts(unpinned.Pts, unpinned.PtsCount);
        }
    }

    private void OnSessionGap(int dc, MtSessionGap gap)
    {
        if (dc == HomeDcId && IsAuthorizedOn(dc))
        {
            _updates.SignalGap();
            _updates.SignalPriorityChannelGap();
        }
    }

    private void Deliver(UpdatesBase updates)
    {
        Volatile.Write(ref _lastUpdate, _options.TimeProvider.GetTimestamp());
        ObservePeers(updates);
        if (updates is UpdatesTooLong)
        {
            _updates.SignalGap();
            return;
        }

        var envelope = UpdateProjection.Envelope(updates);
        if (_secretChats is not null && envelope.Updates.Any(static x =>
            x.Payload is UpdateNewEncryptedMessage or UpdateEncryption))
        {
            // GetDifference uses only the last processed qts. Do not move it on socket receipt.
            _updates.SignalGap();
            envelope = new UpdatesEnvelope
            {
                Updates = envelope.Updates.Where(static x => x.Payload is not (UpdateNewEncryptedMessage or UpdateEncryption)).ToArray(),
                SeqStart = envelope.SeqStart, Seq = envelope.Seq, Date = envelope.Date,
            };
        }
        foreach (var update in envelope.Updates)
        {
            if (update.Payload is UpdateBase typed)
                ObserveControlUpdate(typed);
            if (update.Payload is UpdatePtsChanged)
                _updates.SignalGap();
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
        if (_updateIdleMonitor is { } idle)
            await idle.ConfigureAwait(false);
        await _updates.DisposeAsync().ConfigureAwait(false);
        if (_secretChats is { } manager)
            await manager.DisposeAsync().ConfigureAwait(false);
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
