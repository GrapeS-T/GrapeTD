using System.Threading.Channels;
using Channel = System.Threading.Channels.Channel;
using GrapeTD.Api.Schema;
using GrapeTD.Crypto;
using GrapeTD.Updates;

namespace GrapeTD.Client.Calls;

/// <summary>
/// Typed signaling for one-to-one and group Telegram calls.
/// </summary>
/// <remarks>
/// <para>
/// The manager owns update subscriptions, not a second Telegram session: it uses
/// <see cref="RawAccountClient"/> for RPC and <see cref="RawAccountClient.Updates"/> for
/// update-driven state. Application events are exposed through a bounded asynchronous queue;
/// snapshots remain queryable when the queue overflows.
/// </para>
/// <para>
/// The managed client does not include a media engine. Without <see cref="CallManagerOptions.MediaEngine"/> the signaling
/// handshake can still complete for one-to-one calls, but no audio or video is sent or received
/// and group calls cannot be joined because their join payload is produced by the engine.
/// </para>
/// </remarks>
public sealed partial class CallManager : IAsyncDisposable
{
    private readonly RawAccountClient _client;
    private readonly Func<IApiMethod, CancellationToken, ValueTask<object>>? _invokeOverride;
    private readonly CallManagerOptions _options;
    private readonly ICallMediaEngine? _mediaEngine;
    private readonly CallProtocolProfile _protocol;
    private readonly TimeProvider _time;
    private readonly Lock _gate = new();
    private readonly Channel<CallEvent> _events;
    private readonly List<IAsyncDisposable> _subscriptions = [];
    private readonly List<Task> _pumps = [];
    private readonly List<Task> _background = [];
    private readonly CancellationTokenSource _lifetime = new();
    private readonly SemaphoreSlim _dhGate = new(1, 1);
    private readonly Action<UpdateEngineNotice> _noticeHandler;
    private CallDhParameters? _dhParameters;
    private int _dhVersion;
    private bool _disposed;
    private bool _updatesLost;
    private long _eventSequence;

    public CallManager(RawAccountClient client, CallManagerOptions? options = null)
        : this(client, options, null)
    {
    }

    internal CallManager(RawAccountClient client, CallManagerOptions? options,
        Func<IApiMethod, CancellationToken, ValueTask<object>>? invokeOverride)
    {
        ArgumentNullException.ThrowIfNull(client);
        options ??= new CallManagerOptions();
        if (options.EventCapacity is < 1 or > 100_000)
            throw new ArgumentOutOfRangeException(nameof(options), "EventCapacity is outside 1..100000.");
        if (options.UpdateQueueCapacity is < 1 or > 100_000)
            throw new ArgumentOutOfRangeException(nameof(options), "UpdateQueueCapacity is outside 1..100000.");
        if (options.MediaQueueCapacity is < 1 or > 100_000)
            throw new ArgumentOutOfRangeException(nameof(options), "MediaQueueCapacity is outside 1..100000.");
        if (options.MaxRetainedEndedCalls is < 0 or > 100_000)
            throw new ArgumentOutOfRangeException(nameof(options), "MaxRetainedEndedCalls is outside 0..100000.");
        if (options.MaxTrackedGroupCalls is < 1 or > 10_000)
            throw new ArgumentOutOfRangeException(nameof(options), "MaxTrackedGroupCalls is outside 1..10000.");
        if (options.VersionGapWait < TimeSpan.Zero || options.VersionGapWait > TimeSpan.FromMinutes(1))
            throw new ArgumentOutOfRangeException(nameof(options), "VersionGapWait is outside 0..1 minute.");

        _client = client;
        _invokeOverride = invokeOverride;
        _options = options;
        _mediaEngine = options.MediaEngine;
        _time = options.TimeProvider ?? client.CallTimeProvider;
        _protocol = options.Protocol
            ?? (_mediaEngine as ICallProtocolProvider)?.Protocol
            ?? new CallProtocolProfile(_mediaEngine?.SupportedProtocolVersions ?? []);
        _events = Channel.CreateBounded<CallEvent>(new BoundedChannelOptions(options.EventCapacity)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = false,
            SingleWriter = false,
        });

        var subscriptionOptions = new UpdateSubscriptionOptions
        {
            Capacity = options.UpdateQueueCapacity,
            IncludeLive = false,
            IncludeLatencyCritical = true,
            LatencyCriticalCapacity = options.UpdateQueueCapacity,
        };
        Subscribe<UpdatePhoneCall>(subscriptionOptions, update => ApplyPersonalCall(update.PhoneCall));
        Subscribe<UpdatePhoneCallSignalingData>(subscriptionOptions, ApplyPersonalSignaling);
        Subscribe<UpdateGroupCall>(subscriptionOptions, ApplyGroupCall);
        Subscribe<UpdateGroupCallParticipants>(subscriptionOptions, ApplyGroupParticipants);
        Subscribe<UpdateGroupCallChainBlocks>(subscriptionOptions, ApplyGroupChainBlocks);

        _noticeHandler = OnUpdateEngineNotice;
        _client.Updates.Notice += _noticeHandler;
    }

    /// <summary>Real media stack supplied by the application, if any.</summary>
    public ICallMediaEngine? MediaEngine => _mediaEngine;

    /// <summary>Protocol descriptor advertised for one-to-one calls.</summary>
    public CallProtocolProfile Protocol => _protocol;

    /// <summary>True when call updates may have been dropped since the last successful recovery.</summary>
    public bool UpdatesLost
    {
        get
        {
            lock (_gate)
                return _updatesLost;
        }
    }

    /// <summary>Waits for the next bounded application event.</summary>
    public ValueTask<CallEvent> ReadEventAsync(CancellationToken cancellationToken = default) =>
        _events.Reader.ReadAsync(cancellationToken);

    public bool TryReadEvent(out CallEvent? callEvent)
    {
        if (_events.Reader.TryRead(out var value))
        {
            callEvent = value;
            return true;
        }
        callEvent = null;
        return false;
    }

    /// <summary>Returns a snapshot of a tracked one-to-one call, including recently ended calls.</summary>
    public bool TryGetPersonalCall(long callId, out PersonalCallInfo? call)
    {
        lock (_gate)
        {
            if (_personalCalls.TryGetValue(callId, out var entry))
            {
                call = SnapshotPersonal(entry);
                return true;
            }
        }
        call = null;
        return false;
    }

    /// <summary>Returns snapshots of all non-terminal one-to-one calls.</summary>
    public IReadOnlyList<PersonalCallInfo> ActivePersonalCalls
    {
        get
        {
            lock (_gate)
            {
                var result = new List<PersonalCallInfo>(_personalCalls.Count);
                foreach (var entry in _personalCalls.Values)
                    if (!IsTerminal(entry.State))
                        result.Add(SnapshotPersonal(entry));
                return result;
            }
        }
    }

    /// <summary>Returns a snapshot of a tracked group call, including recently ended calls.</summary>
    public bool TryGetGroupCall(long callId, out GroupCallInfo? call)
    {
        lock (_gate)
        {
            if (_groupCalls.TryGetValue(callId, out var entry))
            {
                call = SnapshotGroup(entry);
                return true;
            }
        }
        call = null;
        return false;
    }

    /// <summary>Returns snapshots of all tracked group calls, including passive ones seen in updates.</summary>
    public IReadOnlyList<GroupCallInfo> GroupCalls
    {
        get
        {
            lock (_gate)
            {
                var result = new List<GroupCallInfo>(_groupCalls.Count);
                foreach (var entry in _groupCalls.Values)
                    result.Add(SnapshotGroup(entry));
                return result;
            }
        }
    }

    /// <summary>Reads the current <c>phone.getCallConfig</c> JSON.</summary>
    public ValueTask<DataJSON> GetCallConfigAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        EnsureActive();
        return InvokeReadAsync(new PhoneGetCallConfig(), timeout, cancellationToken);
    }

    private void Subscribe<T>(UpdateSubscriptionOptions options, Action<T> handler) where T : class
    {
        var subscription = _client.Updates.Subscribe<T>(options);
        _subscriptions.Add(subscription);
        _pumps.Add(Task.Run(async () =>
        {
            try
            {
                while (true)
                {
                    var delivered = await subscription.ReadAsync(_lifetime.Token).ConfigureAwait(false);
                    try
                    {
                        handler(delivered.Payload);
                    }
                    catch (Exception error)
                    {
                        ReportWarning(0, $"Call update handling failed: {error.Message}");
                    }
                    if (subscription.LiveEventsLost)
                        OnUpdatesLost("A bounded call update queue overflowed.");
                }
            }
            catch (OperationCanceledException) when (_lifetime.IsCancellationRequested) { }
            catch (ChannelClosedException) { }
            catch (ObjectDisposedException) { }
        }, CancellationToken.None));
    }

    private void OnUpdateEngineNotice(UpdateEngineNotice notice)
    {
        if (Volatile.Read(ref _disposed))
            return;
        switch (notice.Kind)
        {
            case UpdateNoticeKind.LiveEventsLost:
                OnUpdatesLost("The Updates engine reported lost latency-critical events.");
                break;
            case UpdateNoticeKind.GapRecovered:
                OnUpdatesRestored();
                break;
        }
    }

    private void OnUpdatesLost(string reason)
    {
        List<long> joinedGroups;
        lock (_gate)
        {
            if (!_updatesLost)
                _updatesLost = true;
            foreach (var entry in _personalCalls.Values)
                entry.UpdatesLost = true;
            foreach (var entry in _groupCalls.Values)
                entry.UpdatesLost = true;
            joinedGroups = _groupCalls.Values.Where(static entry => entry.Joined).Select(static entry => entry.Id).ToList();
            EmitLocked(new CallUpdatesLost
            {
                Sequence = NextSequence(),
                Timestamp = _time.GetUtcNow(),
                CallId = 0,
                Reason = reason,
            });
        }
        foreach (long id in joinedGroups)
            ScheduleGroupRefresh(id, "Call updates were lost; refetching group call state.");
    }

    private void OnUpdatesRestored()
    {
        lock (_gate)
        {
            _updatesLost = false;
            EmitLocked(new CallUpdatesRestored
            {
                Sequence = NextSequence(),
                Timestamp = _time.GetUtcNow(),
                CallId = 0,
            });
        }
    }

    private async ValueTask<CallDhParameters> GetDhParametersAsync(TimeSpan? timeout, CancellationToken cancellationToken)
    {
        await _dhGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            int version;
            lock (_gate)
                version = _dhVersion;

            var result = await InvokeReadAsync(
                new MessagesGetDhConfig { Version = version, RandomLength = 256 },
                timeout, cancellationToken).ConfigureAwait(false);
            if (result is MessagesDhConfig config)
            {
                CallDhParameters parameters;
                try
                {
                    parameters = new CallDhParameters(config.G, config.P);
                }
                catch (InvalidDataException error)
                {
                    throw new CallProtocolException("messages.getDhConfig returned unusable DH parameters.", error);
                }
                lock (_gate)
                {
                    _dhParameters = parameters;
                    _dhVersion = config.Version;
                }
                return parameters;
            }
            if (result is MessagesDhConfigNotModified)
            {
                lock (_gate)
                {
                    if (_dhParameters is not null)
                        return _dhParameters;
                }
                throw new CallProtocolException(
                    "messages.getDhConfig reported not-modified, but this client has no cached parameters.");
            }
            throw new CallProtocolException(
                $"Unexpected messages.getDhConfig result {result.GetType().Name}.");
        }
        finally
        {
            _dhGate.Release();
        }
    }

    private ValueTask<TResult> InvokeReadAsync<TResult>(IApiMethod<TResult> method, TimeSpan? timeout,
        CancellationToken cancellationToken) =>
        _invokeOverride is null
            ? _client.InvokeFacadeAsync(method, timeout, unknownRetries: 1, cancellationToken)
            : InvokeOverrideAsync(method, cancellationToken);

    private ValueTask<TResult> InvokeMutationAsync<TResult>(IApiMethod<TResult> method, TimeSpan? timeout,
        CancellationToken cancellationToken) =>
        _invokeOverride is null
            ? _client.InvokeFacadeAsync(method, timeout, unknownRetries: 0, cancellationToken)
            : InvokeOverrideAsync(method, cancellationToken);

    private async ValueTask<TResult> InvokeOverrideAsync<TResult>(IApiMethod<TResult> method,
        CancellationToken cancellationToken) =>
        (TResult)await _invokeOverride!(method, cancellationToken).ConfigureAwait(false);

    private void ApplyUpdates(UpdatesBase updates, (long CallId, object Attempt, bool Presentation)? join = null)
    {
        switch (updates)
        {
            case GrapeTD.Api.Schema.Updates batch:
                _client.MergeCallPeers(batch.Users, batch.Chats);
                foreach (var update in batch.UpdatesValue)
                    ApplyUpdate(update, join);
                break;
            case UpdatesCombined combined:
                _client.MergeCallPeers(combined.Users, combined.Chats);
                foreach (var update in combined.Updates)
                    ApplyUpdate(update, join);
                break;
            case UpdateShort single:
                ApplyUpdate(single.Update, join);
                break;
        }
    }

    private void ApplyUpdate(UpdateBase update, (long CallId, object Attempt, bool Presentation)? join)
    {
        try
        {
            switch (update)
            {
                case UpdatePhoneCall call:
                    ApplyPersonalCall(call.PhoneCall);
                    break;
                case UpdatePhoneCallSignalingData signaling:
                    ApplyPersonalSignaling(signaling);
                    break;
                case UpdateGroupCall group:
                    ApplyGroupCall(group);
                    break;
                case UpdateGroupCallParticipants participants:
                    ApplyGroupParticipants(participants);
                    break;
                case UpdateGroupCallConnection connection when join is { } target &&
                    connection.Presentation == target.Presentation:
                    ApplyGroupConnection(connection, target.CallId, target.Attempt);
                    break;
                case UpdateGroupCallChainBlocks blocks:
                    ApplyGroupChainBlocks(blocks);
                    break;
            }
        }
        catch (Exception error)
        {
            ReportWarning(0, $"Applying an RPC call update failed: {error.Message}");
        }
    }

    private void RunBackground(Func<CancellationToken, Task> work)
    {
        CancellationToken token = _lifetime.Token;
        var task = Task.Run(async () =>
        {
            try
            {
                await work(token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { }
            catch (ObjectDisposedException) when (token.IsCancellationRequested) { }
            catch (Exception error)
            {
                ReportWarning(0, $"Call background operation failed: {error.Message}");
            }
        }, CancellationToken.None);
        lock (_gate)
        {
            if (task.IsCompleted)
                return;
            _background.RemoveAll(static item => item.IsCompleted);
            _background.Add(task);
        }
    }

    private void ReportWarning(long callId, string message)
    {
        if (Volatile.Read(ref _disposed))
            return;
        Emit(new CallWarning
        {
            Sequence = NextSequence(),
            Timestamp = _time.GetUtcNow(),
            CallId = callId,
            Message = message,
        });
    }

    private void Emit(CallEvent value) => _events.Writer.TryWrite(value);

    private void EmitLocked(CallEvent value) => _events.Writer.TryWrite(value);

    private long NextSequence() => Interlocked.Increment(ref _eventSequence);

    private static bool IsTerminal(PersonalCallState state) =>
        state is PersonalCallState.Ended or PersonalCallState.Failed;

    private static int CreateRandomId()
    {
        Span<byte> random = stackalloc byte[4];
        int value;
        do
        {
            System.Security.Cryptography.RandomNumberGenerator.Fill(random);
            value = System.Buffers.Binary.BinaryPrimitives.ReadInt32LittleEndian(random);
        } while (value == 0);
        return value;
    }

    private static long PeerUserId(InputUserBase user) => user switch
    {
        InputUser typed => typed.UserId,
        InputUserFromMessage typed => typed.UserId,
        _ => 0,
    };

    private void EnsureActive() => ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed), this);

    public async ValueTask DisposeAsync()
    {
        Task[] pumps;
        Task[] background;
        IAsyncDisposable[] subscriptions;
        List<ICallMediaSession> personalSessions = [];
        List<IGroupCallMediaSession> groupSessions = [];
        lock (_gate)
        {
            if (_disposed)
                return;
            _disposed = true;
            pumps = [.. _pumps];
            background = [.. _background];
            subscriptions = [.. _subscriptions];
            foreach (var entry in _personalCalls.Values)
            {
                if (entry.Media is not null)
                    personalSessions.Add(entry.Media);
                entry.Media = null;
            }
            foreach (var entry in _groupCalls.Values)
            {
                if (entry.Media is not null)
                    groupSessions.Add(entry.Media);
                if (entry.PresentationMedia is not null)
                    groupSessions.Add(entry.PresentationMedia);
                entry.Media = null;
                entry.MediaAttempt = null;
                entry.TransportPumpRunning = false;
                entry.PresentationMedia = null;
            }
        }

        _client.Updates.Notice -= _noticeHandler;
        await _lifetime.CancelAsync().ConfigureAwait(false);
        foreach (var subscription in subscriptions)
        {
            try { await subscription.DisposeAsync().ConfigureAwait(false); }
            catch (Exception) { }
        }
        try { await Task.WhenAll(pumps).ConfigureAwait(false); }
        catch (Exception) { }
        try { await Task.WhenAll(background).ConfigureAwait(false); }
        catch (Exception) { }

        lock (_gate)
        {
            foreach (var entry in _personalCalls.Values)
                entry.DisposeSecrets();
            foreach (var entry in _groupCalls.Values)
            {
                entry.PendingTransport = null;
                entry.PendingPresentationTransport = null;
            }
        }
        foreach (var session in personalSessions)
        {
            try { await session.DisposeAsync().ConfigureAwait(false); }
            catch (Exception) { }
        }
        foreach (var session in groupSessions)
        {
            try { await session.DisposeAsync().ConfigureAwait(false); }
            catch (Exception) { }
        }

        _events.Writer.TryComplete();
        _dhGate.Dispose();
        _lifetime.Dispose();
    }
}
