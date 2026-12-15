using System.Threading.Channels;

namespace GrapeTD.Updates;

/// <summary>
/// The account's single update engine. It receives fully decoded typed updates from incoming
/// messages and RPC results, keeps the live sequence state, reconciles gaps through global and
/// per-channel differences, and hands typed payloads to bounded subscriptions.
/// </summary>
/// <remarks>
/// <para>
/// Live state and the consumer-acknowledged checkpoint are different things: only
/// <see cref="Acknowledge(UpdateCursor)"/> moves the checkpoint, and it is clamped to what the
/// engine has actually applied. A gap, a decode failure or a subscription overflow therefore can
/// never advance the persisted checkpoint on its own.
/// </para>
/// <para>
/// Recovery is independent per sequence: the global sequence and each channel progress on their
/// own, so a channel waiting for an <c>InputChannel</c> does not stop the others. While a sequence
/// recovers, newer events of that sequence are buffered with a bound; on overflow the buffer is
/// dropped and the difference is requested again from the current point.
/// </para>
/// <para>
/// The engine itself is schema-free: <see cref="UpdateEvent.Payload"/> is the concrete typed DTO,
/// so subscribers receive the object the decoder produced. All backend calls are delegated to
/// <see cref="IUpdateBackend"/>, which owns typed RPC arguments and <c>InputChannel</c> resolution.
/// </para>
/// </remarks>
public sealed class UpdateEngine : IAsyncDisposable
{
    private readonly object _gate = new();
    private readonly UpdateEngineOptions _options;
    private readonly IUpdateBackend _backend;
    private readonly PeerStore? _peers;
    private readonly Dictionary<long, ChannelState> _channels = new();
    private readonly LinkedList<long> _channelLru = new();
    private readonly List<UpdateSubscription> _subscriptions = [];
    private readonly Dictionary<long, Task> _channelRecovery = new();
    // Pace background difference reads across channels, never interactive or global reads.
    private readonly SemaphoreSlim _channelDifferenceGate = new(1, 1);
    private static readonly TimeSpan ChannelDifferenceInterval = TimeSpan.FromMilliseconds(500);
    private long? _lastChannelDifference;
    private long _priorityChannelId;
    private CancellationTokenSource _priorityChanged = new();
    private ITimer? _priorityPollTimer;
    private long _priorityPollChannelId;
    private Task? _priorityPollTask;
    private CancellationTokenSource? _priorityPollStop;

    /// <summary>
    /// Marks one open channel as latency-critical so its <c>updates.getChannelDifference</c> calls
    /// bypass the background <c>ChannelDifferenceInterval</c> pacing gate, immediately waking any
    /// recovery task for that channel already queued behind background channels, and enables
    /// periodic <c>updates.getChannelDifference</c> polling when configured. Pass <see langword="null"/> to clear.
    /// </summary>
    public void SetPriorityChannel(long? channelId)
    {
        var next = channelId is > 0 ? channelId.Value : 0;
        if (Interlocked.Exchange(ref _priorityChannelId, next) == next)
            return;
        CancellationTokenSource? previousPriorityChanged = null;
        CancellationTokenSource? previousPollStop = null;
        lock (_gate)
        {
            if (_disposed)
                return;
            previousPollStop = _priorityPollStop;
            _priorityPollStop = null;
            StopPriorityPollTimerLocked();
            if (next != 0)
            {
                previousPriorityChanged = _priorityChanged;
                _priorityChanged = new CancellationTokenSource();
                ResetPriorityPollTimerLocked();
            }
        }
        if (previousPollStop is not null)
        {
            try { previousPollStop.Cancel(); }
            catch (ObjectDisposedException) { }
        }
        if (previousPriorityChanged is not null)
        {
            try { previousPriorityChanged.Cancel(); }
            catch (ObjectDisposedException) { }
            finally { previousPriorityChanged.Dispose(); }
        }
    }
    private readonly CancellationTokenSource _dispose = new();
    private readonly List<UpdateEngineNotice> _pendingNotices = [];
    private readonly Queue<UpdatesEnvelope> _globalBuffer = new();
    private readonly Queue<UpdatesEnvelope> _startBuffer = new();
    private readonly List<UpdateEvent> _globalReorderBuffer = [];
    private ITimer? _globalReorderTimer;
    private readonly AutoAckSequence _autoGlobalPts = new() { Scope = UpdateScope.GlobalPts };
    private readonly AutoAckSequence _autoGlobalQts = new() { Scope = UpdateScope.GlobalQts };

    private GlobalCursors _globalEngine;
    private GlobalCursors _globalAck;
    private bool _globalGap;
    private long _globalGapVersion;
    private bool _globalDecodeFailed;
    private bool _applyingDifference;
    private bool _differenceInconsistent;
    private bool _globalBufferOverflow;
    private int _globalBufferedEvents;
    private int _startBufferedEvents;
    private bool _startBufferOverflow;
    private bool _baselineReady;
    private bool _starting;
    private Task? _globalRecovery;
    private bool _started;
    private bool _disposed;
    private bool _hasCheckpoint;
    private bool _flushingNotices;
    private bool _autoAckActive;
    private AutoAckSequence? _differenceGate;

    public UpdateEngine(UpdateEngineOptions? options, IUpdateBackend backend, PeerStore? peers = null)
    {
        _options = options ?? new UpdateEngineOptions();
        _backend = backend ?? throw new ArgumentNullException(nameof(backend));
        _peers = peers;
        ValidateOptions(_options);
    }

    /// <summary>Raised for state transitions that are not themselves update payloads.</summary>
    public event Action<UpdateEngineNotice>? Notice;

    /// <summary>Live, read-only snapshot of the engine.</summary>
    public UpdateEngineState State
    {
        get
        {
            lock (_gate)
                return SnapshotStateLocked();
        }
    }

    /// <summary>
    /// Imports the persisted checkpoint. <c>null</c> means a first login, where the base point
    /// comes from <c>updates.getState</c>. The acknowledged point becomes the engine point, so a
    /// restart never resumes from an unconfirmed cursor.
    /// </summary>
    public void Restore(UpdateCheckpoint? checkpoint)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_started)
                throw new InvalidOperationException("Restore must run before StartAsync.");

            _globalBuffer.Clear();
            _globalBufferedEvents = 0;
            _startBuffer.Clear();
            _startBufferedEvents = 0;
            _startBufferOverflow = false;
            _baselineReady = false;
            _starting = false;
            _globalGap = false;
            _globalDecodeFailed = false;
            _globalBufferOverflow = false;
            ClearGlobalReorderLocked();
            StopPriorityPollTimerLocked();
            foreach (var channel in _channels.Values)
                ClearChannelReorderLocked(channel);
            _channels.Clear();
            _channelLru.Clear();

            if (checkpoint is null)
            {
                _hasCheckpoint = false;
                _globalEngine = GlobalCursors.Empty;
                _globalAck = GlobalCursors.Empty;
                RebaseGlobalAutoAckLocked();
                return;
            }

            if (checkpoint.Version != UpdateCheckpoint.CurrentVersion)
                throw new ArgumentException(
                    $"Unsupported update checkpoint version {checkpoint.Version}.", nameof(checkpoint));
            if (checkpoint.ChannelPts.Count > _options.MaxTrackedChannels)
                throw new ArgumentException("The update checkpoint exceeds the configured channel limit.", nameof(checkpoint));

            _hasCheckpoint = true;
            _globalEngine = checkpoint.Global;
            _globalAck = checkpoint.Global;
            _globalGap = checkpoint.GlobalGap;
            RebaseGlobalAutoAckLocked();
            foreach (var (channelId, pts) in checkpoint.ChannelPts)
            {
                bool inGap = checkpoint.ChannelsInGap.Contains(channelId);
                var channel = new ChannelState(channelId)
                {
                    Pts = pts,
                    AckPts = pts,
                    Gap = inGap,
                    EpisodeOpen = inGap,
                    Broken = checkpoint.BrokenChannels.Contains(channelId),
                    RequiresReset = checkpoint.ChannelsRequiringReset.Contains(channelId),
                };
                channel.AutoAck.Rebase(pts);
                AddChannelLocked(channel);
            }
            if (checkpoint.Peers.Count != 0)
                _peers?.Load(checkpoint.Peers);
        }
    }

    /// <summary>
    /// Establishes the starting point: <c>updates.getState</c> on a first login, otherwise a
    /// difference from the restored checkpoint for every tracked sequence. Returns once the
    /// initial reconciliation settles. Envelopes accepted before the baseline exists are held and
    /// applied in arrival order once it does; a failed start leaves the engine unstarted with its
    /// buffer intact, so the caller may retry.
    /// </summary>
    public async Task StartAsync(CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_started)
                return;
            if (_starting)
                throw new InvalidOperationException("StartAsync is already running.");
            _starting = true;
        }

        try
        {
            if (!_hasCheckpoint)
            {
                // The baseline is the only thing this path needs; a failure leaves the engine
                // unstarted so the caller can retry, and pre-start events stay buffered.
                var state = await _backend.GetStateAsync(cancellationToken).ConfigureAwait(false);
                lock (_gate)
                {
                    _globalEngine = state;
                    _globalAck = state;
                    RebaseGlobalAutoAckLocked();
                }
            }
            else
            {
                Task global;
                lock (_gate)
                {
                    // The global sequence is cheap to reconcile and holds every live private-chat
                    // update, so it always resumes from the saved checkpoint.
                    _globalGap = true;
                    RebaseGlobalAutoAckLocked();
                    foreach (var (channelId, channel) in _channels)
                    {
                        if (channel.RequiresReset)
                            continue;
                        // A broken channel is not decided here: the ordinary resolver behind
                        // IUpdateBackend gets one attempt and only a real resolution failure
                        // marks it broken again. A cold peer table is not proof of unresolvability.
                        var stalled = channel.Broken;
                        channel.Broken = false;
                        channel.AutoAck.Rebase(channel.AckPts);
                        // A healthy channel with a saved point needs no reconciliation of its own: the
                        // next live event either matches that point and is delivered, or jumps past it
                        // and opens the channel's gap right there. Forcing every saved channel into a
                        // gap instead starts one difference per channel at the paced interval, which
                        // for a large dialog list keeps every supergroup silent for minutes after each
                        // start. A channel without a point still has to ask for one, and a channel the
                        // engine had already given up on cannot recover from a live event at all: it
                        // drops them, so it keeps its retry here.
                        channel.Gap = stalled || channel.Pts == 0;
                        channel.EpisodeOpen = channel.Gap;
                        if (channel.Gap)
                            EnsureChannelRecoveryLocked(channelId);
                    }
                    EnsureGlobalRecoveryLocked();
                    global = _globalRecovery!;
                }
                FlushNotices();
                await global.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
        }
        catch
        {
            lock (_gate)
                _starting = false;
            throw;
        }

        bool settle;
        lock (_gate)
        {
            _baselineReady = true;
            _started = true;
            _starting = false;
            // Events that arrived while the baseline was being established are applied now, in
            // arrival order, through the normal gap-checking path.
            ReplayStartBufferLocked();
            EnsureGlobalRecoveryLocked();
            ResetPriorityPollTimerLocked();
            settle = _globalGap || _channelRecovery.Count != 0;
        }
        FlushNotices();
        if (settle)
        {
            await WhenSettledAsync(cancellationToken).ConfigureAwait(false);
            FlushNotices();
        }
    }

    /// <summary>
    /// Accepts one decoded updates envelope from an incoming message or an RPC result. The engine
    /// takes ownership of the payloads even when the caller has already abandoned its RPC await.
    /// </summary>
    public ValueTask AcceptAsync(UpdatesEnvelope envelope)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        lock (_gate)
        {
            if (_disposed)
                return ValueTask.CompletedTask;
            ApplyEnvelopeLocked(envelope);
        }
        FlushNotices();
        return ValueTask.CompletedTask;
    }

    /// <summary>Creates a bounded subscription for all update kinds.</summary>
    public UpdateSubscription Subscribe(UpdateSubscriptionOptions? options = null)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return AddSubscriptionLocked(options, filter: null);
        }
    }

    /// <summary>Creates a bounded subscription that only receives <typeparamref name="T"/> payloads.</summary>
    public TypedUpdateSubscription<T> Subscribe<T>(UpdateSubscriptionOptions? options = null)
        where T : class
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return new TypedUpdateSubscription<T>(AddSubscriptionLocked(options, typeof(T)));
        }
    }

    /// <summary>Registers a synchronous handler; dispose the token to unsubscribe.</summary>
    public IDisposable On<T>(Action<T> handler, UpdateSubscriptionOptions? options = null)
        where T : class
    {
        ArgumentNullException.ThrowIfNull(handler);
        return StartHandler<T>(handler, options);
    }

    /// <summary>Registers an asynchronous handler; dispose the token to unsubscribe.</summary>
    public IDisposable On<T>(Func<T, ValueTask> handler, UpdateSubscriptionOptions? options = null)
        where T : class
    {
        ArgumentNullException.ThrowIfNull(handler);
        return StartHandler<T>(handler, options);
    }

    /// <summary>
    /// Advances the consumer-acknowledged checkpoint for the cursor's sequence. The acknowledged
    /// point is monotonic and never passes the engine state; while that sequence is in a gap or
    /// needs a reset the call is ignored, because delivered events have not filled it.
    /// </summary>
    /// <remarks>
    /// An explicit acknowledgment is the application's own confirmation, so it also re-bases the
    /// automatic point of that sequence: after a failed or dropped handler delivery, acknowledging
    /// here is what resumes automatic advancement.
    /// </remarks>
    public void Acknowledge(UpdateCursor cursor)
    {
        lock (_gate)
        {
            if (_disposed || _subscriptions.Exists(static subscription => subscription.RequiresResync))
                return;
            switch (cursor.Scope)
            {
                case UpdateScope.GlobalPts:
                    if (!_globalGap && cursor.Pts > _globalAck.Pts && cursor.Pts <= _globalEngine.Pts)
                    {
                        _globalAck = _globalAck with { Pts = cursor.Pts };
                        RebaseAfterExplicitAckLocked(_autoGlobalPts, cursor.Pts);
                    }
                    break;
                case UpdateScope.GlobalQts:
                    if (!_globalGap && cursor.Qts > _globalAck.Qts && cursor.Qts <= _globalEngine.Qts)
                    {
                        _globalAck = _globalAck with { Qts = cursor.Qts };
                        RebaseAfterExplicitAckLocked(_autoGlobalQts, cursor.Qts);
                    }
                    break;
                case UpdateScope.GlobalSeq:
                    if (!_globalGap && cursor.Seq > _globalAck.Seq && cursor.Seq <= _globalEngine.Seq)
                        _globalAck = _globalAck with { Seq = cursor.Seq };
                    break;
                case UpdateScope.GlobalDate:
                    if (!_globalGap && cursor.Date > _globalAck.Date && cursor.Date <= _globalEngine.Date)
                        _globalAck = _globalAck with { Date = cursor.Date };
                    break;
                case UpdateScope.ChannelPts:
                    if (_channels.TryGetValue(cursor.ChannelId, out var channel)
                        && !channel.Gap && !channel.RequiresReset && !channel.Broken
                        && cursor.Pts > channel.AckPts && cursor.Pts <= channel.Pts)
                    {
                        channel.AckPts = cursor.Pts;
                        RebaseAfterExplicitAckLocked(channel.AutoAck, cursor.Pts);
                    }
                    break;
                case UpdateScope.None:
                default:
                    break;
            }
        }
    }

    /// <summary>Acknowledges the cursor carried by an event that was delivered to the application.</summary>
    public void Acknowledge(UpdateEvent delivered)
    {
        ArgumentNullException.ThrowIfNull(delivered);
        Acknowledge(delivered.Cursor);
    }

    /// <summary>Acknowledges the cursor carried by a delivered update.</summary>
    public void Acknowledge(DeliveredUpdate delivered)
    {
        ArgumentNullException.ThrowIfNull(delivered);
        Acknowledge(delivered.Cursor);
    }

    /// <summary>Confirms an update after a typed subscription consumer has processed it.</summary>
    public void Acknowledge<T>(DeliveredUpdate<T> delivered) where T : class => Acknowledge(delivered.Cursor);

    /// <summary>
    /// Starts reconciliation after an out-of-band indication that a sequence was missed:
    /// <c>updatesTooLong</c>, a session-level gap after a reconnect, or
    /// <c>updateChannelTooLong</c>. The call returns immediately; the difference runs in the
    /// background, so a global gap does not block channel delivery and a channel gap does not
    /// block other channels or the global sequence.
    /// </summary>
    /// <param name="channelId">
    /// Channel whose <c>pts</c> sequence must be reconciled; <c>null</c> reconciles the global
    /// sequence. An untracked channel is tracked from <c>pts</c> zero; its difference response
    /// decides between a normal catch-up and the two-stage reset.
    /// </param>
    public void SignalGap(long? channelId = null)
    {
        lock (_gate)
        {
            if (_disposed)
                return;
            if (channelId is not { } id)
            {
                ++_globalGapVersion;
                _globalGap = true;
                if (_baselineReady)
                    EnsureGlobalRecoveryLocked();
            }
            else if (GetOrCreateChannelLocked(id) is { } channel)
                StartChannelGapLocked(channel);
        }
        FlushNotices();
    }

    /// <summary>
    /// Starts reconciliation for the currently active priority channel, if one is set and not
    /// broken or awaiting reset. Useful after a link reconnect so missed channel updates are
    /// fetched immediately without waiting for the next push or poll interval.
    /// </summary>
    public void SignalPriorityChannelGap()
    {
        lock (_gate)
        {
            if (_disposed)
                return;
            long id = Volatile.Read(ref _priorityChannelId);
            if (id <= 0)
                return;
            if (_channels.TryGetValue(id, out var existing))
            {
                if (existing.Broken || existing.RequiresReset)
                    return;
                StartChannelGapLocked(existing);
            }
            else if (GetOrCreateChannelLocked(id) is { } channel)
            {
                StartChannelGapLocked(channel);
            }
        }
        FlushNotices();
    }

    /// <summary>Seeds an untracked channel from a dialog's <c>pts</c>.</summary>
    public void SeedChannel(long channelId, int pts)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(pts);
        lock (_gate)
        {
            if (_disposed)
                return;
            if (!_channels.ContainsKey(channelId) && TryMakeChannelRoomLocked(channelId))
            {
                var channel = new ChannelState(channelId) { Pts = pts, AckPts = pts };
                channel.AutoAck.Rebase(pts);
                AddChannelLocked(channel);
            }
        }
        FlushNotices();
    }

    /// <summary>
    /// Advances a channel's cursor to the <c>pts</c> reported by an authoritative latest-history page
    /// (<c>offsetId == 0</c>), draining any buffered live updates and clearing stale gap/reset state
    /// when the page already caught up to the live stream. Never moves <c>pts</c> backwards.
    /// </summary>
    public void RebaseChannel(long channelId, int pts)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(pts);
        if (channelId <= 0 || pts <= 0)
            return;
        lock (_gate)
        {
            if (_disposed)
                return;
            if (!_channels.TryGetValue(channelId, out var channel))
            {
                if (TryMakeChannelRoomLocked(channelId))
                {
                    channel = new ChannelState(channelId) { Pts = pts, AckPts = pts };
                    channel.AutoAck.Rebase(pts);
                    AddChannelLocked(channel);
                }
                return;
            }
            if (channel.Pts >= pts)
                return;
            channel.Pts = pts;
            channel.Broken = false;
            channel.RequiresReset = false;
            channel.BufferOverflow = false;
            ClearChannelReorderLocked(channel);
            if (!channel.AutoAck.Blocked && channel.AutoAck.Pending == 0)
            {
                CoverAutoAckLocked(channel.AutoAck, channel.Pts);
                TryCommitAutoAckLocked(channel.AutoAck);
            }
            bool drained = DrainChannelBufferLocked(channel);
            if (drained)
            {
                channel.Gap = false;
                if (channel.EpisodeOpen)
                {
                    channel.EpisodeOpen = false;
                    AddNoticeLocked(new UpdateEngineNotice(UpdateNoticeKind.GapRecovered, channelId));
                }
                if (channelId == Volatile.Read(ref _priorityChannelId))
                    ResetPriorityPollTimerLocked();
            }
            else
            {
                channel.Gap = true;
                channel.EpisodeOpen = true;
                EnsureChannelRecoveryLocked(channelId);
            }
        }
        FlushNotices();
    }

    /// <summary>
    /// Advances global <c>pts</c> from an RPC result such as <c>messages.affectedMessages</c> or
    /// <c>messages.affectedHistory</c> that does not emit an echo update on the calling session.
    /// </summary>
    public void AcceptGlobalPts(int pts, int ptsCount)
    {
        if (pts <= 0 || ptsCount <= 0)
            return;
        lock (_gate)
        {
            if (_disposed || !_baselineReady || _globalGap)
                return;
            long expected = (long)_globalEngine.Pts + ptsCount;
            if (pts < expected)
                return;
            if (pts > expected)
            {
                StartGlobalGapLocked();
                return;
            }
            _globalEngine = _globalEngine with { Pts = pts };
            DrainGlobalReorderLocked();
            if (!_autoGlobalPts.Blocked && _autoGlobalPts.Pending == 0)
                CoverAutoAckLocked(_autoGlobalPts, _globalEngine.Pts);
            CommitGlobalAutoAckLocked();
        }
        FlushNotices();
    }

    /// <summary>
    /// Advances a channel's <c>pts</c> from an RPC result such as <c>channels.deleteMessages</c>
    /// that does not emit an echo update on the calling session.
    /// </summary>
    public void AcceptChannelPts(long channelId, int pts, int ptsCount)
    {
        if (channelId <= 0 || pts <= 0 || ptsCount <= 0)
            return;
        lock (_gate)
        {
            if (_disposed || !_baselineReady)
                return;
            if (!_channels.TryGetValue(channelId, out var channel) || channel.Gap || channel.RequiresReset || channel.Broken)
                return;
            long expected = (long)channel.Pts + ptsCount;
            if (pts < expected)
                return;
            if (pts > expected)
            {
                StartChannelGapLocked(channel);
                return;
            }
            channel.Pts = pts;
            DrainChannelReorderLocked(channel);
            if (channelId == Volatile.Read(ref _priorityChannelId))
                ResetPriorityPollTimerLocked();
            if (!channel.AutoAck.Blocked && channel.AutoAck.Pending == 0)
            {
                CoverAutoAckLocked(channel.AutoAck, channel.Pts);
                TryCommitAutoAckLocked(channel.AutoAck);
            }
        }
        FlushNotices();
    }

    /// <summary>Explicitly adopts a server state as the new global base point.</summary>
    public void SeedGlobal(GlobalCursors cursors)
    {
        lock (_gate)
        {
            if (_disposed)
                return;
            _globalEngine = cursors;
            _globalAck = cursors;
            _globalGap = false;
            _globalDecodeFailed = false;
            RebaseGlobalAutoAckLocked();
            _globalBuffer.Clear();
            _globalBufferedEvents = 0;
            _globalBufferOverflow = false;
            ClearGlobalReorderLocked();
            _baselineReady = true;
            ReplayStartBufferLocked();
        }
    }

    /// <summary>
    /// Explicitly accepts a fresh global base after <c>DifferenceDecodeFailed</c>. The missed
    /// interval is treated as lost, not delivered; channel points are left untouched.
    /// </summary>
    public async Task ResyncFromServerStateAsync(CancellationToken cancellationToken = default)
    {
        if (!_options.AllowGlobalResetAfterDecodeFailure)
            throw new InvalidOperationException("Resetting a global update checkpoint is disabled.");
        var state = await _backend.GetStateAsync(cancellationToken).ConfigureAwait(false);
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            _globalEngine = state;
            _globalAck = state;
            _globalGap = false;
            _globalDecodeFailed = false;
            RebaseGlobalAutoAckLocked();
            _globalBuffer.Clear();
            _globalBufferedEvents = 0;
            _globalBufferOverflow = false;
            ClearGlobalReorderLocked();
            _baselineReady = true;
            ReplayStartBufferLocked();
        }
    }

    /// <summary>Resume a failed difference from the existing confirmed checkpoint without skipping the gap.</summary>
    public async Task RetryGlobalDifferenceAsync(CancellationToken cancellationToken = default)
    {
        Task? recovery;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_globalDecodeFailed)
            {
                _globalEngine = _globalAck;
                _globalDecodeFailed = false;
                _globalGap = true;
                EnsureGlobalRecoveryLocked();
            }
            recovery = _globalRecovery;
        }
        if (recovery is not null)
            await recovery.WaitAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Retries a channel that needs an external <c>InputChannel</c> or whose difference could not
    /// be applied. Other channels are unaffected; returns when this channel's attempt settles.
    /// </summary>
    public async Task RetryChannelAsync(long channelId, CancellationToken cancellationToken = default)
    {
        Task? recovery;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_channels.TryGetValue(channelId, out var channel))
                return;
            channel.Broken = false;
            channel.RequiresReset = false;
            channel.Buffer.Clear();
            channel.BufferOverflow = false;
            channel.Gap = true;
            channel.EpisodeOpen = true;
            EnsureChannelRecoveryLocked(channelId);
            _channelRecovery.TryGetValue(channelId, out recovery);
        }
        if (recovery is not null)
            await AwaitQuietlyAsync(recovery, cancellationToken).ConfigureAwait(false);
        FlushNotices();
    }

    /// <summary>Builds the consumer-acknowledged checkpoint for the account snapshot.</summary>
    public UpdateCheckpoint CaptureCheckpoint()
    {
        lock (_gate)
        {
            var channelPts = new Dictionary<long, int>(_channels.Count);
            var broken = new HashSet<long>();
            var requiringReset = new HashSet<long>();
            var inGap = new HashSet<long>();
            foreach (var (channelId, channel) in _channels)
            {
                channelPts[channelId] = channel.AckPts;
                if (channel.Broken)
                    broken.Add(channelId);
                if (channel.RequiresReset)
                    requiringReset.Add(channelId);
                if (channel.Gap)
                    inGap.Add(channelId);
            }
            return new UpdateCheckpoint
            {
                Global = _globalAck,
                ChannelPts = channelPts,
                BrokenChannels = broken,
                ChannelsRequiringReset = requiringReset,
                ChannelsInGap = inGap,
                GlobalGap = _globalGap,
                Peers = _peers?.Snapshot(_options.CheckpointPeerLimit) ?? [],
            };
        }
    }

    /// <summary>Waits until no recovery loop is in flight.</summary>
    public async Task WhenSettledAsync(CancellationToken cancellationToken = default)
    {
        while (true)
        {
            Task[] pending;
            lock (_gate)
                pending = PendingRecoveryLocked();
            if (pending.Length == 0)
                return;
            await AwaitQuietlyAsync(Task.WhenAll(pending), cancellationToken).ConfigureAwait(false);
        }
    }

    public async ValueTask DisposeAsync()
    {
        Task[] pending;
        UpdateSubscription[] subscriptions;
        CancellationTokenSource? priorityPollStop;
        lock (_gate)
        {
            if (_disposed)
                return;
            _disposed = true;
            pending = PendingRecoveryLocked();
            subscriptions = [.. _subscriptions];
            _subscriptions.Clear();
            priorityPollStop = _priorityPollStop;
            _priorityPollStop = null;
            StopPriorityPollTimerLocked();
            ClearGlobalReorderLocked();
            foreach (var channel in _channels.Values)
                ClearChannelReorderLocked(channel);
            _channels.Clear();
            _channelLru.Clear();
            _globalBuffer.Clear();
            _globalBufferedEvents = 0;
            _startBuffer.Clear();
            _startBufferedEvents = 0;
            _pendingNotices.Clear();
        }
        await _dispose.CancelAsync().ConfigureAwait(false);
        if (priorityPollStop is not null)
        {
            try { priorityPollStop.Cancel(); }
            catch (ObjectDisposedException) { }
        }
        try { _priorityChanged.Cancel(); }
        catch (ObjectDisposedException) { }
        try
        {
            // A backend that ignores cancellation must not hang shutdown; recovery state stays in
            // the engine and the process decides whether to abort.
            await Task.WhenAll(pending).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // Cancellation, timeout and recovery faults are all expected during shutdown.
        }
        foreach (var subscription in subscriptions)
            await subscription.DisposeAsync().ConfigureAwait(false);
        _priorityChanged.Dispose();
        _dispose.Dispose();
    }

    // ----------------------------------------------------------------- live state

    private void ApplyEnvelopeLocked(UpdatesEnvelope envelope)
    {
        // Entities are stored before any cursor may advance.
        if (envelope.Users.Count != 0)
            _peers?.PutRange(envelope.Users);
        if (envelope.Chats.Count != 0)
            _peers?.PutRange(envelope.Chats);

        if (!_baselineReady)
        {
            // No base point yet: cursors cannot be compared, so the envelope waits for the
            // baseline instead of being dropped or starting a difference from zero.
            BufferStartLocked(envelope);
            return;
        }

        var updates = OrderEnvelopeUpdates(envelope.Updates);

        if (envelope.Seq > 0)
        {
            if (envelope.Seq <= _globalEngine.Seq)
                return;
            int first = envelope.SeqStart != 0 ? envelope.SeqStart : envelope.Seq;
            if (_globalGap || first > (long)_globalEngine.Seq + 1)
            {
                // updatesCombined may span several sequence numbers; the container is atomic, so
                // it waits for the difference as a whole.
                StartGlobalGapLocked();
                BufferGlobalEventsLocked(updates, envelope.SeqStart, envelope.Seq, envelope.Date);
                return;
            }
        }

        if (!_globalGap && envelope.Date > _globalEngine.Date)
            _globalEngine = _globalEngine with { Date = envelope.Date };

        foreach (var update in updates)
            ApplyEventLocked(update);

        if (envelope.Seq > 0 && envelope.Seq > _globalEngine.Seq && !_globalGap)
            _globalEngine = _globalEngine with { Seq = envelope.Seq };
    }

    private void ApplyEventLocked(UpdateEvent update)
    {
        if (update.ChannelGap is long channelId && GetOrCreateChannelLocked(channelId) is { } altered)
            StartChannelGapLocked(altered);
        var cursor = update.Cursor;
        switch (cursor.Scope)
        {
            case UpdateScope.GlobalPts:
                ApplyGlobalPtsLocked(update, cursor.Pts, cursor.PtsCount);
                break;
            case UpdateScope.GlobalQts:
                ApplyGlobalQtsLocked(update, cursor.Qts, cursor.QtsCount);
                break;
            case UpdateScope.GlobalSeq:
                ApplyGlobalSeqLocked(update, cursor.Seq);
                break;
            case UpdateScope.GlobalDate:
                if (cursor.Date > _globalEngine.Date)
                    _globalEngine = _globalEngine with { Date = cursor.Date };
                DeliverLocked(update);
                break;
            case UpdateScope.ChannelPts:
                ApplyChannelEventLocked(update, cursor);
                break;
            default:
                DeliverLocked(update);
                break;
        }
    }

    private void ApplyGlobalPtsLocked(UpdateEvent update, int pts, int count)
    {
        if (_globalGap && !_applyingDifference)
        {
            BufferGlobalLocked(update);
            return;
        }
        long expected = (long)_globalEngine.Pts + count;
        if (pts < expected)
            return;
        if (pts > expected)
        {
            if (!_applyingDifference)
            {
                if (_options.ReorderGracePeriod > TimeSpan.Zero
                    && pts - expected <= _options.ReorderMaxPtsDelta
                    && _globalReorderBuffer.Count < _options.GlobalLiveBufferCapacity)
                {
                    InsertSortedByPts(_globalReorderBuffer, update);
                    _globalReorderTimer ??= _options.TimeProvider.CreateTimer(
                        OnGlobalReorderTimeout, null, _options.ReorderGracePeriod, Timeout.InfiniteTimeSpan);
                    return;
                }
                StartGlobalGapLocked();
                BufferGlobalLocked(update);
                return;
            }
            // Inside a difference the interval is already authoritative. `new_messages` consume
            // global pts but arrive without a cursor, so the first `other_updates` entry always
            // jumps past `pts + count`; rejecting that jump left every difference unusable and the
            // gap open forever. Adopt the point the server just named.
        }
        _globalEngine = _globalEngine with { Pts = pts };
        DeliverLocked(update);
        if (!_applyingDifference)
            DrainGlobalReorderLocked();
    }

    private void ApplyGlobalQtsLocked(UpdateEvent update, int qts, int count)
    {
        if (_globalGap && !_applyingDifference)
        {
            BufferGlobalLocked(update);
            return;
        }
        long expected = (long)_globalEngine.Qts + count;
        if (qts < expected)
            return;
        if (qts > expected)
        {
            if (!_applyingDifference)
            {
                StartGlobalGapLocked();
                BufferGlobalLocked(update);
                return;
            }
            // Same authority as pts: the difference state already covers this interval.
        }
        _globalEngine = _globalEngine with { Qts = qts };
        DeliverLocked(update);
    }

    private void ApplyGlobalSeqLocked(UpdateEvent update, int seq)
    {
        if (_globalGap && !_applyingDifference)
        {
            BufferGlobalLocked(update);
            return;
        }
        if (seq <= _globalEngine.Seq)
            return;
        if (seq != _globalEngine.Seq + 1)
        {
            if (_applyingDifference)
            {
                _differenceInconsistent = true;
                return;
            }
            StartGlobalGapLocked();
            BufferGlobalLocked(update);
            return;
        }
        _globalEngine = _globalEngine with { Seq = seq };
        DeliverLocked(update);
    }

    private void ApplyChannelEventLocked(UpdateEvent update, UpdateCursor cursor)
    {
        if (GetOrCreateChannelLocked(cursor.ChannelId) is not { } channel)
            return;
        if ((channel.Gap || channel.RequiresReset) && !_applyingDifference)
        {
            BufferChannelLocked(channel, update);
            return;
        }
        long expected = (long)channel.Pts + cursor.PtsCount;
        if (cursor.Pts < expected)
            return;
        if (cursor.Pts > expected)
        {
            if (!_applyingDifference
                && _options.ReorderGracePeriod > TimeSpan.Zero
                && cursor.Pts - expected <= _options.ReorderMaxPtsDelta
                && channel.ReorderBuffer.Count < _options.ChannelLiveBufferCapacity)
            {
                InsertSortedByPts(channel.ReorderBuffer, update);
                channel.ReorderTimer ??= _options.TimeProvider.CreateTimer(
                    OnChannelReorderTimeout, channel.ChannelId, _options.ReorderGracePeriod, Timeout.InfiniteTimeSpan);
                return;
            }
            // A channel sequence is independent of the global one: opening its own gap is the
            // correct reaction even inside a global difference, whose interval says nothing about
            // this channel's pts.
            StartChannelGapLocked(channel);
            BufferChannelLocked(channel, update);
            return;
        }
        channel.Pts = cursor.Pts;
        DeliverLocked(update);
        if (!_applyingDifference)
        {
            DrainChannelReorderLocked(channel);
            if (channel.ChannelId == Volatile.Read(ref _priorityChannelId))
                ResetPriorityPollTimerLocked();
        }
    }

    private void DeliverLocked(UpdateEvent update)
    {
        if (_subscriptions.Count == 0)
            return;

        // Automatic confirmation covers only sequences the engine can follow from explicit
        // cursors. An envelope seq/date is a container property, not a consumer event, so it never
        // participates here; it keeps the explicit Acknowledge contract.
        AutoAckSequence? sequence = null;
        bool tracked = false;
        if (_autoAckActive)
        {
            switch (update.Cursor.Scope)
            {
                case UpdateScope.GlobalPts:
                case UpdateScope.ChannelPts:
                case UpdateScope.GlobalQts:
                    sequence = SequenceForLocked(update.Cursor);
                    tracked = sequence is not null;
                    break;
                default:
                    if (_applyingDifference)
                    {
                        // A cursor-less payload inside a difference (new_messages, a managed
                        // encrypted message) is covered by the difference's own point, but it must
                        // gate that point: its handlers have not settled yet.
                        sequence = _differenceGate;
                    }
                    break;
            }
        }

        AutoAckTicket? ticket = null;
        if (sequence is not null)
        {
            if (!tracked)
            {
                ticket = new AutoAckTicket(sequence, UpdateCursor.None);
            }
            else
            {
                long value = CursorValue(update.Cursor);
                long count = CursorCount(update.Cursor);
                if (value <= sequence.Covered)
                {
                    // Already covered by an authoritative point or an earlier event.
                    sequence = null;
                }
                else if (value - count == sequence.Covered
                    || (ReferenceEquals(sequence, _differenceGate) && _applyingDifference))
                {
                    // Live events must be contiguous. Inside a difference the envelope's own
                    // order is authoritative and its final point covers the cursor-less payloads
                    // in between, so the gate sequence accepts them in order.
                    sequence.Covered = value;
                    ticket = new AutoAckTicket(sequence, update.Cursor);
                }
                else
                {
                    // A hole: something between the covered point and this event was never
                    // delivered, so no automatic path may confirm it.
                    sequence.Blocked = true;
                    sequence = null;
                }
            }
        }

        var delivered = new DeliveredUpdate
        {
            Payload = update.Payload,
            Cursor = update.Cursor,
            Category = update.Category,
            CoalesceKey = update.CoalesceKey,
            Ticket = ticket,
        };
        bool matchedHandler = false;
        bool manualAccepted = false;
        foreach (var subscription in _subscriptions)
        {
            bool trackedHere = ticket is not null && subscription.AutoAck
                && subscription.Matches(update.Payload);
            if (trackedHere)
            {
                ++ticket!.Remaining;
                matchedHandler = true;
            }

            var outcome = subscription.Publish(delivered);
            switch (outcome)
            {
                case PublishOutcome.NormalOverflow:
                    AddNoticeLocked(new UpdateEngineNotice(UpdateNoticeKind.ResyncRequired));
                    break;
                case PublishOutcome.LiveLost:
                    AddNoticeLocked(new UpdateEngineNotice(UpdateNoticeKind.LiveEventsLost));
                    break;
            }

            if (outcome is not (PublishOutcome.Accepted or PublishOutcome.Coalesced))
            {
                if (trackedHere)
                {
                    // The handler never received it (overflow, closed or excluded by its options):
                    // that is not processing, so the sequence stops advancing.
                    --ticket!.Remaining;
                    sequence!.Blocked = true;
                }
                continue;
            }

            if (sequence is not null && !subscription.AutoAck)
            {
                // A manual subscription owns this event and the engine cannot know when it is
                // processed; only the application's explicit acknowledgment may pass it.
                manualAccepted = true;
            }
        }

        if (sequence is null)
            return;
        if (ticket!.Remaining > 0)
        {
            // Every handler that took the ticket settles it exactly once, so the pending count
            // must be registered before any early return.
            ++sequence.Pending;
        }
        if (manualAccepted || !matchedHandler)
        {
            // No automatic handler claims this event, or a manual consumer owns it: filtering it
            // out is not processing it, so the automatic point stops here.
            sequence.Blocked = true;
        }
    }

    private AutoAckSequence? SequenceForLocked(UpdateCursor cursor) => cursor.Scope switch
    {
        UpdateScope.GlobalPts => _autoGlobalPts,
        UpdateScope.GlobalQts => _autoGlobalQts,
        UpdateScope.ChannelPts => _channels.TryGetValue(cursor.ChannelId, out var channel) ? channel.AutoAck : null,
        _ => null,
    };

    private static long CursorValue(UpdateCursor cursor) => cursor.Scope switch
    {
        UpdateScope.GlobalPts => cursor.Pts,
        UpdateScope.ChannelPts => cursor.Pts,
        UpdateScope.GlobalQts => cursor.Qts,
        _ => 0,
    };

    private static long CursorCount(UpdateCursor cursor) => cursor.Scope switch
    {
        UpdateScope.GlobalPts => cursor.PtsCount,
        UpdateScope.ChannelPts => cursor.PtsCount,
        UpdateScope.GlobalQts => cursor.QtsCount,
        _ => 0,
    };

    private void BufferGlobalLocked(UpdateEvent update) => BufferGlobalEventsLocked([update]);

    private void BufferGlobalEventsLocked(IReadOnlyList<UpdateEvent> updates, int seqStart = 0, int seq = 0, int date = 0)
    {
        // Channel and unscoped updates do not belong to the global sequence, so they keep flowing
        // while the global difference runs: one broken sequence never blocks the others.
        List<UpdateEvent>? pending = null;
        foreach (var update in updates)
        {
            if (update.Cursor.Scope == UpdateScope.ChannelPts || (seq == 0 && update.Cursor.Scope == UpdateScope.None))
                ApplyEventLocked(update);
            else
                (pending ??= []).Add(update);
        }

        _globalGap = true;
        if (pending is null && seq == 0)
        {
            EnsureGlobalRecoveryLocked();
            return;
        }
        int cost = Math.Max(1, pending?.Count ?? 0);
        if (_globalBufferedEvents + cost > _options.GlobalLiveBufferCapacity)
        {
            // The bounded buffer is full: drop it and let the difference start over from the
            // engine point. Nothing is acknowledged by this.
            _globalBuffer.Clear();
            _globalBufferedEvents = 0;
            _globalBufferOverflow = true;
            EnsureGlobalRecoveryLocked();
            return;
        }
        _globalBuffer.Enqueue(new UpdatesEnvelope { Updates = pending ?? [], SeqStart = seqStart, Seq = seq, Date = date });
        _globalBufferedEvents += cost;
        EnsureGlobalRecoveryLocked();
    }

    private void BufferStartLocked(UpdatesEnvelope envelope)
    {
        int cost = Math.Max(1, envelope.Updates.Count);
        if (_startBufferedEvents + cost > _options.GlobalLiveBufferCapacity)
        {
            _startBuffer.Clear();
            _startBufferedEvents = 0;
            _startBufferOverflow = true;
            return;
        }
        _startBuffer.Enqueue(envelope);
        _startBufferedEvents += cost;
    }

    private void ReplayStartBufferLocked()
    {
        bool overflow = _startBufferOverflow;
        _startBufferOverflow = false;
        _startBufferedEvents = 0;
        if (overflow)
        {
            // Pre-baseline events were dropped; only a difference can restore them.
            _startBuffer.Clear();
            StartGlobalGapLocked();
            return;
        }
        while (_startBuffer.Count != 0)
            ApplyEnvelopeLocked(_startBuffer.Dequeue());
    }

    private void StartGlobalGapLocked()
    {
        _globalGap = true;
        EscalateGlobalReorderLocked();
        EnsureGlobalRecoveryLocked();
    }

    private void StartChannelGapLocked(ChannelState channel)
    {
        channel.Gap = true;
        channel.EpisodeOpen = true;
        if (channel.ChannelId == Volatile.Read(ref _priorityChannelId))
            StopPriorityPollTimerLocked();
        EscalateChannelReorderLocked(channel);
        EnsureChannelRecoveryLocked(channel.ChannelId);
    }

    private static bool ComesBefore(UpdateCursor a, UpdateCursor b)
    {
        if (a.Pts != b.Pts)
            return a.Pts < b.Pts;
        // Updates that advance pts (pts_count > 0) must be applied before state-carrying
        // updates at the same pts (pts_count == 0, e.g. UpdateReadChannelInbox).
        return a.PtsCount > 0 && b.PtsCount == 0;
    }

    private static IReadOnlyList<UpdateEvent> OrderEnvelopeUpdates(IReadOnlyList<UpdateEvent> updates)
    {
        if (updates.Count <= 1)
            return updates;

        bool needsSort = false;
        bool hasGlobal = false;
        UpdateCursor lastGlobal = default;
        long firstChannelId = 0;
        UpdateCursor lastFirstChannel = default;
        Dictionary<long, UpdateCursor>? otherChannels = null;

        for (int i = 0; i < updates.Count; i++)
        {
            var cursor = updates[i].Cursor;
            if (cursor.Scope == UpdateScope.GlobalPts)
            {
                if (hasGlobal && ComesBefore(cursor, lastGlobal))
                {
                    needsSort = true;
                    break;
                }
                hasGlobal = true;
                lastGlobal = cursor;
            }
            else if (cursor.Scope == UpdateScope.ChannelPts)
            {
                long channelId = cursor.ChannelId;
                if (firstChannelId == 0 || firstChannelId == channelId)
                {
                    if (firstChannelId == channelId && ComesBefore(cursor, lastFirstChannel))
                    {
                        needsSort = true;
                        break;
                    }
                    firstChannelId = channelId;
                    lastFirstChannel = cursor;
                }
                else
                {
                    otherChannels ??= new Dictionary<long, UpdateCursor>();
                    if (otherChannels.TryGetValue(channelId, out var prev) && ComesBefore(cursor, prev))
                    {
                        needsSort = true;
                        break;
                    }
                    otherChannels[channelId] = cursor;
                }
            }
        }

        if (!needsSort)
            return updates;

        var ordered = new UpdateEvent[updates.Count];
        for (int i = 0; i < updates.Count; i++)
            ordered[i] = updates[i];

        // Stable insertion sort within the slots of each GlobalPts / per-channel ChannelPts sequence,
        // preserving the relative positions of cursor-less updates and unrelated sequences.
        for (int i = 1; i < ordered.Length; i++)
        {
            var current = ordered[i];
            var scope = current.Cursor.Scope;
            if (scope is not (UpdateScope.GlobalPts or UpdateScope.ChannelPts))
                continue;
            int target = i;
            for (int prev = i - 1; prev >= 0; prev--)
            {
                var candidate = ordered[prev];
                if (candidate.Cursor.Scope == scope
                    && (scope == UpdateScope.GlobalPts || candidate.Cursor.ChannelId == current.Cursor.ChannelId))
                {
                    if (ComesBefore(current.Cursor, candidate.Cursor))
                    {
                        ordered[target] = candidate;
                        target = prev;
                    }
                    else
                    {
                        break;
                    }
                }
            }
            ordered[target] = current;
        }
        return ordered;
    }

    private static void InsertSortedByPts(List<UpdateEvent> buffer, UpdateEvent update)
    {
        int index = buffer.Count;
        while (index > 0 && ComesBefore(update.Cursor, buffer[index - 1].Cursor))
            index--;
        buffer.Insert(index, update);
    }

    private void DrainGlobalReorderLocked()
    {
        while (_globalReorderBuffer.Count > 0)
        {
            var next = _globalReorderBuffer[0];
            long nextExpected = (long)_globalEngine.Pts + next.Cursor.PtsCount;
            if (next.Cursor.Pts < nextExpected)
            {
                _globalReorderBuffer.RemoveAt(0);
                continue;
            }
            if (next.Cursor.Pts == nextExpected)
            {
                _globalReorderBuffer.RemoveAt(0);
                _globalEngine = _globalEngine with { Pts = next.Cursor.Pts };
                DeliverLocked(next);
                continue;
            }
            break;
        }
        if (_globalReorderBuffer.Count == 0 && _globalReorderTimer is not null)
        {
            _globalReorderTimer.Dispose();
            _globalReorderTimer = null;
        }
    }

    private void ClearGlobalReorderLocked()
    {
        _globalReorderBuffer.Clear();
        if (_globalReorderTimer is not null)
        {
            _globalReorderTimer.Dispose();
            _globalReorderTimer = null;
        }
    }

    private void EscalateGlobalReorderLocked()
    {
        if (_globalReorderTimer is not null)
        {
            _globalReorderTimer.Dispose();
            _globalReorderTimer = null;
        }
        if (_globalReorderBuffer.Count == 0)
            return;
        var held = _globalReorderBuffer.ToArray();
        _globalReorderBuffer.Clear();
        BufferGlobalEventsLocked(held);
    }

    private void OnGlobalReorderTimeout(object? _)
    {
        lock (_gate)
        {
            if (_disposed)
                return;
            if (_globalReorderBuffer.Count == 0)
            {
                ClearGlobalReorderLocked();
                return;
            }
            StartGlobalGapLocked();
        }
        FlushNotices();
    }

    private void DrainChannelReorderLocked(ChannelState channel)
    {
        bool delivered = false;
        while (channel.ReorderBuffer.Count > 0)
        {
            var next = channel.ReorderBuffer[0];
            long nextExpected = (long)channel.Pts + next.Cursor.PtsCount;
            if (next.Cursor.Pts < nextExpected)
            {
                channel.ReorderBuffer.RemoveAt(0);
                continue;
            }
            if (next.Cursor.Pts == nextExpected)
            {
                channel.ReorderBuffer.RemoveAt(0);
                channel.Pts = next.Cursor.Pts;
                DeliverLocked(next);
                delivered = true;
                continue;
            }
            break;
        }
        if (channel.ReorderBuffer.Count == 0 && channel.ReorderTimer is not null)
        {
            channel.ReorderTimer.Dispose();
            channel.ReorderTimer = null;
        }
        if (delivered && channel.ChannelId == Volatile.Read(ref _priorityChannelId))
            ResetPriorityPollTimerLocked();
    }

    private static void ClearChannelReorderLocked(ChannelState channel)
    {
        channel.ReorderBuffer.Clear();
        if (channel.ReorderTimer is not null)
        {
            channel.ReorderTimer.Dispose();
            channel.ReorderTimer = null;
        }
    }

    private void EscalateChannelReorderLocked(ChannelState channel)
    {
        if (channel.ReorderTimer is not null)
        {
            channel.ReorderTimer.Dispose();
            channel.ReorderTimer = null;
        }
        if (channel.ReorderBuffer.Count == 0)
            return;
        var held = channel.ReorderBuffer.ToArray();
        channel.ReorderBuffer.Clear();
        foreach (var ev in held)
            BufferChannelLocked(channel, ev);
    }

    private void OnChannelReorderTimeout(object? state)
    {
        long channelId = (long)state!;
        lock (_gate)
        {
            if (_disposed || !_channels.TryGetValue(channelId, out var channel))
                return;
            if (channel.ReorderBuffer.Count == 0)
            {
                ClearChannelReorderLocked(channel);
                return;
            }
            StartChannelGapLocked(channel);
        }
        FlushNotices();
    }

    private void BufferChannelLocked(ChannelState channel, UpdateEvent update)
    {
        if (channel.Broken || channel.RequiresReset)
            return;
        if (channel.Buffer.Count >= _options.ChannelLiveBufferCapacity)
        {
            channel.Buffer.Clear();
            channel.BufferOverflow = true;
            channel.Gap = true;
            channel.EpisodeOpen = true;
            EnsureChannelRecoveryLocked(channel.ChannelId);
            return;
        }
        channel.Buffer.Enqueue(update);
        if (!channel.Gap)
            channel.Gap = true;
        EnsureChannelRecoveryLocked(channel.ChannelId);
    }

    private ChannelState? GetOrCreateChannelLocked(long channelId)
    {
        if (_channels.TryGetValue(channelId, out var channel))
        {
            TouchChannelLocked(channel);
            return channel;
        }
        if (!TryMakeChannelRoomLocked(channelId))
            return null;
        channel = new ChannelState(channelId);
        AddChannelLocked(channel);
        return channel;
    }

    private void AddChannelLocked(ChannelState channel)
    {
        _channels[channel.ChannelId] = channel;
        channel.LruNode = _channelLru.AddLast(channel.ChannelId);
    }

    private void TouchChannelLocked(ChannelState channel)
    {
        if (channel.LruNode is null)
            return;
        _channelLru.Remove(channel.LruNode);
        _channelLru.AddLast(channel.LruNode);
    }

    private bool TryMakeChannelRoomLocked(long channelId)
    {
        if (_channels.Count < _options.MaxTrackedChannels)
            return true;
        var candidate = _channelLru.First;
        while (candidate is not null)
        {
            var state = _channels[candidate.Value];
            if (state.Pts == state.AckPts && !state.Gap && !state.Broken && !state.RequiresReset
                && state.ReorderBuffer.Count == 0 && candidate.Value != Volatile.Read(ref _priorityChannelId))
            {
                _channels.Remove(candidate.Value);
                _channelLru.Remove(candidate);
                return true;
            }
            candidate = candidate.Next;
        }

        AddNoticeLocked(new UpdateEngineNotice(UpdateNoticeKind.ChannelTrackingLimit, channelId));
        return false;
    }

    // ----------------------------------------------------------------- recovery

    private void EnsureGlobalRecoveryLocked()
    {
        if (_disposed || _globalRecovery is not null || !_globalGap || _globalDecodeFailed)
            return;
        _globalRecovery = Task.Run(() => RunGlobalRecoveryAsync(_dispose.Token));
    }

    private void EnsureChannelRecoveryLocked(long channelId)
    {
        if (_disposed || _channelRecovery.ContainsKey(channelId))
            return;
        if (!_channels.TryGetValue(channelId, out var channel)
            || !channel.Gap || channel.Broken || channel.RequiresReset)
            return;
        _channelRecovery[channelId] = Task.Run(() => RunChannelRecoveryAsync(channelId, _dispose.Token));
    }

    private async Task RunGlobalRecoveryAsync(CancellationToken cancellationToken)
    {
        Type? reportedFailure = null;
        try
        {
            while (true)
            {
                GlobalCursors from;
                long gapVersion;
                lock (_gate)
                {
                    if (_disposed || !_globalGap || _globalDecodeFailed)
                        return;
                    from = _globalEngine;
                    gapVersion = _globalGapVersion;
                }

                GlobalDifferenceResult result;
                try
                {
                    result = await _backend
                        .GetDifferenceAsync(from, _options.DifferenceSliceLimit, cancellationToken)
                        .ConfigureAwait(false);
                }
                catch (UpdateDifferenceDecodeException)
                {
                    lock (_gate)
                    {
                        _globalDecodeFailed = true;
                        AddNoticeLocked(new UpdateEngineNotice(UpdateNoticeKind.DifferenceDecodeFailed));
                    }
                    FlushNotices();
                    return;
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    return;
                }
                catch (Exception error) when (!cancellationToken.IsCancellationRequested)
                {
                    // A difference that keeps failing never advances the engine point, and every
                    // live global event stays buffered behind the gap. Name each distinct failure
                    // instead of retrying it invisibly; a repeat is already visible as the open gap.
                    if (reportedFailure != error.GetType())
                    {
                        reportedFailure = error.GetType();
                        lock (_gate) AddNoticeLocked(new UpdateEngineNotice(UpdateNoticeKind.RecoveryFailed, Payload: error));
                        FlushNotices();
                    }
                    if (!await DelayRetryAsync(cancellationToken).ConfigureAwait(false))
                        return;
                    continue;
                }

                GlobalStep step;
                lock (_gate)
                {
                    step = ApplyGlobalDifferenceLocked(result, gapVersion != _globalGapVersion);
                    if (step == GlobalStep.Continue)
                        AddNoticeLocked(new UpdateEngineNotice(UpdateNoticeKind.RecoveryStep,
                            Payload: new RecoveryStep(result.Kind.ToString(), from.Pts, _globalEngine.Pts,
                                result.NextCursors?.Pts, _globalBufferedEvents, _differenceInconsistent,
                                _globalBufferOverflow)));
                }
                reportedFailure = null;

                if (step == GlobalStep.NeedServerState)
                {
                    GlobalCursors state;
                    try
                    {
                        state = await _backend.GetStateAsync(cancellationToken).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                        return;
                    }
                    catch (Exception) when (!cancellationToken.IsCancellationRequested)
                    {
                        if (!await DelayRetryAsync(cancellationToken).ConfigureAwait(false))
                            return;
                        continue;
                    }

                    bool resolved;
                    lock (_gate)
                        resolved = AdoptGlobalStateLocked(state);
                    FlushNotices();
                    if (resolved)
                        return;
                    continue;
                }

                FlushNotices();
                if (step is GlobalStep.Resolved or GlobalStep.Failed)
                    return;

                // A difference that neither resolved the gap nor moved the engine point would spin;
                // retry at the configured pace instead.
                bool stalled;
                lock (_gate)
                    stalled = _globalGap && _globalEngine == from;
                if (stalled && !await DelayRetryAsync(cancellationToken).ConfigureAwait(false))
                    return;
            }
        }
        finally
        {
            lock (_gate)
            {
                _globalRecovery = null;
                if (!_disposed && _globalGap && !_globalDecodeFailed)
                    EnsureGlobalRecoveryLocked();
            }
        }
    }

    private GlobalStep ApplyGlobalDifferenceLocked(GlobalDifferenceResult result, bool gapSignaledDuringRequest)
    {
        if (_globalBufferOverflow)
        {
            // The live buffer overflowed mid-recovery; ask again from the current engine point.
            _globalBufferOverflow = false;
            return GlobalStep.Continue;
        }

        switch (result.Kind)
        {
            case GlobalDifferenceKind.Slice:
                if (result.Envelope is not null && !ApplyDifferenceEnvelopeLocked(result.Envelope))
                    return GlobalStep.Continue;
                if (result.NextCursors is { } next)
                    AdvanceGlobalToLocked(next);
                return GlobalStep.Continue;

            case GlobalDifferenceKind.Final:
            case GlobalDifferenceKind.Empty:
                if (result.Envelope is not null && !ApplyDifferenceEnvelopeLocked(result.Envelope))
                    return GlobalStep.Continue;
                if (result.NextCursors is { } finalCursors)
                    AdvanceGlobalToLocked(finalCursors);
                return !gapSignaledDuringRequest && DrainGlobalBufferLocked() ? GlobalStep.Resolved : GlobalStep.Continue;

            case GlobalDifferenceKind.TooLong:
                if (!_options.AllowGlobalResetOnTooLong)
                {
                    _globalDecodeFailed = true;
                    AddNoticeLocked(new UpdateEngineNotice(UpdateNoticeKind.DifferenceDecodeFailed));
                    return GlobalStep.Failed;
                }
                return GlobalStep.NeedServerState;

            default:
                return GlobalStep.Failed;
        }
    }

    private bool AdoptGlobalStateLocked(GlobalCursors state)
    {
        // A global too-long interval is lost, not delivered: the available state becomes the base
        // for both live and acknowledged cursors. Channel points are untouched.
        _globalEngine = state;
        _globalAck = state;
        RebaseGlobalAutoAckLocked();
        _globalBufferOverflow = false;
        _globalBufferedEvents = 0;
        AddNoticeLocked(new UpdateEngineNotice(UpdateNoticeKind.GlobalResetApplied));
        return DrainGlobalBufferLocked();
    }

    private bool ApplyDifferenceEnvelopeLocked(UpdatesEnvelope envelope)
    {
        if (envelope.Users.Count != 0)
            _peers?.PutRange(envelope.Users);
        if (envelope.Chats.Count != 0)
            _peers?.PutRange(envelope.Chats);

        // Difference data is the authoritative sequence: it must be applied in place, not queued
        // behind the live gap it is closing. A break inside it means this attempt is unusable.
        _applyingDifference = true;
        _differenceInconsistent = false;
        _differenceGate = _autoGlobalPts;
        try
        {
            foreach (var update in envelope.Updates)
            {
                ApplyEventLocked(update);
                if (_differenceInconsistent)
                    break;
            }
        }
        finally
        {
            _applyingDifference = false;
            _differenceGate = null;
        }

        if (!_differenceInconsistent && envelope.Date > _globalEngine.Date)
            _globalEngine = _globalEngine with { Date = envelope.Date };
        return !_differenceInconsistent;
    }

    private void AdvanceGlobalToLocked(GlobalCursors cursors)
    {
        _globalEngine = new GlobalCursors(
            Math.Max(_globalEngine.Pts, cursors.Pts),
            Math.Max(_globalEngine.Qts, cursors.Qts),
            Math.Max(_globalEngine.Seq, cursors.Seq),
            Math.Max(_globalEngine.Date, cursors.Date));
        // The difference point is authoritative coverage: every event up to it was either
        // delivered above or does not exist. It may only be covered when no cursor-less payload
        // in the same envelope is still unclaimed or unsettled, because this point would cover it.
        if (!_autoGlobalPts.Blocked && _autoGlobalPts.Pending == 0)
            CoverAutoAckLocked(_autoGlobalPts, _globalEngine.Pts);
    }

    private bool DrainGlobalBufferLocked()
    {
        _globalGap = false;
        while (_globalBuffer.Count != 0)
        {
            var buffered = _globalBuffer.Dequeue();
            _globalBufferedEvents -= Math.Max(1, buffered.Updates.Count);
            ApplyEnvelopeLocked(buffered);
            if (_globalGap)
                return false; // the sequence broke again; recovery restarts from the engine point
        }
        _globalBufferedEvents = 0;
        CommitGlobalAutoAckLocked();
        TryCommitAutoAckLocked(_autoGlobalQts);
        AddNoticeLocked(new UpdateEngineNotice(UpdateNoticeKind.GapRecovered));
        return true;
    }

    private async ValueTask<ChannelDifferenceResult> ReadChannelDifferenceAsync(long channelId, int pts,
        CancellationToken token)
    {
        while (channelId != Volatile.Read(ref _priorityChannelId))
        {
            CancellationToken priorityToken;
            lock (_gate)
            {
                if (_disposed)
                    throw new OperationCanceledException(token);
                priorityToken = _priorityChanged.Token;
            }
            using var wait = CancellationTokenSource.CreateLinkedTokenSource(token, priorityToken);
            bool acquired = false;
            try
            {
                await _channelDifferenceGate.WaitAsync(wait.Token).ConfigureAwait(false);
                acquired = true;
                var clock = _options.TimeProvider;
                if (_lastChannelDifference is { } last)
                {
                    var delay = ChannelDifferenceInterval - clock.GetElapsedTime(last);
                    if (delay > TimeSpan.Zero)
                        await Task.Delay(delay, clock, wait.Token).ConfigureAwait(false);
                }
                _lastChannelDifference = clock.GetTimestamp();
                break;
            }
            catch (OperationCanceledException) when (!token.IsCancellationRequested && priorityToken.IsCancellationRequested)
            {
                // Priority channel changed: re-check immediately so a newly promoted channel skips
                // the background pacing queue instead of waiting behind other channels.
            }
            finally
            {
                if (acquired)
                    _channelDifferenceGate.Release();
            }
        }

        return await _backend.GetChannelDifferenceAsync(channelId, pts, _options.DifferenceSliceLimit, token)
            .ConfigureAwait(false);
    }

    private async Task RunChannelRecoveryAsync(long channelId, CancellationToken cancellationToken)
    {
        try
        {
            while (true)
            {
                int from;
                lock (_gate)
                {
                    if (_disposed)
                        return;
                    if (!_channels.TryGetValue(channelId, out var channel)
                        || !channel.Gap || channel.Broken || channel.RequiresReset)
                        return;
                    from = channel.Pts;
                }

                ChannelDifferenceResult result;
                try
                {
                    result = await ReadChannelDifferenceAsync(channelId, from, cancellationToken)
                        .ConfigureAwait(false);
                }
                catch (PeerResolutionRequiredException)
                {
                    MarkChannelBrokenLocked(channelId);
                    FlushNotices();
                    return;
                }
                catch (ChannelResetRequiredException)
                {
                    MarkChannelResetRequiredLocked(channelId);
                    FlushNotices();
                    return;
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    return;
                }
                catch (Exception) when (!cancellationToken.IsCancellationRequested)
                {
                    if (!await DelayRetryAsync(cancellationToken).ConfigureAwait(false))
                        return;
                    continue;
                }

                if (result.Kind == ChannelDifferenceKind.TooLong)
                {
                    if (result.TimeoutMs > 0)
                    {
                        lock (_gate)
                        {
                            if (_channels.TryGetValue(channelId, out var ch))
                                ch.PollTimeoutMs = result.TimeoutMs;
                        }
                    }
                    if (!await ResetChannelFromHistoryAsync(channelId, result, cancellationToken)
                        .ConfigureAwait(false))
                        return;
                    FlushNotices();
                    continue;
                }

                bool resolved = false;
                bool unusable = false;
                bool stalled = false;
                lock (_gate)
                {
                    if (!_channels.TryGetValue(channelId, out var channel) || !channel.Gap)
                        return;
                    if (result.TimeoutMs > 0)
                        channel.PollTimeoutMs = result.TimeoutMs;
                    if (channel.BufferOverflow)
                    {
                        channel.BufferOverflow = false;
                    }
                    else
                    {
                        if (result.Envelope is not null
                            && !ApplyChannelDifferenceEnvelopeLocked(channelId, result.Envelope))
                        {
                            // An unusable slice: ask again from the point the engine really reached.
                            unusable = true;
                        }
                        else
                        {
                            if (result.NewPts > channel.Pts)
                            {
                                channel.Pts = result.NewPts;
                                // The response's pts is authoritative coverage for this channel,
                                // but never across cursor-less payloads whose handlers are pending
                                // or unclaimed.
                                if (!channel.AutoAck.Blocked && channel.AutoAck.Pending == 0)
                                    CoverAutoAckLocked(channel.AutoAck, channel.Pts);
                            }
                            bool drained = !result.Final || DrainChannelBufferLocked(channel);
                            if (result.Final && drained)
                            {
                                channel.Gap = false;
                                TryCommitAutoAckLocked(channel.AutoAck);
                                if (channel.EpisodeOpen)
                                {
                                    channel.EpisodeOpen = false;
                                    AddNoticeLocked(new UpdateEngineNotice(UpdateNoticeKind.GapRecovered, channelId));
                                }
                                if (channelId == Volatile.Read(ref _priorityChannelId))
                                    ResetPriorityPollTimerLocked();
                                resolved = true;
                            }
                            else
                            {
                                // No progress and not final: retry at the configured pace.
                                stalled = channel.Pts == from;
                            }
                        }
                    }
                }
                FlushNotices();
                if (resolved)
                    return;
                if ((unusable || stalled) && !await DelayRetryAsync(cancellationToken).ConfigureAwait(false))
                    return;
            }
        }
        finally
        {
            lock (_gate)
            {
                _channelRecovery.Remove(channelId);
                if (!_disposed && _channels.TryGetValue(channelId, out var channel)
                    && channel.Gap && !channel.Broken && !channel.RequiresReset)
                    EnsureChannelRecoveryLocked(channelId);
            }
        }
    }

    /// <summary>
    /// Two-stage channel reset: take the dialog point before loading history, replace the window,
    /// then catch up from the taken point — never from a point moved forward by the load time.
    /// </summary>
    private async Task<bool> ResetChannelFromHistoryAsync(long channelId, ChannelDifferenceResult result,
        CancellationToken cancellationToken)
    {
        if (_options.ApplyChannelHistoryWindowAsync is not { } apply)
        {
            // Nobody can install the replacement window, so the local window was not replaced and
            // the channel did not recover. Claiming success here would also move the checkpoint
            // past history the application never received.
            MarkChannelResetRequiredLocked(channelId);
            FlushNotices();
            return false;
        }

        if (!_options.AllowChannelResetOnTooLong)
        {
            MarkChannelResetRequiredLocked(channelId);
            FlushNotices();
            return false;
        }

        int? dialogPts = result.DialogPts;
        if (dialogPts is null)
        {
            try
            {
                dialogPts = await _backend.GetChannelDialogPtsAsync(channelId, cancellationToken).ConfigureAwait(false);
            }
            catch (PeerResolutionRequiredException)
            {
                MarkChannelBrokenLocked(channelId);
                FlushNotices();
                return false;
            }
            catch (ChannelResetRequiredException)
            {
                MarkChannelResetRequiredLocked(channelId);
                FlushNotices();
                return false;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return false;
            }
            catch (Exception) when (!cancellationToken.IsCancellationRequested)
            {
                return await DelayRetryAsync(cancellationToken).ConfigureAwait(false);
            }
        }

        if (dialogPts is null)
        {
            MarkChannelResetRequiredLocked(channelId);
            FlushNotices();
            return false;
        }

        ChannelHistoryWindow window;
        try
        {
            window = await _backend.GetChannelHistoryAsync(channelId, _options.ChannelHistoryLimit, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (PeerResolutionRequiredException)
        {
            MarkChannelBrokenLocked(channelId);
            FlushNotices();
            return false;
        }
        catch (ChannelResetRequiredException)
        {
            MarkChannelResetRequiredLocked(channelId);
            FlushNotices();
            return false;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return false;
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            return await DelayRetryAsync(cancellationToken).ConfigureAwait(false);
        }

        var replacement = new ChannelHistoryWindow
        {
            ChannelId = channelId,
            Pts = dialogPts.Value,
            Messages = window.Messages,
            Users = window.Users,
            Chats = window.Chats,
        };
        try { await apply(replacement, cancellationToken).ConfigureAwait(false); }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { return false; }
        catch (Exception)
        {
            MarkChannelResetRequiredLocked(channelId);
            FlushNotices();
            return false;
        }

        lock (_gate)
        {
            if (!_channels.TryGetValue(channelId, out var channel))
                return false;
            if (window.Users.Count != 0)
                _peers?.PutRange(window.Users);
            if (window.Chats.Count != 0)
                _peers?.PutRange(window.Chats);

            // The history window replaces the local window; its messages are not new updates.
            channel.Pts = dialogPts.Value;
            CoverAutoAckLocked(channel.AutoAck, channel.Pts);
            channel.Buffer.Clear();
            channel.BufferOverflow = false;
            AddNoticeLocked(new UpdateEngineNotice(UpdateNoticeKind.HistoryWindowReplaced, channelId, replacement));
        }
        return true;
    }

    private bool ApplyChannelDifferenceEnvelopeLocked(long channelId, UpdatesEnvelope envelope)
    {
        _applyingDifference = true;
        _differenceInconsistent = false;
        _differenceGate = _channels.TryGetValue(channelId, out var gated) ? gated.AutoAck : null;
        try
        {
            foreach (var update in envelope.Updates)
            {
                var cursor = update.Cursor;
                if (cursor.Scope == UpdateScope.ChannelPts && cursor.ChannelId != channelId)
                {
                    ApplyEventLocked(update);
                    continue;
                }
                // The difference order is authoritative; duplicates are filtered by pts/pts_count,
                // not by message id, because one entry can be edited several times at successive pts.
                if (cursor.Scope == UpdateScope.ChannelPts && cursor.PtsCount > 0
                    && _channels.TryGetValue(channelId, out var channel) && cursor.Pts <= channel.Pts)
                    continue;
                ApplyEventLocked(update);
                if (_differenceInconsistent)
                    break;
            }
        }
        finally
        {
            _applyingDifference = false;
            _differenceGate = null;
        }
        return !_differenceInconsistent;
    }

    private bool DrainChannelBufferLocked(ChannelState channel)
    {
        channel.Gap = false;
        while (channel.Buffer.Count != 0)
        {
            var update = channel.Buffer.Dequeue();
            ApplyEventLocked(update);
            if (channel.Gap)
                return false;
        }
        return true;
    }

    private void MarkChannelBrokenLocked(long channelId)
    {
        if (!_channels.TryGetValue(channelId, out var channel))
            return;
        channel.Broken = true;
        channel.Buffer.Clear();
        if (channelId == Volatile.Read(ref _priorityChannelId))
            StopPriorityPollTimerLocked();
        AddNoticeLocked(new UpdateEngineNotice(UpdateNoticeKind.PeerResolutionRequired, channelId));
    }

    private void MarkChannelResetRequiredLocked(long channelId)
    {
        if (!_channels.TryGetValue(channelId, out var channel))
            return;
        channel.RequiresReset = true;
        channel.Buffer.Clear();
        if (channelId == Volatile.Read(ref _priorityChannelId))
            StopPriorityPollTimerLocked();
        AddNoticeLocked(new UpdateEngineNotice(UpdateNoticeKind.ChannelResetRequired, channelId));
    }

    private TimeSpan GetPriorityPollIntervalLocked(long channelId)
    {
        int timeoutMs = _channels.TryGetValue(channelId, out var channel) ? channel.PollTimeoutMs : 0;
        TimeSpan interval = timeoutMs > 0
            ? TimeSpan.FromMilliseconds(timeoutMs)
            : _options.PriorityChannelPollDefaultInterval;
        if (interval < _options.PriorityChannelPollMinInterval)
            interval = _options.PriorityChannelPollMinInterval;
        if (interval > _options.PriorityChannelPollMaxInterval)
            interval = _options.PriorityChannelPollMaxInterval;
        return interval;
    }

    private void ResetPriorityPollTimerLocked()
    {
        if (_disposed || !_started || !_options.EnablePriorityChannelPolling)
        {
            StopPriorityPollTimerLocked();
            return;
        }
        long channelId = Volatile.Read(ref _priorityChannelId);
        if (channelId <= 0)
        {
            StopPriorityPollTimerLocked();
            return;
        }
        if (_channels.TryGetValue(channelId, out var channel)
            && (channel.Gap || channel.Broken || channel.RequiresReset))
        {
            StopPriorityPollTimerLocked();
            return;
        }
        if (_priorityPollTask is not null)
            return;

        var dueTime = GetPriorityPollIntervalLocked(channelId);
        if (_priorityPollTimer is not null && _priorityPollChannelId == channelId)
        {
            _priorityPollTimer.Change(dueTime, Timeout.InfiniteTimeSpan);
            return;
        }
        StopPriorityPollTimerLocked();
        _priorityPollChannelId = channelId;
        _priorityPollTimer = _options.TimeProvider.CreateTimer(
            OnPriorityPollTimeout, channelId, dueTime, Timeout.InfiniteTimeSpan);
    }

    private void StopPriorityPollTimerLocked()
    {
        if (_priorityPollTimer is not null)
        {
            _priorityPollTimer.Dispose();
            _priorityPollTimer = null;
        }
        _priorityPollChannelId = 0;
    }

    private void OnPriorityPollTimeout(object? state)
    {
        long channelId = (long)state!;
        lock (_gate)
        {
            if (_disposed || !_started || !_options.EnablePriorityChannelPolling)
                return;
            if (Volatile.Read(ref _priorityChannelId) != channelId || _priorityPollChannelId != channelId)
                return;
            if (_priorityPollTask is not null)
                return;
            if (_channels.TryGetValue(channelId, out var channel))
            {
                if (channel.Gap || channel.Broken || channel.RequiresReset)
                    return;
            }
            else if (GetOrCreateChannelLocked(channelId) is null)
            {
                return;
            }
            var pollStop = CancellationTokenSource.CreateLinkedTokenSource(_dispose.Token);
            _priorityPollStop = pollStop;
            _priorityPollTask = Task.Run(() => RunPriorityChannelPollAsync(channelId, pollStop));
        }
    }

    private async Task RunPriorityChannelPollAsync(long channelId, CancellationTokenSource pollStop)
    {
        var cancellationToken = pollStop.Token;
        try
        {
            while (true)
            {
                int from;
                lock (_gate)
                {
                    if (_disposed || cancellationToken.IsCancellationRequested)
                        return;
                    if (Volatile.Read(ref _priorityChannelId) != channelId)
                        return;
                    if (!_channels.TryGetValue(channelId, out var channel)
                        || channel.Gap || channel.Broken || channel.RequiresReset)
                        return;
                    from = channel.Pts;
                }

                ChannelDifferenceResult result;
                try
                {
                    // Priority channel polling bypasses the background _channelDifferenceGate directly.
                    result = await _backend.GetChannelDifferenceAsync(
                        channelId, from, _options.DifferenceSliceLimit, cancellationToken).ConfigureAwait(false);
                }
                catch (PeerResolutionRequiredException)
                {
                    lock (_gate)
                        MarkChannelBrokenLocked(channelId);
                    FlushNotices();
                    return;
                }
                catch (ChannelResetRequiredException)
                {
                    lock (_gate)
                        MarkChannelResetRequiredLocked(channelId);
                    FlushNotices();
                    return;
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    return;
                }
                catch (Exception) when (!cancellationToken.IsCancellationRequested)
                {
                    return;
                }

                if (result.Kind == ChannelDifferenceKind.TooLong)
                {
                    if (result.TimeoutMs > 0)
                    {
                        lock (_gate)
                        {
                            if (_channels.TryGetValue(channelId, out var ch))
                                ch.PollTimeoutMs = result.TimeoutMs;
                        }
                    }
                    if (!await ResetChannelFromHistoryAsync(channelId, result, cancellationToken).ConfigureAwait(false))
                        return;
                    FlushNotices();
                    lock (_gate)
                    {
                        if (_channels.TryGetValue(channelId, out var ch) && !ch.Broken && !ch.RequiresReset)
                            StartChannelGapLocked(ch);
                    }
                    FlushNotices();
                    return;
                }

                bool more = false;
                lock (_gate)
                {
                    if (_disposed || !_channels.TryGetValue(channelId, out var channel))
                        return;
                    if (result.TimeoutMs > 0)
                        channel.PollTimeoutMs = result.TimeoutMs;
                    if (channel.Gap || channel.Broken || channel.RequiresReset)
                        return;
                    if (result.Kind != ChannelDifferenceKind.Empty && result.Envelope is not null)
                    {
                        if (!ApplyChannelDifferenceEnvelopeLocked(channelId, result.Envelope))
                            return;
                    }
                    if (result.NewPts > channel.Pts)
                    {
                        channel.Pts = result.NewPts;
                        if (!channel.AutoAck.Blocked && channel.AutoAck.Pending == 0)
                            CoverAutoAckLocked(channel.AutoAck, channel.Pts);
                    }
                    TryCommitAutoAckLocked(channel.AutoAck);
                    DrainChannelReorderLocked(channel);
                    more = !result.Final && channel.Pts > from;
                }
                FlushNotices();
                if (!more)
                    return;
            }
        }
        finally
        {
            lock (_gate)
            {
                if (ReferenceEquals(_priorityPollStop, pollStop))
                    _priorityPollStop = null;
                _priorityPollTask = null;
                if (!_disposed && _started && Volatile.Read(ref _priorityChannelId) == channelId)
                    ResetPriorityPollTimerLocked();
            }
            pollStop.Dispose();
        }
    }

    // ----------------------------------------------------------------- helpers

    private UpdateSubscription AddSubscriptionLocked(UpdateSubscriptionOptions? options, Type? filter,
        bool autoAck = false)
    {
        options ??= new UpdateSubscriptionOptions { Capacity = _options.DefaultSubscriptionCapacity };
        var subscription = new UpdateSubscription(options, filter, autoAck, OnSubscriptionRemoved, DropAutoAck);
        _subscriptions.Add(subscription);
        return subscription;
    }

    private void OnSubscriptionRemoved(UpdateSubscription subscription)
    {
        lock (_gate)
            _subscriptions.Remove(subscription);
    }

    private void RebaseGlobalAutoAckLocked()
    {
        _autoGlobalPts.Rebase(_globalAck.Pts);
        _autoGlobalQts.Rebase(_globalAck.Qts);
    }

    private static void RebaseAfterExplicitAckLocked(AutoAckSequence sequence, long acknowledged)
    {
        // An explicit acknowledgment is the application's own confirmation. It re-bases the
        // automatic point only when it moves forward or when a failed delivery had blocked it;
        // otherwise outstanding handler deliveries stay in flight and settle on their own.
        if (sequence.Blocked || acknowledged >= sequence.Covered)
            sequence.Rebase(acknowledged);
    }

    /// <summary>Records an authoritative point reached without any event to process.</summary>
    private void CoverAutoAckLocked(AutoAckSequence sequence, long value)
    {
        if (value > sequence.Covered)
            sequence.Covered = value;
        TryCommitAutoAckLocked(sequence);
    }

    private void CompleteAutoAck(AutoAckTicket? ticket, Exception? failure)
    {
        if (ticket is null)
            return;
        lock (_gate)
        {
            var sequence = ticket.Sequence;
            if (ticket.Generation != sequence.Generation)
                return;
            if (failure is not null)
                sequence.Blocked = true;
            else if (CursorValue(ticket.Cursor) > sequence.Covered)
                sequence.Covered = CursorValue(ticket.Cursor);
            if (--ticket.Remaining > 0)
                return;
            if (sequence.Pending > 0)
                --sequence.Pending;
            if (failure is null)
                TryCommitAutoAckLocked(sequence);
        }
    }

    private void DropAutoAck(AutoAckTicket ticket)
    {
        lock (_gate)
        {
            var sequence = ticket.Sequence;
            if (ticket.Generation != sequence.Generation)
                return;
            sequence.Blocked = true;
            if (--ticket.Remaining > 0)
                return;
            if (sequence.Pending > 0)
                --sequence.Pending;
        }
    }

    /// <summary>
    /// Commits the automatic point of one sequence once every delivered event settled and nothing
    /// was dropped. It applies the same gates as <see cref="Acknowledge"/> and never passes the
    /// engine point, so a gap, a reset or a resync never becomes a confirmed checkpoint.
    /// </summary>
    private void TryCommitAutoAckLocked(AutoAckSequence sequence)
    {
        if (_disposed || !_autoAckActive || sequence.Blocked || sequence.Pending != 0)
            return;
        if (_subscriptions.Exists(static subscription => subscription.RequiresResync))
            return;
        switch (sequence.Scope)
        {
            case UpdateScope.GlobalPts:
                if (_globalGap || _globalDecodeFailed)
                    return;
                int pts = (int)Math.Min(sequence.Covered, _globalEngine.Pts);
                if (pts > _globalAck.Pts)
                    _globalAck = _globalAck with { Pts = pts };
                break;
            case UpdateScope.GlobalQts:
                if (_globalGap || _globalDecodeFailed)
                    return;
                int qts = (int)Math.Min(sequence.Covered, _globalEngine.Qts);
                if (qts > _globalAck.Qts)
                    _globalAck = _globalAck with { Qts = qts };
                break;
            case UpdateScope.ChannelPts:
                if (!_channels.TryGetValue(sequence.ChannelId, out var channel))
                    return;
                if (channel.Gap || channel.RequiresReset || channel.Broken)
                    return;
                int channelPts = (int)Math.Min(sequence.Covered, channel.Pts);
                if (channelPts > channel.AckPts)
                    channel.AckPts = channelPts;
                break;
            default:
                break;
        }
    }

    private void CommitGlobalAutoAckLocked() => TryCommitAutoAckLocked(_autoGlobalPts);

    private IDisposable StartHandler<T>(object handler, UpdateSubscriptionOptions? options)
        where T : class
    {
        UpdateSubscription subscription;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_autoAckActive)
            {
                // Automatic acknowledgment starts only now: points reached before any handler
                // existed were not processed by the application, so they are not inherited.
                _autoAckActive = true;
                RebaseGlobalAutoAckLocked();
                foreach (var channel in _channels.Values)
                    channel.AutoAck.Rebase(channel.AckPts);
            }
            subscription = AddSubscriptionLocked(options, typeof(T), autoAck: true);
        }
        var stop = new CancellationTokenSource();
        var pump = Task.Run(async () =>
        {
            try
            {
                while (true)
                {
                    var delivered = await subscription.ReadAsync(stop.Token).ConfigureAwait(false);
                    Exception? failure = null;
                    try
                    {
                        if (handler is Action<T> action)
                            action((T)delivered.Payload);
                        else
                            await ((Func<T, ValueTask>)handler)((T)delivered.Payload).ConfigureAwait(false);
                    }
                    catch (Exception error)
                    {
                        // The default typed handler neither swallows the error nor confirms the
                        // event: the sequence stops advancing until an explicit acknowledgment.
                        failure = error;
                    }
                    CompleteAutoAck(delivered.Ticket, failure);
                    if (failure is not null)
                        ReportHandlerFailure(failure);
                }
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
            catch (ChannelClosedException) { }
            catch (ObjectDisposedException) { }
        });
        return new HandlerToken(stop, subscription, pump);
    }

    private void ReportHandlerFailure(Exception error)
    {
        lock (_gate)
        {
            if (_disposed)
                return;
            AddNoticeLocked(new UpdateEngineNotice(UpdateNoticeKind.HandlerFailed, Payload: error));
        }
        FlushNotices();
    }

    private async Task<bool> DelayRetryAsync(CancellationToken cancellationToken)
    {
        try
        {
            await Task.Delay(_options.RetryDelay, _options.TimeProvider, cancellationToken).ConfigureAwait(false);
            return !cancellationToken.IsCancellationRequested;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return false;
        }
    }

    private static async Task AwaitQuietlyAsync(Task task, CancellationToken cancellationToken)
    {
        try
        {
            await task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
        catch (Exception)
        {
            // Recovery loops record their own state; a completed task never rethrows to callers.
        }
    }

    private Task[] PendingRecoveryLocked()
    {
        var pending = new List<Task>(_channelRecovery.Count + 2);
        if (_globalRecovery is not null)
            pending.Add(_globalRecovery);
        foreach (var task in _channelRecovery.Values)
            pending.Add(task);
        if (_priorityPollTask is not null)
            pending.Add(_priorityPollTask);
        return [.. pending];
    }

    private UpdateEngineState SnapshotStateLocked()
    {
        var channelPts = new Dictionary<long, int>(_channels.Count);
        var broken = new HashSet<long>();
        var requiringReset = new HashSet<long>();
        var inGap = new HashSet<long>();
        bool resync = false;
        foreach (var (channelId, channel) in _channels)
        {
            channelPts[channelId] = channel.Pts;
            if (channel.Broken)
                broken.Add(channelId);
            if (channel.RequiresReset)
                requiringReset.Add(channelId);
            if (channel.Gap)
                inGap.Add(channelId);
        }
        foreach (var subscription in _subscriptions)
        {
            if (subscription.RequiresResync)
                resync = true;
        }
        return new UpdateEngineState
        {
            Global = _globalEngine,
            ChannelPts = channelPts,
            GlobalGap = _globalGap,
            RequiresResync = resync,
            DifferenceDecodeFailed = _globalDecodeFailed,
            BrokenChannels = broken,
            ChannelsRequiringReset = requiringReset,
            ChannelsInGap = inGap,
            PeerResolutionRequired = broken.Count != 0,
            IsRecovering = _globalRecovery is not null || _channelRecovery.Count != 0,
            LiveBufferDepth = _globalBufferedEvents + _startBufferedEvents,
            TrackedChannels = _channels.Count,
        };
    }

    private void AddNoticeLocked(UpdateEngineNotice notice) => _pendingNotices.Add(notice);

    private void FlushNotices()
    {
        lock (_gate)
        {
            if (_flushingNotices || _pendingNotices.Count == 0)
                return;
            _flushingNotices = true;
        }
        while (true)
        {
            UpdateEngineNotice notice;
            lock (_gate)
            {
                if (_pendingNotices.Count == 0)
                {
                    _flushingNotices = false;
                    return;
                }
                notice = _pendingNotices[0];
                _pendingNotices.RemoveAt(0);
            }
            try
            {
                Notice?.Invoke(notice);
            }
            catch (Exception)
            {
                // A notice handler must not break update processing.
            }
        }
    }

    private static void ValidateOptions(UpdateEngineOptions options)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.GlobalLiveBufferCapacity);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.ChannelLiveBufferCapacity);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.DefaultSubscriptionCapacity);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.MaxTrackedChannels);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.DifferenceSliceLimit);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.ChannelHistoryLimit);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.CheckpointPeerLimit);
        if (options.RetryDelay < TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(options), "RetryDelay must not be negative.");
        if (options.ReorderGracePeriod < TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(options), "ReorderGracePeriod must not be negative.");
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.ReorderMaxPtsDelta);
        if (options.PriorityChannelPollMinInterval <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(options), "PriorityChannelPollMinInterval must be positive.");
        if (options.PriorityChannelPollMaxInterval < options.PriorityChannelPollMinInterval)
            throw new ArgumentOutOfRangeException(nameof(options), "PriorityChannelPollMaxInterval must not be less than PriorityChannelPollMinInterval.");
        if (options.PriorityChannelPollDefaultInterval <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(options), "PriorityChannelPollDefaultInterval must be positive.");
    }

    private enum GlobalStep
    {
        Continue,
        Resolved,
        NeedServerState,
        Failed,
    }

    private sealed class ChannelState(long channelId)
    {
        public long ChannelId { get; } = channelId;

        /// <summary>Automatic acknowledgment point of this channel's <c>pts</c> sequence.</summary>
        public AutoAckSequence AutoAck { get; } = new() { Scope = UpdateScope.ChannelPts, ChannelId = channelId };

        public int Pts { get; set; }

        public int AckPts { get; set; }

        public bool Gap { get; set; }

        public bool EpisodeOpen { get; set; }

        public bool Broken { get; set; }

        public bool RequiresReset { get; set; }

        public bool BufferOverflow { get; set; }

        public LinkedListNode<long>? LruNode { get; set; }

        public Queue<UpdateEvent> Buffer { get; } = new();

        public List<UpdateEvent> ReorderBuffer { get; } = [];

        public ITimer? ReorderTimer { get; set; }

        public int PollTimeoutMs { get; set; }
    }

    private sealed class HandlerToken(CancellationTokenSource stop,
        UpdateSubscription subscription, Task pump) : IDisposable
    {
        private int _disposed;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
                return;
            try
            {
                stop.Cancel();
                subscription.DisposeAsync().AsTask().GetAwaiter().GetResult();
                pump.Wait();
            }
            finally
            {
                stop.Dispose();
            }
        }
    }
}
