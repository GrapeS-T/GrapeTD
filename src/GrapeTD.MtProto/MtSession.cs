using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Threading.Channels;
using GrapeTD.Crypto;
using GrapeTD.Transport;

namespace GrapeTD.MtProto;

/// <summary>
/// One persistent MTProto session: a bounded, single-reader actor that owns the message-id, salt and
/// request state, with a single reader and a single writer loop around it.
/// </summary>
/// <remarks>
/// <para>
/// The actor is the only place that mutates session state. It never waits on the disk, on a caller,
/// on the transport, or on the bounded application queue; every awaited operation is outside it.
/// </para>
/// <para>
/// Cancellation before the writer hand-off is a guaranteed not-sent outcome. After the hand-off only
/// the caller's wait is canceled; the bounded result decoder is retained so a late outcome still
/// produces one <see cref="MtResult"/> and a gap is reported if it is evicted. An outcome that cannot
/// be established fails closed with <see cref="RpcOutcomeUnknownException"/>; the session never
/// silently reruns an application call.
/// </para>
/// </remarks>
public sealed partial class MtSession : IAsyncDisposable
{
    internal const int MaxMessagesPerFrame = 1024;
    internal const int MaxSeenMessages = 4096;
    internal const int MaxAckBatch = 1024;
    internal const int MaxPendingCalls = 4096;
    internal const int MaxLateResults = 128;
    internal const int MaxProtocolRetries = 3;
    internal const int MaxStateRequestBatches = 32;
    internal const int MaxPendingControl = 64;
    internal const int MinPadding = 12;
    internal const int MaxPadding = 1024;
    internal const int ExternalHeaderLength = 24;
    internal const int MessageHeaderLength = 32;

    private const string ActivitySourceName = "GrapeTD.MtProto.MtSession";

    /// <summary>Largest due time a <see cref="CancellationTokenSource"/> timer accepts.</summary>
    private static readonly TimeSpan MaxTimerDue = TimeSpan.FromMilliseconds(uint.MaxValue - 1);

    private static readonly ActivitySource Activities = new(ActivitySourceName, "0.1.0");

    private readonly MtSessionOptions _options;
    private readonly MessageCipher _cipher;
    private readonly byte[] _authKey;
    private readonly long _sessionId;
    private readonly Channel<SessionCommand> _inbox;
    private readonly Channel<OutboundEnvelope> _outbox;
    private readonly Channel<object> _dispatch;
    private readonly Queue<object> _dispatchBacklog = new();
    private readonly SemaphoreSlim _admission;
    private readonly CancellationTokenSource _lifetime = new();
    private readonly TaskCompletionSource _disposeDone = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly Task _actorTask;
    private readonly Task _writerTask;
    private readonly Task _dispatchTask;
    private readonly Task? _timerTask;

    private int _closed;
    private int _wakeScheduled;
    private int _tickScheduled;
    private int _connected;
    private int _droppedDispatch;
    private long _linkGeneration;
    private LinkSnapshot? _linkSnapshot;
    private CancellationTokenSource? _linkLifetime;
    private AuthSnapshot _authState;

    private MtSession(MtSessionOptions options, ISessionLink link)
    {
        _options = options;
        _authKey = options.AuthKey.ToArray();
        _cipher = new MessageCipher(_authKey);
        _sessionId = options.SessionIdOverride ?? CreateSessionId();
        _salt = options.ServerSalt;
        _clockOffsetSeconds = options.ClockOffsetSeconds;
        _authState = new AuthSnapshot(_salt, _clockOffsetSeconds);

        _inbox = Channel.CreateBounded<SessionCommand>(new BoundedChannelOptions(options.InboxCapacity)
        {
            SingleReader = true,
            FullMode = BoundedChannelFullMode.Wait,
        });
        _outbox = Channel.CreateBounded<OutboundEnvelope>(new BoundedChannelOptions(options.OutboundCapacity)
        {
            SingleReader = true,
            SingleWriter = true,
            FullMode = BoundedChannelFullMode.Wait,
        });
        _dispatch = Channel.CreateBounded<object>(new BoundedChannelOptions(options.DispatchCapacity)
        {
            SingleReader = true,
            SingleWriter = true,
            FullMode = BoundedChannelFullMode.Wait,
        });
        _admission = new SemaphoreSlim(options.ApplicationAdmission, options.ApplicationAdmission);

        AttachInitial(link);
        _actorTask = RunActorAsync();
        _writerTask = RunWriterAsync();
        _dispatchTask = RunDispatcherAsync();
        if (options.UsePeriodicDeadlineTimer)
            _timerTask = RunTimerAsync();
    }

    /// <summary>Raised when an attached transport link detaches due to error, keep-alive timeout, or replacement.</summary>
    public event Action? LinkDetached;

    /// <summary>EWMA round-trip time measured from matched <c>ping_delay_disconnect</c>/<c>pong</c> exchanges, or <see langword="null"/> before the first sample.</summary>
    public TimeSpan? SmoothedRtt
    {
        get
        {
            long ticks = Volatile.Read(ref _smoothedRttTicks);
            return ticks >= 0 ? TimeSpan.FromTicks(ticks) : null;
        }
    }

    /// <summary>Connects the transport route in the options and starts the session actor.</summary>
    public static async ValueTask<MtSession> ConnectAsync(MtSessionOptions options,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        TransportLink link = await TransportLink.ConnectAsync(options.Route, options.MaxFrameBytes,
            options.MaxInFlightBytes, cancellationToken).ConfigureAwait(false);
        try
        {
            return Attach(options, link);
        }
        catch
        {
            link.Dispose();
            throw;
        }
    }

    /// <summary>Starts a session over an already connected link; the session takes ownership of it.</summary>
    public static MtSession Attach(MtSessionOptions options, TransportLink link)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(link);
        options.Validate();
        return new MtSession(options, new TransportSessionLink(link));
    }

    /// <summary>Test seam: starts a session over the internal link abstraction.</summary>
    internal static MtSession AttachInternal(MtSessionOptions options, ISessionLink link)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(link);
        options.Validate();
        return new MtSession(options, link);
    }

    /// <summary>Identity of this session; it survives a link change.</summary>
    public long SessionId => _sessionId;

    /// <summary>Generation of the current or most recent link; stale link events never apply.</summary>
    public long LinkGeneration => Volatile.Read(ref _linkGeneration);

    /// <summary>True while a live link is attached.</summary>
    public bool IsConnected => Volatile.Read(ref _connected) != 0;

    /// <summary>Coherent snapshot of the server salt and the server-minus-local clock offset in seconds.</summary>
    public (long ServerSalt, long ClockOffsetSeconds) AuthState
    {
        get
        {
            AuthSnapshot state = Volatile.Read(ref _authState);
            return (state.ServerSalt, state.ClockOffsetSeconds);
        }
    }

    internal static ActivitySource ActivitySource => Activities;

    /// <summary>Invokes one application method with an implicit, monotonically increasing operation id.</summary>
    public ValueTask<TResult> InvokeAsync<TResult>(string method, ReadOnlyMemory<byte> query,
        RpcDecoder<TResult> decode, TimeSpan remaining, CancellationToken cancellationToken = default) =>
        InvokeAsync(method, Interlocked.Increment(ref _nextOperationId), query, decode, remaining, cancellationToken);

    /// <summary>
    /// Invokes one application method under a caller-chosen operation id, for router correlation.
    /// </summary>
    /// <param name="remaining">
    /// Total time left for the whole logical operation, measured on the session's <see cref="TimeProvider"/>.
    /// Expiry before the writer hand-off is a not-sent outcome; expiry after it fails closed as unknown.
    /// </param>
    public ValueTask<TResult> InvokeAsync<TResult>(string method, long operationId, ReadOnlyMemory<byte> query,
        RpcDecoder<TResult> decode, TimeSpan remaining, CancellationToken cancellationToken = default) =>
        InvokeCoreAsync(method, operationId, query, decode, remaining, cancellationToken);

    /// <summary>Replaces the current link with a freshly connected one; pending requests keep their identity.</summary>
    public async ValueTask ReconnectAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _closed) != 0, this);
        TransportLink link = await TransportLink.ConnectAsync(_options.Route, _options.MaxFrameBytes,
            _options.MaxInFlightBytes, cancellationToken).ConfigureAwait(false);
        try
        {
            await AttachLinkAsync(new TransportSessionLink(link), cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            link.Dispose();
            throw;
        }
    }

    /// <summary>Test seam: installs an internal link as the current generation.</summary>
    internal async ValueTask AttachLinkAsync(ISessionLink link, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(link);
        var completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        try
        {
            await _inbox.Writer.WriteAsync(new AttachCommand(link, completion), cancellationToken)
                .ConfigureAwait(false);
        }
        catch
        {
            link.Dispose();
            throw;
        }

        await completion.Task.ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _closed, 1) == 0)
        {
            try
            {
                try
                {
                    await _inbox.Writer.WriteAsync(ShutdownCommand.Instance).ConfigureAwait(false);
                }
                catch (ChannelClosedException)
                {
                    // The actor already stopped; there is nothing left to drain.
                }

                await _actorTask.ConfigureAwait(false);

                // Safety net if the actor stopped without its shutdown command: end the writer and detach.
                _outbox.Writer.TryComplete();
                _lifetime.Cancel();
                if (Volatile.Read(ref _linkSnapshot) is not null)
                    DetachLink();

                while (_dispatchBacklog.Count > 0)
                    await _dispatch.Writer.WriteAsync(_dispatchBacklog.Dequeue()).ConfigureAwait(false);
                _dispatch.Writer.TryComplete();
                await _dispatchTask.ConfigureAwait(false);
                if (_timerTask is not null)
                    await _timerTask.ConfigureAwait(false);
                await _writerTask.ConfigureAwait(false);
            }
            catch (Exception error)
            {
                _disposeDone.TrySetException(error);
            }
            finally
            {
                _cipher.Dispose();
                CryptographicOperations.ZeroMemory(_authKey);
                _disposeDone.TrySetResult();
            }
        }

        await _disposeDone.Task.ConfigureAwait(false);
    }

    private async ValueTask<TResult> InvokeCoreAsync<TResult>(string method, long operationId,
        ReadOnlyMemory<byte> query, RpcDecoder<TResult> decode, TimeSpan remaining,
        CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(method);
        ArgumentNullException.ThrowIfNull(decode);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(operationId);
        if (query.Length < 4 || (query.Length & 3) != 0 || query.Length > _options.MaxFrameBytes - 88)
            throw new ArgumentException("The TL query body must be a multiple of four bytes that fits one frame.",
                nameof(query));
        if (remaining <= TimeSpan.Zero)
            throw new RpcNotSentException(method, operationId, "no time remained before admission", cancellationToken);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _closed) != 0, this);

        // Own the query before the first await: the caller may clear its encoded body as soon as this
        // method hands back a task, including when the call is later canceled or not sent.
        byte[] ownedQuery = query.ToArray();

        long deadline = DeadlineFrom(remaining);
        TimeSpan admissionWindow = remaining > MaxTimerDue
            ? Timeout.InfiniteTimeSpan
            : remaining;
        using var admissionDeadline = new CancellationTokenSource(admissionWindow, _options.TimeProvider);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, admissionDeadline.Token);
        try
        {
            await _admission.WaitAsync(stop.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw new RpcNotSentException(method, operationId,
                cancellationToken.IsCancellationRequested ? "canceled before admission" : "the deadline expired before admission",
                cancellationToken);
        }

        if (_options.TimeProvider.GetTimestamp() >= deadline)
        {
            _admission.Release();
            throw new RpcNotSentException(method, operationId, "the deadline expired before admission", cancellationToken);
        }

        Activity? activity = Activities.StartActivity("mtproto.rpc", ActivityKind.Client);
        activity?.SetTag("rpc.method", method);
        activity?.SetTag("operation.id", operationId);
        activity?.SetTag("mtproto.session_id", _sessionId);

        var call = new PendingCall(this, method, operationId, ownedQuery, body => decode(body), deadline,
            cancellationToken, activity);
        call.HoldAdmission();
        call.Registration = cancellationToken.Register(static state => ((PendingCall)state!).RequestCancel(), call);
        try
        {
            await _inbox.Writer.WriteAsync(new InvokeCommand(call), CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception error)
        {
            call.DisposeRegistration();
            call.ReleaseAdmission(_admission);
            call.SetOutcome("not_sent");
            throw new RpcNotSentException(method, operationId, "the session closed before admission", cancellationToken,
                error);
        }

        try
        {
            object? value = await new ValueTask<object?>(call.Completion.Task).ConfigureAwait(false);
            return (TResult)value!;
        }
        finally
        {
            call.DisposeRegistration();
            call.ReleaseAdmission(_admission);
        }
    }

    /// <summary>Converts a caller's remaining time into a monotonic timestamp deadline.</summary>
    private long DeadlineFrom(TimeSpan remaining)
    {
        if (remaining <= TimeSpan.Zero)
            return _options.TimeProvider.GetTimestamp();
        double ticks = remaining.TotalSeconds * _options.TimeProvider.TimestampFrequency;
        long delta = ticks >= long.MaxValue / 2 ? long.MaxValue / 2 : (long)ticks;
        long now = _options.TimeProvider.GetTimestamp();
        return delta > long.MaxValue - now ? long.MaxValue : now + delta;
    }

    private void AttachInitial(ISessionLink link)
    {
        _linkGeneration = 1;
        _linkLifetime = CancellationTokenSource.CreateLinkedTokenSource(_lifetime.Token);
        var snapshot = new LinkSnapshot(1, link, _linkLifetime.Token);
        Volatile.Write(ref _linkSnapshot, snapshot);
        Volatile.Write(ref _connected, 1);
        _ = RunReaderAsync(snapshot);
    }

    /// <summary>Coalesced wake for cancellation checks and backlog flushing; never blocks.</summary>
    internal void RequestWake()
    {
        if (Interlocked.Exchange(ref _wakeScheduled, 1) != 0)
            return;
        if (!_inbox.Writer.TryWrite(WakeCommand.Instance))
            Volatile.Write(ref _wakeScheduled, 0);
    }

    /// <summary>Test seam: requests a deadline check without waiting for the periodic timer.</summary>
    internal void PulseDeadline() => RequestTick();

    /// <summary>Test seam: number of admitted calls still waiting for outbound space.</summary>
    internal int QueuedCountForTest => Volatile.Read(ref _queuedCount);

    /// <summary>Test seam: service frames that did not fit the outbox and are waiting for it.</summary>
    internal int PendingControlCountForTest => _pendingControl.Count;

    /// <summary>Test seam: injects a link failure event for an explicit generation.</summary>
    internal void SimulateLinkFailure(long generation, Exception error) =>
        _inbox.Writer.TryWrite(new LinkFailedCommand(generation, error));

    private void RequestTick()
    {
        if (Interlocked.Exchange(ref _tickScheduled, 1) != 0)
            return;
        if (!_inbox.Writer.TryWrite(TickCommand.Instance))
            Volatile.Write(ref _tickScheduled, 0);
    }

    private async Task RunReaderAsync(LinkSnapshot snapshot)
    {
        try
        {
            while (true)
            {
                ISessionFrame frame = await snapshot.Link.ReceiveAsync(snapshot.CancellationToken).ConfigureAwait(false);
                try
                {
                    await _inbox.Writer.WriteAsync(new FrameCommand(snapshot.Generation, frame), _lifetime.Token)
                        .ConfigureAwait(false);
                }
                catch
                {
                    frame.Dispose();
                    throw;
                }
            }
        }
        catch (OperationCanceledException)
        {
            // The generation was detached or the session stopped.
        }
        catch (ChannelClosedException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
        catch (Exception error)
        {
            try
            {
                await _inbox.Writer.WriteAsync(new LinkFailedCommand(snapshot.Generation, error), CancellationToken.None)
                    .ConfigureAwait(false);
            }
            catch (ChannelClosedException)
            {
            }
        }
    }

    private async Task RunWriterAsync()
    {
        long deadGeneration = 0;
        try
        {
            await foreach (OutboundEnvelope envelope in _outbox.Reader.ReadAllAsync(_lifetime.Token)
                               .ConfigureAwait(false))
            {
                try
                {
                    if (envelope.Generation == deadGeneration)
                        continue;
                    LinkSnapshot? snapshot = Volatile.Read(ref _linkSnapshot);
                    if (snapshot is null || snapshot.Generation != envelope.Generation)
                        continue;

                    Exception? failure = null;
                    try
                    {
                        await snapshot.Link.SendAsync(envelope.Payload, snapshot.CancellationToken).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (snapshot.CancellationToken.IsCancellationRequested)
                    {
                        continue;
                    }
                    catch (Exception error)
                    {
                        failure = error;
                        deadGeneration = envelope.Generation;
                    }

                    try
                    {
                        await _inbox.Writer
                            .WriteAsync(new WriteCompletedCommand(envelope.Generation, envelope, failure), _lifetime.Token)
                            .ConfigureAwait(false);
                    }
                    catch (ChannelClosedException)
                    {
                        break;
                    }
                }
                finally
                {
                    envelope.Return();
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (ChannelClosedException)
        {
        }
        finally
        {
            while (_outbox.Reader.TryRead(out OutboundEnvelope? remaining))
                remaining.Return();
        }
    }

    private async Task RunDispatcherAsync()
    {
        await foreach (object item in _dispatch.Reader.ReadAllAsync().ConfigureAwait(false))
        {
            try
            {
                switch (item)
                {
                    case MtResult result:
                        _options.ResultHandler?.Invoke(result);
                        break;
                    case MtIncomingMessage message:
                        _options.IncomingMessageHandler?.Invoke(message);
                        break;
                    case MtSessionGap gap:
                        _options.GapHandler?.Invoke(gap);
                        break;
                }
            }
            catch (Exception)
            {
                // A handler bug must not stop later events or corrupt session state.
            }

            RequestWake();
        }
    }

    private async Task RunTimerAsync()
    {
        try
        {
            using var timer = new PeriodicTimer(_options.DeadlineTick, _options.TimeProvider);
            while (await timer.WaitForNextTickAsync(_lifetime.Token).ConfigureAwait(false))
                RequestTick();
        }
        catch (OperationCanceledException)
        {
        }
    }

    private async Task RunActorAsync()
    {
        try
        {
            ChannelReader<SessionCommand> reader = _inbox.Reader;
            while (await reader.WaitToReadAsync(_lifetime.Token).ConfigureAwait(false))
            {
                while (reader.TryRead(out SessionCommand? command))
                {
                    bool keepGoing = command switch
                    {
                        InvokeCommand invoke => OnInvoke(invoke),
                        WakeCommand => OnWake(),
                        FrameCommand frame => OnFrame(frame),
                        LinkFailedCommand failed => OnLinkFailed(failed),
                        WriteCompletedCommand written => OnWriteCompleted(written),
                        AttachCommand attach => OnAttach(attach),
                        TickCommand => OnTick(),
                        ShutdownCommand => OnShutdown(),
                    };
                    FlushDispatch();
                    if (!keepGoing)
                    {
                        _stopping = true;
                        break;
                    }
                }

                if (_stopping)
                    break;
            }
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            _inbox.Writer.TryComplete();
            FailRemainingCalls();
        }
    }

    /// <summary>Queues an event for the off-actor dispatcher, preserving arrival order.</summary>
    private void Emit(object item)
    {
        _dispatchBacklog.Enqueue(item);
        FlushDispatch();
    }

    /// <summary>Queues an unsolicited message, dropping it rather than growing without bound.</summary>
    private void EmitIncoming(MtIncomingMessage message)
    {
        if (_dispatchBacklog.Count >= _options.DispatchCapacity * 4)
        {
            _droppedDispatch++;
            return;
        }

        Emit(message);
    }

    private void FlushDispatch()
    {
        while (_dispatchBacklog.Count > 0)
        {
            if (!_dispatch.Writer.TryWrite(_dispatchBacklog.Peek()))
                return;
            _dispatchBacklog.Dequeue();
        }

        if (_droppedDispatch > 0 && _dispatch.Writer.TryWrite(MtSessionGap.Backlog(_droppedDispatch)))
            _droppedDispatch = 0;
    }

    private static long CreateSessionId()
    {
        Span<byte> bytes = stackalloc byte[8];
        long id;
        do
        {
            RandomNumberGenerator.Fill(bytes);
            id = BinaryPrimitives.ReadInt64LittleEndian(bytes);
        }
        while (id == 0);

        return id;
    }

    /// <summary>Bootstrap path: handshake, attach the common actor, invoke one method.</summary>
    public static async Task<TResult> InvokeBootstrapAsync<TResult>(int dcId, IPEndPoint endpoint,
        ReadOnlyMemory<byte> query, RpcDecoder<TResult> decode, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        ArgumentNullException.ThrowIfNull(decode);
        var route = TransportRoute.Direct(endpoint);
        TransportLink link = await TransportLink.ConnectAsync(route, 1 << 20, 2 << 20, cancellationToken)
            .ConfigureAwait(false);
        try
        {
            DcAuthContext auth = await AuthHandshake.CreateAsync(dcId, link.SendAsync, async ct =>
            {
                using FrameLease frame = await link.ReceiveAsync(ct).ConfigureAwait(false);
                return frame.Memory.ToArray();
            }, cancellationToken).ConfigureAwait(false);
            try
            {
                var options = new MtSessionOptions(auth, route) { TimeProvider = TimeProvider.System };
                MtSession session;
                try
                {
                    session = Attach(options, link);
                }
                catch
                {
                    link.Dispose();
                    throw;
                }

                await using (session.ConfigureAwait(false))
                {
                    return await session.InvokeAsync("help.getConfig", 1, query, decode,
                        TimeSpan.FromSeconds(20), cancellationToken).ConfigureAwait(false);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(auth.AuthKey);
            }
        }
        catch
        {
            link.Dispose();
            throw;
        }
    }
}
