using System.Net;
using GrapeTD.Crypto;
using GrapeTD.Transport;

namespace GrapeTD.MtProto;

/// <summary>Decodes one application result body that was unwrapped from <c>rpc_result</c>.</summary>
public delegate TResult RpcDecoder<TResult>(ReadOnlySpan<byte> body);

/// <summary>An <c>rpc_error</c> returned by the server for one request.</summary>
public sealed class RpcErrorException : Exception
{
    public RpcErrorException(int code, string errorType)
        : base($"Telegram RPC error {code}: {errorType}.")
    {
        ArgumentException.ThrowIfNullOrEmpty(errorType);
        Code = code;
        ErrorType = errorType;
    }

    /// <summary>The numeric RPC error code, for example 420.</summary>
    public int Code { get; }

    /// <summary>The exact server error string, for example <c>FLOOD_WAIT_61</c>.</summary>
    public string ErrorType { get; }
}

/// <summary>Base for failures that are tied to one logical RPC operation.</summary>
public abstract class RpcCallException : Exception
{
    protected RpcCallException(string message, string method, long operationId, Exception? innerException = null)
        : base(message, innerException)
    {
        Method = method;
        OperationId = operationId;
    }

    /// <summary>The API method name supplied by the caller.</summary>
    public string Method { get; }

    /// <summary>The operation identifier supplied by the caller.</summary>
    public long OperationId { get; }
}

/// <summary>
/// The request was proven not to have been handed to the writer, so the server cannot have executed it.
/// It derives from <see cref="OperationCanceledException"/> so ordinary cancellation handling applies.
/// </summary>
public sealed class RpcNotSentException : OperationCanceledException
{
    public RpcNotSentException(string method, long operationId, string reason,
        CancellationToken cancellationToken = default, Exception? innerException = null)
        : base($"Telegram RPC {method}#{operationId} was not sent: {reason}.", innerException, cancellationToken)
    {
        Method = method;
        OperationId = operationId;
        Reason = reason;
    }

    public string Method { get; }

    public long OperationId { get; }

    public string Reason { get; }
}

/// <summary>
/// The request may have reached the server, but no outcome can be established. Callers must not blindly
/// execute the operation again; a method-specific retry policy decides what is safe.
/// </summary>
public sealed class RpcOutcomeUnknownException : RpcCallException
{
    public RpcOutcomeUnknownException(string method, long operationId, string reason, Exception? innerException = null)
        : base($"Telegram RPC {method}#{operationId} has an unknown outcome: {reason}.", method, operationId, innerException)
    {
        Reason = reason;
    }

    public string Reason { get; }
}

/// <summary>One unsolicited message body that is not a service message handled by the session.</summary>
/// <remarks>
/// <see cref="Body"/> is an owned copy of the authenticated TL body; it remains valid after the network
/// frame returns to the pool. The constructor id is included.
/// </remarks>
public sealed class MtIncomingMessage
{
    internal MtIncomingMessage(long messageId, int seqNo, ReadOnlyMemory<byte> body)
    {
        MessageId = messageId;
        SeqNo = seqNo;
        Body = body;
    }

    public long MessageId { get; }

    public int SeqNo { get; }

    public ReadOnlyMemory<byte> Body { get; }
}

/// <summary>Exactly-once completion report for one decoded <c>rpc_result</c>.</summary>
public sealed class MtResult
{
    internal MtResult(long operationId, string method, long requestMessageId, bool late, object? value, Exception? error)
    {
        OperationId = operationId;
        Method = method;
        RequestMessageId = requestMessageId;
        Late = late;
        Value = value;
        Error = error;
    }

    public long OperationId { get; }

    public string Method { get; }

    /// <summary>The <c>req_msg_id</c> of the result, which is the inner request message id.</summary>
    public long RequestMessageId { get; }

    /// <summary>True when the caller's wait had already ended, for example after cancellation.</summary>
    public bool Late { get; }

    public object? Value { get; }

    public Exception? Error { get; }
}

/// <summary>Kinds of discontinuities a session reports to its owner.</summary>
public enum MtSessionGapKind
{
    /// <summary>The server announced a new session; earlier requests are not automatically unexecuted.</summary>
    NewSessionCreated,
    /// <summary>A late outcome was evicted before it arrived, so the request's fate is no longer tracked.</summary>
    LateResultEvicted,
    /// <summary>Unsolicited messages were dropped because the dispatch queue was full.</summary>
    IncomingBacklog,
    /// <summary>A late result body could not be decoded; the server-side effect remains unknown.</summary>
    LateResultDecodeFailed,
}

/// <summary>A session-level discontinuity that the owner must reconcile.</summary>
public sealed class MtSessionGap
{
    private MtSessionGap(MtSessionGapKind kind, long operationId, string? method, long messageId,
        long firstMessageId, int droppedMessages)
    {
        Kind = kind;
        OperationId = operationId;
        Method = method;
        MessageId = messageId;
        FirstMessageId = firstMessageId;
        DroppedMessages = droppedMessages;
    }

    public MtSessionGapKind Kind { get; }

    /// <summary>The affected operation, when the gap belongs to one.</summary>
    public long OperationId { get; }

    public string? Method { get; }

    public long MessageId { get; }

    /// <summary>The server's <c>first_msg_id</c> for <see cref="MtSessionGapKind.NewSessionCreated"/>.</summary>
    public long FirstMessageId { get; }

    public int DroppedMessages { get; }

    internal static MtSessionGap NewSession(long firstMessageId) =>
        new(MtSessionGapKind.NewSessionCreated, 0, null, 0, firstMessageId, 0);

    internal static MtSessionGap LateEvicted(long operationId, string method, long messageId) =>
        new(MtSessionGapKind.LateResultEvicted, operationId, method, messageId, 0, 0);

    internal static MtSessionGap Backlog(int dropped) =>
        new(MtSessionGapKind.IncomingBacklog, 0, null, 0, 0, dropped);

    internal static MtSessionGap LateDecodeFailed(long operationId, string method, long messageId) =>
        new(MtSessionGapKind.LateResultDecodeFailed, operationId, method, messageId, 0, 0);
}

/// <summary>Immutable settings for one <see cref="MtSession"/>.</summary>
/// <remarks>The authorization key and the initial salt/clock snapshot are copied when this object is built.</remarks>
public sealed class MtSessionOptions
{
    private readonly byte[] _authKey;

    public MtSessionOptions(DcAuthContext auth, TransportRoute route)
    {
        ArgumentNullException.ThrowIfNull(auth);
        ArgumentNullException.ThrowIfNull(route);
        if (auth.AuthKey.Length != 256)
            throw new ArgumentException("MTProto authorization key must be 256 bytes.", nameof(auth));
        _authKey = (byte[])auth.AuthKey.Clone();
        ServerSalt = auth.ServerSalt;
        ClockOffsetSeconds = auth.ClockOffsetSeconds;
        Route = route;
    }

    /// <summary>The route that <see cref="MtSession.ConnectAsync"/> must use.</summary>
    public TransportRoute Route { get; }

    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>Largest TCP Intermediate frame body accepted or sent, excluding the length prefix.</summary>
    public int MaxFrameBytes { get; init; } = 1 << 20;

    /// <summary>Byte budget for received frames not yet released by the session.</summary>
    public int MaxInFlightBytes { get; init; } = 2 << 20;

    /// <summary>Receives unsolicited application messages; invoked outside the actor.</summary>
    public Action<MtIncomingMessage>? IncomingMessageHandler { get; init; }

    /// <summary>Receives every decoded <c>rpc_result</c>, including late ones; invoked outside the actor.</summary>
    public Action<MtResult>? ResultHandler { get; init; }

    /// <summary>Receives session discontinuities; invoked outside the actor.</summary>
    public Action<MtSessionGap>? GapHandler { get; init; }

    /// <summary>
    /// Optional window to coalesce <c>msgs_ack</c> frames and piggyback them onto the next outgoing
    /// RPC inside a <c>msg_container</c>. Defaults to <see cref="TimeSpan.Zero"/> (immediate ACK).
    /// </summary>
    public TimeSpan AckCoalescingDelay { get; init; } = TimeSpan.Zero;

    /// <summary>
    /// Maximum unacknowledged server message IDs buffered before flushing <c>msgs_ack</c> immediately
    /// when <see cref="AckCoalescingDelay"/> is positive.
    /// </summary>
    public int AckFlushThreshold { get; init; } = 16;

    internal ReadOnlySpan<byte> AuthKey => _authKey;

    internal long ServerSalt { get; }

    internal long ClockOffsetSeconds { get; }

    internal long? SessionIdOverride { get; init; }

    internal bool UsePeriodicDeadlineTimer { get; init; } = true;

    internal TimeSpan DeadlineTick { get; init; } = TimeSpan.FromMilliseconds(250);

    internal TimeSpan LateResultRetention { get; init; } = TimeSpan.FromSeconds(60);

    internal int ApplicationAdmission { get; init; } = 64;

    internal int InboxCapacity { get; init; } = 128;

    internal int OutboundCapacity { get; init; } = 256;

    internal int DispatchCapacity { get; init; } = 256;

    internal void Validate()
    {
        ArgumentNullException.ThrowIfNull(TimeProvider);
        if (MaxFrameBytes < 128 || MaxFrameBytes > (int.MaxValue & ~3))
            throw new ArgumentOutOfRangeException(nameof(MaxFrameBytes), MaxFrameBytes,
                "The frame limit must be a multiple-of-four body size of at least 128 bytes.");
        if (MaxInFlightBytes < MaxFrameBytes)
            throw new ArgumentOutOfRangeException(nameof(MaxInFlightBytes), MaxInFlightBytes,
                "The receive budget must hold at least one maximum-size frame.");
        if (ApplicationAdmission < 1 || InboxCapacity <= ApplicationAdmission)
            throw new ArgumentOutOfRangeException(nameof(ApplicationAdmission), ApplicationAdmission,
                "The inbox must reserve at least one slot above the application admission limit.");
        if (OutboundCapacity < 1 || DispatchCapacity < 1)
            throw new ArgumentOutOfRangeException(nameof(OutboundCapacity), OutboundCapacity,
                "Queue capacities must be positive.");
        if (DeadlineTick <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(DeadlineTick), DeadlineTick, "The deadline tick must be positive.");
        if (LateResultRetention < TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(LateResultRetention), LateResultRetention,
                "The late-result retention cannot be negative.");
        if (AckCoalescingDelay < TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(AckCoalescingDelay), AckCoalescingDelay,
                "The ACK coalescing delay cannot be negative.");
        if (AckFlushThreshold < 1)
            throw new ArgumentOutOfRangeException(nameof(AckFlushThreshold), AckFlushThreshold,
                "The ACK flush threshold must be at least 1.");
        if (SessionIdOverride is 0)
            throw new ArgumentOutOfRangeException(nameof(SessionIdOverride), SessionIdOverride,
                "A session id of zero is not usable.");
    }
}
