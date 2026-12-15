using System.Buffers;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Threading.Channels;

namespace GrapeTD.MtProto;

/// <summary>Where one application request stands in the session state machine.</summary>
internal enum CallPhase
{
    /// <summary>Admitted and waiting for a live link and outbound space; still retractable.</summary>
    Queued,
    /// <summary>The encrypted envelope was handed to the writer; the outcome is now tracked.</summary>
    HandedOff,
    /// <summary>The link that carried the request broke; the server status is unknown until a link returns.</summary>
    AwaitingState,
    /// <summary>Removed from the session; the caller was completed exactly once.</summary>
    Settled,
}

/// <summary>Commands accepted by the single actor loop. Adding a member must break the exhaustive switch.</summary>
internal closed class SessionCommand;

internal sealed class InvokeCommand(PendingCall call) : SessionCommand
{
    internal PendingCall Call { get; } = call;
}

/// <summary>Coalesced hint that a caller canceled or that dispatch space may have freed up.</summary>
internal sealed class WakeCommand : SessionCommand
{
    internal static readonly WakeCommand Instance = new();
}

internal sealed class FrameCommand(long generation, ISessionFrame frame) : SessionCommand
{
    internal long Generation { get; } = generation;

    internal ISessionFrame Frame { get; } = frame;
}

internal sealed class LinkFailedCommand(long generation, Exception error) : SessionCommand
{
    internal long Generation { get; } = generation;

    internal Exception Error { get; } = error;
}

internal sealed class WriteCompletedCommand(long generation, OutboundEnvelope envelope, Exception? error) : SessionCommand
{
    internal long Generation { get; } = generation;

    internal OutboundEnvelope Envelope { get; } = envelope;

    internal Exception? Error { get; } = error;
}

internal sealed class AttachCommand(ISessionLink link, TaskCompletionSource completion) : SessionCommand
{
    internal ISessionLink Link { get; } = link;

    internal TaskCompletionSource Completion { get; } = completion;
}

/// <summary>Coalesced periodic deadline check.</summary>
internal sealed class TickCommand : SessionCommand
{
    internal static readonly TickCommand Instance = new();
}

internal sealed class ShutdownCommand : SessionCommand
{
    internal static readonly ShutdownCommand Instance = new();
}

/// <summary>What kind of traffic one outbound envelope carries.</summary>
internal enum OutboundKind
{
    Call,
    Ack,
    StateRequest,
    StateInfo,
}

/// <summary>Rented buffer from <see cref="ArrayPool{T}.Shared"/> carrying an encrypted MTProto frame.</summary>
internal readonly struct RentedPayload(byte[] buffer, int length)
{
    internal byte[] Buffer { get; } = buffer;

    internal int Length { get; } = length;

    internal void Return()
    {
        if (Buffer is null)
            return;
        CryptographicOperations.ZeroMemory(Buffer.AsSpan(0, Length));
        ArrayPool<byte>.Shared.Return(Buffer);
    }
}

/// <summary>One encrypted frame on its way to the writer.</summary>
internal sealed class OutboundEnvelope(long generation, RentedPayload payload, OutboundKind kind, PendingCall? call)
{
    private int _returned;

    internal long Generation { get; } = generation;

    internal ReadOnlyMemory<byte> Payload => payload.Buffer.AsMemory(0, payload.Length);

    internal OutboundKind Kind { get; } = kind;

    internal PendingCall? Call { get; } = call;

    internal void Return()
    {
        if (Interlocked.Exchange(ref _returned, 1) == 0)
            payload.Return();
    }
}

/// <summary>The immutable current-link view the actor publishes to the reader and writer loops.</summary>
internal sealed class LinkSnapshot(long generation, ISessionLink link, CancellationToken cancellationToken)
{
    internal long Generation { get; } = generation;

    internal ISessionLink Link { get; } = link;

    internal CancellationToken CancellationToken { get; } = cancellationToken;
}

/// <summary>The coherent salt/clock pair published to callers.</summary>
internal sealed class AuthSnapshot(long serverSalt, long clockOffsetSeconds)
{
    internal long ServerSalt { get; } = serverSalt;

    internal long ClockOffsetSeconds { get; } = clockOffsetSeconds;
}

/// <summary>
/// One logical application request. Only the actor mutates the mutable members; the caller and the
/// cancellation callback only publish the cancellation flag.
/// </summary>
internal sealed class PendingCall
{
    private readonly MtSession _session;
    private int _admissionHeld;

    internal PendingCall(MtSession session, string method, long operationId, byte[] query, RpcCallDecoder decode,
        long deadlineTimestamp, CancellationToken userToken, Activity? activity)
    {
        _session = session;
        Method = method;
        OperationId = operationId;
        Query = query;
        Decode = decode;
        DeadlineTimestamp = deadlineTimestamp;
        UserToken = userToken;
        Activity = activity;
    }

    internal string Method { get; }

    internal long OperationId { get; }

    /// <summary>Owned copy of the TL query body.</summary>
    internal byte[] Query { get; }

    internal RpcCallDecoder Decode { get; }

    internal long DeadlineTimestamp { get; }

    internal CancellationToken UserToken { get; }

    internal Activity? Activity { get; }

    internal TaskCompletionSource<object?> Completion { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    internal CancellationTokenRegistration Registration { get; set; }

    /// <summary>The inner request message id; it survives protocol re-enveloping.</summary>
    internal long RequestMessageId { get; set; }

    /// <summary>The outer message id of the last envelope that carried this request.</summary>
    internal long OuterMessageId { get; set; }

    internal int SeqNo { get; set; }

    internal CallPhase Phase { get; set; }

    /// <summary>At least one envelope reached the writer; a queued retry does not undo that handoff.</summary>
    internal bool WasHandedToWriter { get; set; }

    /// <summary>True once the caller's wait was completed, whatever the outcome.</summary>
    internal bool WaitEnded { get; set; }

    /// <summary>Monotonic timestamp after which an unmatched late outcome is evicted.</summary>
    internal long RetentionTimestamp { get; set; }

    internal bool RetentionTracked { get; set; }

    internal int ProtocolRetries { get; set; }

    /// <summary>The next envelope must be a fresh container above the inner message.</summary>
    internal bool ForceContainer { get; set; }

    /// <summary>A container id reserved by a clock correction so it provably sits above the inner id.</summary>
    internal long NextOuterMessageId { get; set; }

    internal int CancelRequested;

    internal void HoldAdmission() => Volatile.Write(ref _admissionHeld, 1);

    internal void ReleaseAdmission(SemaphoreSlim gate)
    {
        if (Interlocked.Exchange(ref _admissionHeld, 0) == 1)
            gate.Release();
    }

    /// <summary>Called from the caller's cancellation callback; never blocks on the actor.</summary>
    internal void RequestCancel()
    {
        Volatile.Write(ref CancelRequested, 1);
        _session.RequestWake();
    }

    internal void DisposeRegistration() => Registration.Dispose();

    internal void SetOutcome(string outcome)
    {
        Activity?.SetTag("mtproto.outcome", outcome);
        Activity?.Stop();
    }
}
