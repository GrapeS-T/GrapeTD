using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Diagnostics;
using System.Runtime.InteropServices;
using GrapeTD.Crypto;
using GrapeTD.MtProto.Schema;
using GrapeTD.Tl;

namespace GrapeTD.MtProto;

/// <summary>
/// The protocol half of <see cref="MtSession"/>: message-id bookkeeping, envelope construction,
/// incoming service-message handling, deadline and cancellation decisions, and settlement.
/// Everything here runs on the actor thread.
/// </summary>
public sealed partial class MtSession
{
    private readonly HashSet<PendingCall> _calls = [];
    private readonly Dictionary<long, PendingCall> _callsByMessageId = [];
    private readonly Dictionary<long, PendingCall> _callsByOuterId = [];
    private readonly List<PendingCall> _sendQueue = [];
    private readonly List<PendingCall> _late = [];
    /// <summary>Service frames that did not fit the outbox; bounded so a stalled writer cannot grow it without limit.</summary>
    private readonly Queue<OutboundEnvelope> _pendingControl = new();
    private readonly HashSet<long> _seenIds = [];
    private readonly Queue<long> _seenOrder = new();
    private readonly List<long> _acks = [];
    private long? _oldestAckTimestamp;
    private readonly Dictionary<long, long[]> _stateRequests = [];
    private readonly Queue<long> _stateRequestOrder = new();

    private int _queuedCount;
    private long _salt;
    private long _clockOffsetSeconds;
    private long _lastSentMessageId;
    private readonly long[] _recentMessageIds = new long[256];
    private int _recentNext;
    private int _recentCount;
    private int _contentCount;
    private long _nextOperationId;
    private bool _stopping;

    /// <summary>Length of a bare <c>bad_msg_notification</c> body.</summary>
    private const int BadMsgNotificationLength = 4 + 8 + 4 + 4;

    /// <summary>Seconds a client message id may trail the server clock.</summary>
    private const int MessageIdPastSeconds = 300;

    /// <summary>Seconds a client message id may lead the server clock.</summary>
    private const int MessageIdFutureSeconds = 30;

    /// <summary>Largest low 32-bit part of a client message id; ids are multiples of four.</summary>
    private const long MessageIdFractionMask = 0xFFFF_FFFCL;

    // ---------------------------------------------------------------- commands

    private bool OnInvoke(InvokeCommand command)
    {
        PendingCall call = command.Call;
        if (_stopping || Volatile.Read(ref _closed) != 0)
        {
            FailNotSent(call, "the session is closing");
            return true;
        }

        if (_options.TimeProvider.GetTimestamp() >= call.DeadlineTimestamp)
        {
            FailNotSent(call, "the deadline expired before admission");
            return true;
        }

        if (_calls.Count >= MaxPendingCalls)
        {
            FailNotSent(call, "the session already holds the maximum number of in-flight requests");
            return true;
        }

        call.Activity?.SetTag("mtproto.session_id", _sessionId);
        _calls.Add(call);
        EnqueueCall(call);
        if (Volatile.Read(ref call.CancelRequested) != 0)
        {
            FailNotSent(call, "the caller canceled before the request was handed to the writer");
            return true;
        }

        FlushSends();
        return true;
    }

    private bool OnWake()
    {
        Volatile.Write(ref _wakeScheduled, 0);
        ApplyCancellations();
        FlushSends();
        return true;
    }

    private bool OnTick()
    {
        Volatile.Write(ref _tickScheduled, 0);
        ApplyCancellations();
        ApplyDeadlines();
        EvictLateResults();
        FlushDueAcks();
        SendKeepAlive();
        FlushSends();
        return true;
    }

    private void EnqueueCall(PendingCall call)
    {
        if (IsHighPriorityMethod(call.Method))
        {
            int index = 0;
            while (index < _sendQueue.Count && IsHighPriorityMethod(_sendQueue[index].Method))
                index++;
            _sendQueue.Insert(index, call);
        }
        else
        {
            _sendQueue.Add(call);
        }
    }

    private static bool IsHighPriorityMethod(string method) => method is
        "messages.sendMessage" or "messages.sendMedia" or "messages.sendMultiMedia" or
        "messages.editMessage" or "messages.forwardMessages" or
        "updates.getDifference" or "updates.getChannelDifference";

    private void SendKeepAlive()
    {
        if (Volatile.Read(ref _linkSnapshot) is null)
            return;
        long now = _options.TimeProvider.GetTimestamp();
        if (_hasPendingPing && _options.TimeProvider.GetElapsedTime(_pendingPingSentAt, now) >= EffectivePongTimeout())
        {
            using var loss = LinkEvents.StartActivity("lost");
            loss?.SetTag("failure", "PongTimeout");
            loss?.SetTag("generation", Volatile.Read(ref _linkGeneration));
            DetachLink();
            return;
        }
        if (_hasLastPing && _options.TimeProvider.GetElapsedTime(_lastPingAt, now) < PingInterval)
            return;
        _lastPingAt = now;
        _hasLastPing = true;
        _pendingPingSentAt = now;
        _hasPendingPing = true;
        long pingId = Random.Shared.NextInt64();
        _pendingPingId = pingId;
        _pendingPingRttAt = now;
        _hasPendingPingRtt = true;
        byte[] body = SessionService.WritePingDelayDisconnect(pingId, PingDisconnectDelay);
        EnqueueControl(EncryptMessage(NextMessageId(contentRelated: false, out int seqNo), seqNo, body),
            OutboundKind.StateRequest);
    }

    private TimeSpan EffectivePongTimeout()
    {
        long ticks = Volatile.Read(ref _smoothedRttTicks);
        if (ticks < 0)
            return PongTimeout;
        long scaled = ticks * 6;
        if (scaled < MinPongTimeout.Ticks)
            return MinPongTimeout;
        if (scaled > MaxPongTimeout.Ticks)
            return MaxPongTimeout;
        return TimeSpan.FromTicks(scaled);
    }

    private bool OnWriteCompleted(WriteCompletedCommand command)
    {
        if (command.Generation != Volatile.Read(ref _linkGeneration))
            return true;

        if (command.Error is not null)
        {
            // A failed write always closes the link; do not wait for the reader to discover it.
            if (Volatile.Read(ref _linkSnapshot) is not null)
                OnLinkFailed(new LinkFailedCommand(command.Generation, command.Error));
            return true;
        }

        command.Envelope.Call?.Activity?.AddEvent(new ActivityEvent("mtproto.sent"));
        FlushSends();
        return true;
    }

    private static readonly ActivitySource LinkEvents = new("GrapeTD.MtProto.Link");

    // The server drops a link that never pings, and a half-open NAT/VPN/proxy socket can silently
    // stop delivering updates until a write fails. Probe with ping_delay_disconnect and detach if
    // no inbound frame arrives within PongTimeout.
    private static readonly TimeSpan PingInterval = TimeSpan.FromSeconds(45);
    private static readonly TimeSpan PongTimeout = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan MinPongTimeout = TimeSpan.FromSeconds(6);
    private static readonly TimeSpan MaxPongTimeout = TimeSpan.FromSeconds(15);
    private const int PingDisconnectDelay = 60;
    private long _lastPingAt;
    private bool _hasLastPing;
    private long _pendingPingSentAt;
    private bool _hasPendingPing;
    private long _pendingPingId;
    private long _pendingPingRttAt;
    private bool _hasPendingPingRtt;
    private long _smoothedRttTicks = -1;

    private bool OnLinkFailed(LinkFailedCommand command)
    {
        if (command.Generation != Volatile.Read(ref _linkGeneration))
            return true;
        if (Volatile.Read(ref _linkSnapshot) is null)
            return true;
        using var loss = LinkEvents.StartActivity("lost");
        loss?.SetTag("failure", command.Error.GetType().Name);
        loss?.SetTag("generation", command.Generation);
        DetachLink();
        return true;
    }

    private bool OnAttach(AttachCommand command)
    {
        if (_stopping || Volatile.Read(ref _closed) != 0)
        {
            command.Link.Dispose();
            command.Completion.TrySetException(new ObjectDisposedException(nameof(MtSession)));
            return true;
        }

        DetachLink();
        long generation = _linkGeneration + 1;
        _linkGeneration = generation;
        _linkLifetime = CancellationTokenSource.CreateLinkedTokenSource(_lifetime.Token);
        var snapshot = new LinkSnapshot(generation, command.Link, _linkLifetime.Token);
        Volatile.Write(ref _linkSnapshot, snapshot);
        Volatile.Write(ref _connected, 1);
        using var attach = LinkEvents.StartActivity("attached");
        attach?.SetTag("generation", generation);
        _lastPingAt = 0;
        _hasLastPing = false;
        _pendingPingSentAt = 0;
        _hasPendingPing = false;
        _hasPendingPingRtt = false;
        _ = RunReaderAsync(snapshot);
        SendStateRequests();
        FlushSends();
        command.Completion.TrySetResult();
        return true;
    }

    private bool OnShutdown()
    {
        DetachLink();
        foreach (OutboundEnvelope envelope in _pendingControl)
            envelope.Return();
        _pendingControl.Clear();
        _sendQueue.Clear();
        _outbox.Writer.TryComplete();
        _lifetime.Cancel();
        return false;
    }

    // ------------------------------------------------------------- link state

    private void DetachLink()
    {
        LinkSnapshot? snapshot = Interlocked.Exchange(ref _linkSnapshot, null);
        snapshot?.Link.Dispose();
        CancellationTokenSource? lifetime = _linkLifetime;
        _linkLifetime = null;
        if (lifetime is not null)
        {
            lifetime.Cancel();
            lifetime.Dispose();
        }

        foreach (PendingCall call in _calls)
        {
            if (call.Phase == CallPhase.HandedOff)
                call.Phase = CallPhase.AwaitingState;
        }

        foreach (OutboundEnvelope envelope in _pendingControl)
            envelope.Return();
        _pendingControl.Clear();
        _acks.Clear();
        _oldestAckTimestamp = null;
        _pendingPingSentAt = 0;
        _hasPendingPing = false;
        _hasPendingPingRtt = false;
        Volatile.Write(ref _connected, 0);
        if (snapshot is not null)
        {
            try { LinkDetached?.Invoke(); }
            catch { }
        }
    }

    private void PublishAuthState()
    {
        Volatile.Write(ref _authState, new AuthSnapshot(_salt, _clockOffsetSeconds));
    }

    // ---------------------------------------------------------------- sending

    private void FlushSends()
    {
        try
        {
            FlushSendsCore();
        }
        finally
        {
            Volatile.Write(ref _queuedCount, _sendQueue.Count);
        }
    }

    private void FlushSendsCore()
    {
        FlushControls();
        if (_pendingControl.Count > 0)
        {
            // Service traffic keeps priority: no new application envelope may overtake an
            // ACK, state reply or state request that is still waiting for outbound space.
            return;
        }

        LinkSnapshot? snapshot = Volatile.Read(ref _linkSnapshot);
        while (snapshot is not null && _sendQueue.Count > 0)
        {
            PendingCall call = _sendQueue[0];
            if (call.Phase != CallPhase.Queued || call.WaitEnded)
            {
                _sendQueue.RemoveAt(0);
                continue;
            }

            if (call.CancelRequested != 0)
            {
                _sendQueue.RemoveAt(0);
                CancelWait(call);
                continue;
            }

            if (_options.TimeProvider.GetTimestamp() >= call.DeadlineTimestamp)
            {
                _sendQueue.RemoveAt(0);
                ExpireWait(call);
                continue;
            }

            // This actor is the only producer. Wait for capacity before assigning IDs or encrypting.
            if (_outbox.Reader.Count >= _options.OutboundCapacity)
                return;

            OutboundEnvelope envelope;
            try
            {
                envelope = BuildCallEnvelope(call, snapshot.Generation);
            }
            catch (Exception error) when (error is InvalidDataException or InvalidOperationException)
            {
                _sendQueue.RemoveAt(0);
                if (call.WasHandedToWriter)
                    EndWaitUncertain(call, new RpcOutcomeUnknownException(call.Method, call.OperationId,
                        "the retry could not be encrypted before an outcome arrived"), "unknown");
                else
                    FailNotSent(call, "the request could not be encrypted: " + error.Message);
                continue;
            }

            if (!_outbox.Writer.TryWrite(envelope))
            {
                envelope.Return();
                return;
            }

            call.NextOuterMessageId = 0;
            call.ForceContainer = false;
            _sendQueue.RemoveAt(0);
            call.Phase = CallPhase.HandedOff;
            call.WasHandedToWriter = true;
            call.ReleaseAdmission(_admission);
        }
    }

    private void FlushControls()
    {
        while (_pendingControl.Count > 0)
        {
            if (!_outbox.Writer.TryWrite(_pendingControl.Peek()))
                return;
            _pendingControl.Dequeue();
        }
    }

    private void EnqueueControl(RentedPayload payload, OutboundKind kind)
    {
        LinkSnapshot? snapshot = Volatile.Read(ref _linkSnapshot);
        if (snapshot is null)
        {
            payload.Return();
            return;
        }

        var envelope = new OutboundEnvelope(snapshot.Generation, payload, kind, null);
        if (_outbox.Writer.TryWrite(envelope))
            return;

        if (_pendingControl.Count >= MaxPendingControl)
        {
            // The writer has been stalled for a whole control backlog. Dropping service frames
            // would silently break ACK and state service, so the link is closed instead and the
            // reconnect re-establishes the session through msgs_state_req.
            envelope.Return();
            DetachLink();
            return;
        }

        _pendingControl.Enqueue(envelope);
    }

    private void FlushAcks()
    {
        while (_acks.Count > 0)
        {
            int count = Math.Min(_acks.Count, MaxAckBatch);
            byte[] body = ServiceCodec.WriteAck(CollectionsMarshal.AsSpan(_acks).Slice(0, count));
            _acks.RemoveRange(0, count);
            RentedPayload payload = EncryptMessage(NextMessageId(contentRelated: false, out int seqNo), seqNo, body);
            EnqueueControl(payload, OutboundKind.Ack);
        }

        _oldestAckTimestamp = null;
    }

    private void FlushDueAcks()
    {
        if (_acks.Count == 0)
            return;
        if (_options.AckCoalescingDelay == TimeSpan.Zero ||
            _acks.Count >= _options.AckFlushThreshold ||
            (_oldestAckTimestamp is { } ts && _options.TimeProvider.GetElapsedTime(ts) >= _options.AckCoalescingDelay))
        {
            FlushAcks();
        }
    }

    private OutboundEnvelope BuildCallEnvelope(PendingCall call, long generation)
    {
        long innerId;
        int seqNo;
        if (call.RequestMessageId == 0)
        {
            innerId = NextMessageId(contentRelated: true, out seqNo);
            call.RequestMessageId = innerId;
            call.SeqNo = seqNo;
        }
        else
        {
            // A re-envelope keeps the inner message id and sequence number; only the outer id is new.
            innerId = call.RequestMessageId;
            seqNo = call.SeqNo;
        }

        _callsByMessageId[innerId] = call;

        RentedPayload payload = default;
        bool piggybackAcks = _options.AckCoalescingDelay > TimeSpan.Zero && _acks.Count > 0 && call.NextOuterMessageId == 0;
        if (piggybackAcks)
        {
            int ackCount = Math.Min(_acks.Count, MaxAckBatch);
            byte[] ackBody = ServiceCodec.WriteAck(CollectionsMarshal.AsSpan(_acks).Slice(0, ackCount));
            int containerBodyLength = checked(4 + 4 + (8 + 4 + 4 + call.Query.Length) + (8 + 4 + 4 + ackBody.Length));
            if (MessageHeaderLength + containerBodyLength + MaxPadding + ExternalHeaderLength <= _options.MaxFrameBytes)
            {
                if (call.OuterMessageId != 0)
                    _callsByOuterId.Remove(call.OuterMessageId);
                long ackId = NextMessageId(contentRelated: false, out int ackSeqNo);
                long outerId = NextMessageId();
                int outerSeqNo = AllocateSeqNo(contentRelated: false);
                call.OuterMessageId = outerId;
                _callsByOuterId[outerId] = call;
                payload = EncryptContainerWithAck(call, ackId, ackSeqNo, ackBody, outerId, outerSeqNo);
                _acks.RemoveRange(0, ackCount);
                _oldestAckTimestamp = _acks.Count == 0 ? null : _options.TimeProvider.GetTimestamp();
            }
            else
            {
                piggybackAcks = false;
            }
        }

        if (!piggybackAcks)
        {
            if (call.ForceContainer)
            {
                if (call.OuterMessageId != 0)
                    _callsByOuterId.Remove(call.OuterMessageId);
                // A msg_container itself is never content-related; only the messages inside it are.
                // A clock correction may have reserved the id so it is proven to sit above the inner
                // message and inside the accepted window; it stays reserved until the write succeeds.
                long outerId = call.NextOuterMessageId;
                if (outerId == 0)
                    outerId = NextMessageId();
                int outerSeqNo = AllocateSeqNo(contentRelated: false);
                call.OuterMessageId = outerId;
                _callsByOuterId[outerId] = call;
                payload = EncryptContainer(call, outerId, outerSeqNo);
            }
            else
            {
                call.OuterMessageId = innerId;
                payload = EncryptMessage(innerId, seqNo, call.Query);
            }
        }

        call.Activity?.SetTag("mtproto.req_msg_id", innerId);
        call.Activity?.SetTag("mtproto.envelope_msg_id", call.OuterMessageId);
        call.Activity?.SetTag("mtproto.link_generation", generation);
        return new OutboundEnvelope(generation, payload, OutboundKind.Call, call);
    }

    private RentedPayload EncryptMessage(long messageId, int seqNo, ReadOnlySpan<byte> body)
    {
        int clearLength = MessageHeaderLength + body.Length;
        if (clearLength + MaxPadding + ExternalHeaderLength > _options.MaxFrameBytes)
            throw new InvalidDataException("The encrypted message would exceed the frame budget.");

        byte[] clear = ArrayPool<byte>.Shared.Rent(clearLength);
        int encryptedLength = MessageCipher.GetEncryptedLength(clearLength);
        byte[] output = ArrayPool<byte>.Shared.Rent(encryptedLength);
        bool succeeded = false;
        try
        {
            Span<byte> clearSpan = clear.AsSpan(0, clearLength);
            var writer = new TlWriter(clearSpan);
            writer.WriteInt64(_salt);
            writer.WriteInt64(_sessionId);
            writer.WriteInt64(messageId);
            writer.WriteInt32(seqNo);
            writer.WriteInt32(body.Length);
            writer.WriteRaw(body);
            if (writer.Written != clearLength)
                throw new InvalidOperationException("TL writer size mismatch for an MTProto message.");
            int written = _cipher.Encrypt(clearSpan, output.AsSpan(0, encryptedLength));
            succeeded = true;
            return new RentedPayload(output, written);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(clear.AsSpan(0, clearLength));
            ArrayPool<byte>.Shared.Return(clear);
            if (!succeeded)
            {
                CryptographicOperations.ZeroMemory(output.AsSpan(0, encryptedLength));
                ArrayPool<byte>.Shared.Return(output);
            }
        }
    }

    private RentedPayload EncryptContainer(PendingCall call, long outerId, int outerSeqNo)
    {
        int bodyLength = checked(4 + 4 + 8 + 4 + 4 + call.Query.Length);
        byte[] body = ArrayPool<byte>.Shared.Rent(bodyLength);
        try
        {
            Span<byte> bodySpan = body.AsSpan(0, bodyLength);
            var writer = new TlWriter(bodySpan);
            writer.WriteUInt32(SessionService.ContainerId);
            writer.WriteInt32(1);
            writer.WriteInt64(call.RequestMessageId);
            writer.WriteInt32(call.SeqNo);
            writer.WriteInt32(call.Query.Length);
            writer.WriteRaw(call.Query);
            if (writer.Written != bodyLength)
                throw new InvalidOperationException("TL writer size mismatch for a msg_container.");
            return EncryptMessage(outerId, outerSeqNo, bodySpan);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(body.AsSpan(0, bodyLength));
            ArrayPool<byte>.Shared.Return(body);
        }
    }

    private RentedPayload EncryptContainerWithAck(PendingCall call, long ackId, int ackSeqNo, ReadOnlySpan<byte> ackBody,
        long outerId, int outerSeqNo)
    {
        int bodyLength = checked(4 + 4 + (8 + 4 + 4 + call.Query.Length) + (8 + 4 + 4 + ackBody.Length));
        byte[] body = ArrayPool<byte>.Shared.Rent(bodyLength);
        try
        {
            Span<byte> bodySpan = body.AsSpan(0, bodyLength);
            var writer = new TlWriter(bodySpan);
            writer.WriteUInt32(SessionService.ContainerId);
            writer.WriteInt32(2);
            writer.WriteInt64(call.RequestMessageId);
            writer.WriteInt32(call.SeqNo);
            writer.WriteInt32(call.Query.Length);
            writer.WriteRaw(call.Query);
            writer.WriteInt64(ackId);
            writer.WriteInt32(ackSeqNo);
            writer.WriteInt32(ackBody.Length);
            writer.WriteRaw(ackBody);
            if (writer.Written != bodyLength)
                throw new InvalidOperationException("TL writer size mismatch for a msg_container with msgs_ack.");
            return EncryptMessage(outerId, outerSeqNo, bodySpan);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(body.AsSpan(0, bodyLength));
            ArrayPool<byte>.Shared.Return(body);
        }
    }

    /// <summary>Monotonic message id with the server clock offset, and the matching sequence number.</summary>
    private long NextMessageId(bool contentRelated, out int seqNo)
    {
        long id = NextMessageId();
        seqNo = AllocateSeqNo(contentRelated);
        return id;
    }

    /// <summary>
    /// Monotonic message id with the server clock offset. The floor only moves forward, so an id
    /// is never reused; a rejected clock epoch is restarted through <see cref="TryAllocateMessageId"/>.
    /// </summary>
    private long NextMessageId()
    {
        long candidate = CandidateMessageId();
        _lastSentMessageId = Math.Max(_lastSentMessageId + 4, candidate);
        RememberSentId(_lastSentMessageId);
        return _lastSentMessageId;
    }

    /// <summary>
    /// Remembers the ids handed out most recently. A clock correction may lower the monotonic
    /// floor, and it must stay above every id the server could already have accepted; the ring
    /// proves which of the newest ids that is.
    /// </summary>
    private void RememberSentId(long messageId)
    {
        _recentMessageIds[_recentNext] = messageId;
        _recentNext = (_recentNext + 1) % _recentMessageIds.Length;
        if (_recentCount < _recentMessageIds.Length)
            _recentCount++;
    }

    /// <summary>
    /// The newest recent id at or below the given bound, or zero when every recent id is above
    /// it. Such an id may already have been accepted, so a fresh id must stay above it.
    /// </summary>
    private long NewestRecentIdAtOrBelow(long maxId)
    {
        long newest = 0;
        for (int index = 0; index < _recentCount; index++)
        {
            long candidate = _recentMessageIds[index];
            if (candidate <= maxId && candidate > newest)
                newest = candidate;
        }

        return newest;
    }

    /// <summary>The highest id the server accepts for the given server time.</summary>
    private static long MaxMessageId(long serverSeconds) =>
        ((serverSeconds + MessageIdFutureSeconds) << 32) | MessageIdFractionMask;

    /// <summary>The id the corrected clock alone would produce, before the monotonic floor.</summary>
    private long CandidateMessageId()
    {
        long utcTicks = _options.TimeProvider.GetUtcNow().UtcTicks - DateTime.UnixEpoch.Ticks;
        long seconds = utcTicks / TimeSpan.TicksPerSecond + _clockOffsetSeconds;
        long fraction = ((utcTicks % TimeSpan.TicksPerSecond) << 32) / TimeSpan.TicksPerSecond;
        return (seconds << 32) | Math.Max(4, fraction & ~3L);
    }

    /// <summary>
    /// Sequence number for the next message. Non-content-related messages quote the current
    /// content count, so the counter is advanced only by content-related messages.
    /// </summary>
    private int AllocateSeqNo(bool contentRelated)
    {
        if (_contentCount >= int.MaxValue / 2)
            throw new InvalidOperationException("The session content-related sequence counter is exhausted.");

        return contentRelated ? 2 * _contentCount++ + 1 : 2 * _contentCount;
    }

    /// <summary>
    /// Allocates a message id that is inside the server's accepted window after a clock
    /// correction. The monotonic floor is lowered only when every id at or above it lies above
    /// the upper bound. The restart point stays above every id the server could already have
    /// accepted; when the recent history proves that no id was ever inside the window, the
    /// window itself is unused and a fresh id may start there.
    /// </summary>
    /// <param name="serverSeconds">Corrected server time in seconds.</param>
    /// <param name="aboveId">The new id must be greater than this one, for example the wrapped inner message.</param>
    private bool TryAllocateMessageId(long serverSeconds, long aboveId, out long id)
    {
        long maxId = MaxMessageId(serverSeconds);
        if (_lastSentMessageId > maxId)
        {
            // Every id above the floor is outside the accepted window, so the server rejected it.
            // Restart above the newest id that may have been accepted, or at the window start when
            // the complete recent history shows that no id was ever inside the window.
            long accepted = NewestRecentIdAtOrBelow(maxId);
            if (accepted == 0 && _recentCount >= _recentMessageIds.Length)
            {
                // Older ids fell out of the ring, so an accepted id cannot be ruled out.
                id = 0;
                return false;
            }

            _lastSentMessageId = Math.Max((serverSeconds << 32) - 4, accepted);
        }

        long next = Math.Max(_lastSentMessageId + 4, Math.Max(aboveId + 4, CandidateMessageId()));
        while (IsRecentId(next) && next + 8 <= maxId)
            next += 4;
        if (next + 4 > maxId)
        {
            // No room left for the container id that must exceed the inner message.
            id = 0;
            return false;
        }

        _lastSentMessageId = next;
        RememberSentId(next);
        id = next;
        return true;
    }

    /// <summary>True when the id was handed out recently, so it must not be sent again.</summary>
    private bool IsRecentId(long messageId)
    {
        for (int index = 0; index < _recentCount; index++)
        {
            if (_recentMessageIds[index] == messageId)
                return true;
        }

        return false;
    }

    /// <summary>Corrected server time in seconds, including the last clock correction.</summary>
    private long ServerSecondsNow() =>
        _options.TimeProvider.GetUtcNow().ToUnixTimeSeconds() + _clockOffsetSeconds;

    private void SendStateRequests()
    {
        List<long> pending = [];
        foreach (PendingCall call in _calls)
        {
            if (call.Phase == CallPhase.AwaitingState && !call.WaitEnded && call.RequestMessageId != 0)
                pending.Add(call.RequestMessageId);
        }

        const int batchSize = 64;
        for (int offset = 0; offset < pending.Count; offset += batchSize)
        {
            long[] ids = pending.GetRange(offset, Math.Min(batchSize, pending.Count - offset)).ToArray();
            long requestId = NextMessageId(contentRelated: false, out int seqNo);
            RentedPayload payload = EncryptMessage(requestId, seqNo, SessionService.WriteMsgsStateReq(ids));
            _stateRequests[requestId] = ids;
            _stateRequestOrder.Enqueue(requestId);
            while (_stateRequestOrder.Count > MaxStateRequestBatches)
                _stateRequests.Remove(_stateRequestOrder.Dequeue());
            EnqueueControl(payload, OutboundKind.StateRequest);
        }
    }

    // --------------------------------------------------------------- receiving

    private bool OnFrame(FrameCommand command)
    {
        if (command.Generation != Volatile.Read(ref _linkGeneration))
        {
            command.Frame.Dispose();
            return true;
        }

        ReadOnlyMemory<byte> memory = command.Frame.Memory;
        try
        {
            int plaintextLength = MessageCipher.GetDecryptedLength(memory.Length);
            byte[] plaintext = ArrayPool<byte>.Shared.Rent(plaintextLength);
            try
            {
                Span<byte> plainSpan = plaintext.AsSpan(0, plaintextLength);
                _cipher.Decrypt(memory.Span, plainSpan);
                _hasPendingPing = false;
                _pendingPingSentAt = 0;
                ProcessPlaintext(plainSpan);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext.AsSpan(0, plaintextLength));
                ArrayPool<byte>.Shared.Return(plaintext);
            }
        }
        catch (Exception error) when (error is InvalidDataException or CryptographicException)
        {
            if (Volatile.Read(ref _linkSnapshot) is not null)
                DetachLink();
        }
        finally
        {
            command.Frame.Dispose();
        }

        if (_options.AckCoalescingDelay == TimeSpan.Zero || _acks.Count >= _options.AckFlushThreshold)
            FlushAcks();
        FlushSends();
        return true;
    }

    private void ProcessPlaintext(ReadOnlySpan<byte> plaintext)
    {
        if (plaintext.Length < MessageHeaderLength + 4)
            throw new InvalidDataException("MTProto plaintext is too short.");

        var reader = new TlReader(plaintext);
        _ = reader.ReadInt64(); // salt: the authenticated salt is taken from service messages only
        long sessionId = reader.ReadInt64();
        if (sessionId != _sessionId)
            throw new InvalidDataException("Unexpected MTProto session id.");
        long messageId = reader.ReadInt64();
        int seqNo = reader.ReadInt32();
        int length = reader.ReadInt32();
        if (length < 4 || (length & 3) != 0 || length > reader.Remaining)
            throw new InvalidDataException("Invalid MTProto message length.");
        ReadOnlySpan<byte> body = reader.ReadRaw(length);
        int padding = reader.Remaining;
        if (padding is < MinPadding or > MaxPadding || (padding & 3) != 0)
            throw new InvalidDataException("Invalid MTProto padding.");

        ValidateServerMessage(messageId, seqNo, allowClockSkew: IsClockCorrectionNotification(body));
        if ((seqNo & 1) != 0)
            Ack(messageId);
        if (!MarkSeen(messageId))
            return;
        ParsePayload(messageId, seqNo, body, allowContainer: true, gzipDepth: 0);
    }

    private void ValidateServerMessage(long messageId, int seqNo, bool allowClockSkew)
    {
        if ((messageId & 1) == 0)
            throw new InvalidDataException("Server message id must be odd.");
        if (!allowClockSkew)
        {
            long serverSeconds = messageId >> 32;
            long localSeconds = ServerSecondsNow();
            if (serverSeconds - localSeconds is < -MessageIdPastSeconds or > MessageIdFutureSeconds)
                throw new InvalidDataException("Server message id is outside the accepted time window.");
        }

        if (seqNo < 0)
            throw new InvalidDataException("Negative server sequence number.");
    }

    /// <summary>
    /// True for a <c>bad_msg_notification</c> with code 16 or 17 that names one of our own sends
    /// that already reached the writer. Such a notification is the only message allowed to arrive
    /// outside the ordinary server-time window: it carries the server time that has to replace our
    /// wrong clock. A correlation that never reached the writer cannot prove the server saw a
    /// wrong clock, so everything else, including notifications about unknown message ids, stays
    /// subject to the ordinary check.
    /// </summary>
    private bool IsClockCorrectionNotification(ReadOnlySpan<byte> body)
    {
        if (body.Length != BadMsgNotificationLength)
            return false;
        if (BinaryPrimitives.ReadUInt32LittleEndian(body) != SessionService.BadMsgNotificationId)
            return false;
        int code = BinaryPrimitives.ReadInt32LittleEndian(body[16..]);
        if (code is not (16 or 17))
            return false;
        long badMessageId = BinaryPrimitives.ReadInt64LittleEndian(body[4..]);
        return FindByMessageId(badMessageId) is { } call
            && call.Phase is CallPhase.HandedOff or CallPhase.AwaitingState;
    }

    private bool MarkSeen(long messageId)
    {
        if (!_seenIds.Add(messageId))
            return false;
        _seenOrder.Enqueue(messageId);
        while (_seenOrder.Count > MaxSeenMessages)
            _seenIds.Remove(_seenOrder.Dequeue());
        return true;
    }

    private void Ack(long messageId)
    {
        if (_acks.Count < MaxSeenMessages)
        {
            if (_acks.Count == 0)
                _oldestAckTimestamp = _options.TimeProvider.GetTimestamp();
            _acks.Add(messageId);
        }
    }

    private void ParsePayload(long messageId, int seqNo, ReadOnlySpan<byte> body, bool allowContainer, int gzipDepth)
    {
        if (body.Length < 4)
            throw new InvalidDataException("A TL message body is shorter than its constructor.");
        uint constructor = BinaryPrimitives.ReadUInt32LittleEndian(body);
        switch (constructor)
        {
            case SessionService.ContainerId:
                ParseContainer(messageId, body, allowContainer);
                return;
            case SessionService.RpcResultId:
                ParseRpcResult(body);
                return;
            case SessionService.AckId:
                return;
            case SessionService.GzipPackedId:
                ParseGzip(messageId, seqNo, body, gzipDepth);
                return;
            case SessionService.BadMsgNotificationId:
            case SessionService.BadServerSaltId:
                OnBadMessage(body, constructor, messageId);
                return;
            case SessionService.NewSessionCreatedId:
                OnNewSessionCreated(body);
                return;
            case SessionService.MsgsStateReqId:
                OnMsgsStateRequest(body, messageId);
                return;
            case SessionService.MsgsStateInfoId:
                OnMsgsStateInfo(body);
                return;
            case SessionService.MsgsAllInfoId:
                OnMsgsAllInfo(body);
                return;
            case SessionService.MsgResendReqId:
                OnResendRequest(body);
                return;
            case SessionService.PongId:
                OnPong(body);
                return;
            case SessionService.MsgDetailedInfoId:
            case SessionService.MsgNewDetailedInfoId:
            case SessionService.FutureSaltsId:
            case SessionService.RpcErrorId:
            case SessionService.RpcAnswerUnknownId:
            case SessionService.RpcAnswerDroppedRunningId:
            case SessionService.RpcAnswerDroppedId:
            case SessionService.DestroySessionOkId:
            case SessionService.DestroySessionNoneId:
            case SessionService.HttpWaitId:
                return;
            default:
                EmitIncoming(new MtIncomingMessage(messageId, seqNo, body.ToArray()));
                return;
        }
    }

    private void ParseContainer(long containerId, ReadOnlySpan<byte> body, bool allowContainer)
    {
        if (!allowContainer)
            throw new InvalidDataException("Nested msg_container is not allowed.");

        var reader = new TlReader(body);
        _ = reader.ReadUInt32();
        int count = reader.ReadCount(16);
        if (count > MaxMessagesPerFrame)
            throw new InvalidDataException("A msg_container carries too many messages.");
        for (int index = 0; index < count; index++)
        {
            ReadOnlySpan<byte> inner = ServiceCodec.ReadContainerMessage(ref reader, out long innerId, out int innerSeq);
            if (innerId >= containerId)
                throw new InvalidDataException("Container message id must be below the container id.");
            if ((innerSeq & 1) != 0)
                Ack(innerId);
            if (!MarkSeen(innerId))
                continue;
            ParsePayload(innerId, innerSeq, inner, allowContainer: false, gzipDepth: 0);
        }

        reader.RequireEnd();
    }

    private void ParseGzip(long messageId, int seqNo, ReadOnlySpan<byte> body, int gzipDepth)
    {
        if (gzipDepth >= SessionService.MaxGzipDepth)
            throw new InvalidDataException("gzip_packed is nested too deeply.");
        var reader = new TlReader(body);
        _ = reader.ReadUInt32();
        byte[] packed = reader.ReadBytes();
        reader.RequireEnd();
        byte[] unpacked = SessionService.Inflate(packed, _options.MaxFrameBytes);
        try
        {
            ParsePayload(messageId, seqNo, unpacked, allowContainer: true, gzipDepth + 1);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(unpacked);
        }
    }

    private void ParseRpcResult(ReadOnlySpan<byte> body)
    {
        var reader = new TlReader(body);
        _ = reader.ReadUInt32();
        long requestId = reader.ReadInt64();
        ReadOnlySpan<byte> result = reader.ReadRaw(reader.Remaining);
        Settle(requestId, result);
    }

    private void OnBadMessage(ReadOnlySpan<byte> body, uint constructor, long notificationId)
    {
        var reader = new TlReader(body);
        _ = reader.ReadUInt32();
        long badMessageId = reader.ReadInt64();
        _ = reader.ReadInt32(); // bad_msg_seqno
        int code = reader.ReadInt32();
        long? newSalt = null;
        if (constructor == SessionService.BadServerSaltId)
            newSalt = reader.ReadInt64();
        reader.RequireEnd();

        if (code == 48 && newSalt is long salt)
        {
            _salt = salt;
            PublishAuthState();
        }

        PendingCall? call = FindByMessageId(badMessageId);
        switch (code)
        {
            case 16:
            case 17:
                if (call is not null)
                    OnClockRejection(call, badMessageId, notificationId, code);
                break;
            case 18:
                Reenvelope(call, "msg_id low bits");
                break;
            case 19:
                Reenvelope(call, "repeated container id");
                break;
            case 20:
                FailUnknown(call, "the server cannot prove whether the request was executed");
                break;
            case 32:
            case 33:
            case 34:
            case 35:
                Reenvelope(call, "sequence number rejected (" + code + ")");
                break;
            case 48:
                if (call is not null)
                {
                    call.ForceContainer = true;
                    Reenvelope(call, "bad server salt");
                }

                break;
            case 64:
                Reenvelope(call, "invalid container");
                break;
            default:
                FailUnknown(call, "unhandled bad_msg_notification " + code);
                break;
        }
    }

    /// <summary>
    /// Applies a time rejection (code 16 or 17) to the one call the notification names. The clock
    /// is corrected from the authenticated notification, then the envelope is rebuilt with ids that
    /// are valid on the corrected clock; the application call, its sequence number and its
    /// <c>req_msg_id</c> correlation survive the rebuild.
    /// </summary>
    /// <remarks>
    /// A notification that names the inner message rejects that message, so the retry needs a new
    /// <c>req_msg_id</c>; a notification that names the container rejects only the container, so
    /// the inner id is carried into a fresh container. When the corrected clock cannot place a
    /// container above the existing inner id, the inner id is kept and the outcome is reported as
    /// unknown: the inner may already have run before the correction, and the authenticated
    /// rejection proves nothing about it.
    /// </remarks>
    /// <param name="call">The call whose send the notification rejects.</param>
    /// <param name="badMessageId">The inner or outer id the server rejected.</param>
    /// <param name="notificationId">The authenticated server message id that carries the server clock.</param>
    /// <param name="code">The notification code: 16 (too low) or 17 (too high).</param>
    private void OnClockRejection(PendingCall call, long badMessageId, long notificationId, int code)
    {
        if (call.Phase is not (CallPhase.HandedOff or CallPhase.AwaitingState))
            return;
        AdjustClock(notificationId);
        if (call.WaitEnded)
            return;

        if (call.ProtocolRetries >= MaxProtocolRetries)
        {
            FailUnknown(call, "protocol re-enveloping limit reached: bad_msg_notification " + code);
            return;
        }

        long serverSeconds = ServerSecondsNow();
        long innerId = call.RequestMessageId;
        bool outerRejected = badMessageId == call.OuterMessageId && badMessageId != call.RequestMessageId;
        long outerId;

        if (outerRejected)
        {
            // The container was rejected before its contents were processed, so the inner message
            // itself is not proven bad: the protocol allows carrying it in a fresh container. That
            // stays valid only while the corrected clock can place the inner and a container above
            // it inside the accepted window. Otherwise the inner keeps its id: it may already have
            // been executed before the correction, and the authenticated rejection names only the
            // container, so no safe continuation exists.
            if (!TryAllocateMessageId(serverSeconds, innerId, out outerId))
            {
                FailUnknown(call,
                    "the corrected clock leaves no container id above the rejected request, and its execution cannot be ruled out");
                return;
            }
        }
        else
        {
            // The notification names the message itself, so that id is definitively rejected:
            // the retry needs a fresh req_msg_id, which is what later settles the result.
            if (!TryAllocateMessageId(serverSeconds, 0, out innerId))
            {
                FailUnknown(call, "no message id fits the corrected server clock");
                return;
            }

            ReplaceRequestId(call, innerId);
            if (!TryAllocateMessageId(serverSeconds, innerId, out outerId))
            {
                FailUnknown(call, "no container id fits above the corrected request id");
                return;
            }
        }

        call.NextOuterMessageId = outerId;
        call.ProtocolRetries++;
        call.ForceContainer = true;
        QueueCall(call);
        call.Activity?.AddEvent(new ActivityEvent("mtproto.reenvelope",
            tags: new ActivityTagsCollection
            {
                ["reason"] = "bad_msg_notification " + code,
                ["attempt"] = call.ProtocolRetries,
            }));
    }

    /// <summary>Moves the call's correlation to the id that the retry will actually carry.</summary>
    private void ReplaceRequestId(PendingCall call, long innerId)
    {
        if (call.RequestMessageId != 0)
            _callsByMessageId.Remove(call.RequestMessageId);
        call.RequestMessageId = innerId;
        _callsByMessageId[innerId] = call;
    }

    private void AdjustClock(long notificationId)
    {
        long serverSeconds = notificationId >> 32;
        _clockOffsetSeconds += serverSeconds - ServerSecondsNow();
        PublishAuthState();
    }

    private PendingCall? FindByMessageId(long messageId) =>
        _callsByMessageId.TryGetValue(messageId, out PendingCall? call)
            ? call
            : _callsByOuterId.GetValueOrDefault(messageId);

    private void OnNewSessionCreated(ReadOnlySpan<byte> body)
    {
        var reader = new TlReader(body);
        _ = reader.ReadUInt32();
        long firstMessageId = reader.ReadInt64();
        _ = reader.ReadInt64(); // unique_id
        long salt = reader.ReadInt64();
        reader.RequireEnd();
        _salt = salt;
        PublishAuthState();
        Emit(MtSessionGap.NewSession(firstMessageId));
    }

    private void OnPong(ReadOnlySpan<byte> body)
    {
        if (body.Length != 20)
            return;
        var reader = new TlReader(body);
        _ = reader.ReadUInt32();
        _ = reader.ReadInt64(); // msg_id
        long pingId = reader.ReadInt64();
        if (!_hasPendingPingRtt || pingId != _pendingPingId)
            return;

        _hasPendingPingRtt = false;
        TimeSpan sample = _options.TimeProvider.GetElapsedTime(_pendingPingRttAt);
        if (sample < TimeSpan.Zero)
            return;

        long sampleTicks = sample.Ticks;
        long previous = Volatile.Read(ref _smoothedRttTicks);
        long next = previous < 0
            ? sampleTicks
            : (previous * 3 + sampleTicks) / 4;
        Volatile.Write(ref _smoothedRttTicks, next);
    }

    private void OnMsgsStateRequest(ReadOnlySpan<byte> body, long requestMessageId)
    {
        var reader = new TlReader(body);
        _ = reader.ReadUInt32();
        if (reader.ReadUInt32() != SessionService.VectorId)
            throw new InvalidDataException("Invalid msgs_state_req vector.");
        int count = reader.ReadCount(8);
        if (count > 8192)
            throw new InvalidDataException("Too many IDs in msgs_state_req.");
        byte[] info = new byte[count];
        for (int index = 0; index < count; index++)
        {
            long messageId = reader.ReadInt64();
            info[index] = _seenIds.Contains(messageId) ? (byte)4 : (byte)1;
        }

        reader.RequireEnd();
        RentedPayload payload = EncryptMessage(NextMessageId(contentRelated: false, out int seqNo), seqNo,
            SessionService.WriteMsgsStateInfo(requestMessageId, info));
        EnqueueControl(payload, OutboundKind.StateInfo);
    }

    private void OnMsgsStateInfo(ReadOnlySpan<byte> body)
    {
        var reader = new TlReader(body);
        _ = reader.ReadUInt32();
        long requestId = reader.ReadInt64();
        byte[] info = reader.ReadBytes();
        reader.RequireEnd();
        if (!_stateRequests.Remove(requestId, out long[]? ids))
            return;
        ApplyStateInfo(ids, info);
    }

    private void OnMsgsAllInfo(ReadOnlySpan<byte> body)
    {
        var reader = new TlReader(body);
        _ = reader.ReadUInt32();
        if (reader.ReadUInt32() != SessionService.VectorId)
            throw new InvalidDataException("Invalid msgs_all_info vector.");
        int count = reader.ReadCount(8);
        if (count > 8192)
            throw new InvalidDataException("Too many IDs in msgs_all_info.");
        long[] ids = new long[count];
        for (int index = 0; index < count; index++)
            ids[index] = reader.ReadInt64();
        byte[] info = reader.ReadBytes();
        reader.RequireEnd();
        ApplyStateInfo(ids, info);
    }

    private void ApplyStateInfo(long[] ids, ReadOnlySpan<byte> info)
    {
        if (ids.Length != info.Length)
            throw new InvalidDataException("The status count does not match the requested message IDs.");
        for (int index = 0; index < ids.Length; index++)
        {
            if (!_callsByMessageId.TryGetValue(ids[index], out PendingCall? call) || call.WaitEnded)
                continue;
            int status = info[index] & 0x07;
            switch (status)
            {
                case 1:
                    FailUnknown(call, "the server no longer knows the request");
                    break;
                case 2:
                    Reenvelope(call, "msgs_state_info says certainly not received");
                    break;
                case 4:
                    call.Phase = CallPhase.HandedOff;
                    break;
                case 3:
                    break;
                default:
                    break;
            }
        }
    }

    private void OnResendRequest(ReadOnlySpan<byte> body)
    {
        var reader = new TlReader(body);
        _ = reader.ReadUInt32();
        _ = reader.ReadUInt32(); // vector constructor
        int count = reader.ReadCount(8);
        for (int index = 0; index < count; index++)
        {
            long messageId = reader.ReadInt64();
            PendingCall? call = FindByMessageId(messageId);
            if (call is not null)
                Reenvelope(call, "msg_resend_req");
        }

        reader.RequireEnd();
    }

    // ------------------------------------------------------------- settlement

    private void Settle(long requestMessageId, ReadOnlySpan<byte> result)
    {
        if (!_callsByMessageId.TryGetValue(requestMessageId, out PendingCall? call))
        {
            return;
        }

        object? value = null;
        Exception? error = null;
        try
        {
            value = SessionService.DecodeRpcResult(result, call.Decode, _options.MaxFrameBytes);
        }
        catch (Exception failure)
        {
            error = failure;
        }

        bool late = call.WaitEnded;
        RemoveCall(call);
        call.DisposeRegistration();
        if (!late)
        {
            call.WaitEnded = true;
            if (error is null)
                call.Completion.TrySetResult(value);
            else
                call.Completion.TrySetException(error);
        }
        else if (error is InvalidDataException)
        {
            Emit(MtSessionGap.LateDecodeFailed(call.OperationId, call.Method, requestMessageId));
        }

        call.SetOutcome(error is null ? (late ? "late_result" : "result") : "error");
        Emit(new MtResult(call.OperationId, call.Method, requestMessageId, late, value, error));
    }

    private void Reenvelope(PendingCall? call, string reason)
    {
        if (call is null || call.WaitEnded || call.Phase == CallPhase.Settled)
            return;
        if (call.ProtocolRetries >= MaxProtocolRetries)
        {
            FailUnknown(call, "protocol re-enveloping limit reached: " + reason);
            return;
        }

        call.ProtocolRetries++;
        call.ForceContainer = true;
        QueueCall(call);
        call.Activity?.AddEvent(new ActivityEvent("mtproto.reenvelope",
            tags: new ActivityTagsCollection { ["reason"] = reason, ["attempt"] = call.ProtocolRetries }));
    }

    /// <summary>
    /// Puts a call back in front of the send queue. Repeated or duplicated service notices can
    /// name a send that is already waiting, so the call is never queued twice: a duplicate entry
    /// would hand the same request to the writer twice.
    /// </summary>
    private void QueueCall(PendingCall call)
    {
        call.Phase = CallPhase.Queued;
        if (!_sendQueue.Contains(call))
            _sendQueue.Insert(0, call);
    }

    private void FailNotSent(PendingCall call, string reason)
    {
        RemoveCall(call);
        call.DisposeRegistration();
        if (!call.WaitEnded)
        {
            call.WaitEnded = true;
            call.Completion.TrySetException(new RpcNotSentException(call.Method, call.OperationId, reason,
                call.UserToken));
        }

        call.SetOutcome("not_sent");
    }

    private void FailUnknown(PendingCall? call, string reason)
    {
        if (call is null)
            return;
        if (call.WaitEnded && call.RetentionTracked)
            Emit(MtSessionGap.LateEvicted(call.OperationId, call.Method, call.RequestMessageId));
        RemoveCall(call);
        call.DisposeRegistration();
        if (!call.WaitEnded)
        {
            call.WaitEnded = true;
            call.Completion.TrySetException(new RpcOutcomeUnknownException(call.Method, call.OperationId, reason));
        }

        call.SetOutcome("unknown");
    }

    /// <summary>Ends the caller's wait but keeps tracking the request for one late result.</summary>
    private void EndWaitUncertain(PendingCall call, Exception error, string outcome)
    {
        call.WaitEnded = true;
        call.Completion.TrySetException(error);
        if (!call.RetentionTracked)
        {
            call.RetentionTracked = true;
            call.RetentionTimestamp = _options.TimeProvider.GetTimestamp() + RetentionTicks();
            _late.Add(call);
        }

        call.SetOutcome(outcome);
    }

    private long RetentionTicks()
    {
        double ticks = _options.LateResultRetention.TotalSeconds * _options.TimeProvider.TimestampFrequency;
        return ticks >= long.MaxValue / 2 ? long.MaxValue / 2 : (long)ticks;
    }

    private void RemoveCall(PendingCall call)
    {
        if (!_calls.Remove(call))
        {
            call.Phase = CallPhase.Settled;
            return;
        }

        if (call.RequestMessageId != 0)
            _callsByMessageId.Remove(call.RequestMessageId);
        if (call.OuterMessageId != 0)
            _callsByOuterId.Remove(call.OuterMessageId);
        _late.Remove(call);
        call.Phase = CallPhase.Settled;
    }

    // ------------------------------------------------------ deadlines, cancel

    private void ApplyCancellations()
    {
        if (_calls.Count == 0)
            return;
        List<PendingCall>? canceled = null;
        foreach (PendingCall call in _calls)
        {
            if (Volatile.Read(ref call.CancelRequested) != 0 && !call.WaitEnded)
                (canceled ??= []).Add(call);
        }

        if (canceled is null)
            return;
        foreach (PendingCall call in canceled)
        {
            if (call.Phase == CallPhase.Queued)
                _sendQueue.Remove(call);
            CancelWait(call);
        }
    }

    private void ApplyDeadlines()
    {
        if (_calls.Count == 0)
            return;
        long now = _options.TimeProvider.GetTimestamp();
        List<PendingCall>? expired = null;
        foreach (PendingCall call in _calls)
        {
            if (!call.WaitEnded && now >= call.DeadlineTimestamp)
                (expired ??= []).Add(call);
        }

        if (expired is null)
            return;
        foreach (PendingCall call in expired)
        {
            if (call.Phase == CallPhase.Queued)
                _sendQueue.Remove(call);
            ExpireWait(call);
        }
    }

    private void CancelWait(PendingCall call)
    {
        if (call.WasHandedToWriter)
            EndWaitUncertain(call,
                new OperationCanceledException("The caller canceled after the request was handed to the writer.",
                    call.UserToken), "canceled_late");
        else
            FailNotSent(call, "the caller canceled before the request was handed to the writer");
    }

    private void ExpireWait(PendingCall call)
    {
        if (call.WasHandedToWriter)
            EndWaitUncertain(call, new RpcOutcomeUnknownException(call.Method, call.OperationId,
                "the deadline expired before an outcome arrived"), "deadline_unknown");
        else
            FailNotSent(call, "the deadline expired before the request was handed to the writer");
    }

    private void EvictLateResults()
    {
        if (_late.Count == 0)
            return;
        long now = _options.TimeProvider.GetTimestamp();
        for (int index = _late.Count - 1; index >= 0; index--)
        {
            PendingCall call = _late[index];
            if (call.Phase == CallPhase.Settled)
            {
                _late.RemoveAt(index);
                continue;
            }

            if (now < call.RetentionTimestamp && _late.Count <= MaxLateResults)
                continue;

            _late.RemoveAt(index);
            RemoveCall(call);
            call.DisposeRegistration();
            Emit(MtSessionGap.LateEvicted(call.OperationId, call.Method, call.RequestMessageId));
        }
    }

    private void FailRemainingCalls()
    {
        foreach (PendingCall call in _calls.ToArray())
        {
            bool notSent = !call.WasHandedToWriter;
            RemoveCall(call);
            call.DisposeRegistration();
            if (!call.WaitEnded)
            {
                call.WaitEnded = true;
                Exception error = notSent
                    ? new RpcNotSentException(call.Method, call.OperationId,
                        "the session was disposed before the request was handed to the writer")
                    : new RpcOutcomeUnknownException(call.Method, call.OperationId,
                        "the session was disposed before an outcome arrived");
                call.Completion.TrySetException(error);
            }

            call.SetOutcome(notSent ? "not_sent" : "unknown");
        }
    }
}
