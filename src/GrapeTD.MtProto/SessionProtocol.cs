using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Diagnostics;
using System.Runtime.InteropServices;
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
    private readonly Queue<OutboundEnvelope> _pendingControl = new();
    private readonly HashSet<long> _seenIds = [];
    private readonly Queue<long> _seenOrder = new();
    private readonly List<long> _acks = [];
    private readonly Dictionary<long, long[]> _stateRequests = [];
    private readonly Queue<long> _stateRequestOrder = new();

    private int _queuedCount;
    private long _salt;
    private long _clockOffsetSeconds;
    private long _lastSentMessageId;
    private int _contentCount;
    private long _nextOperationId;
    private bool _stopping;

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
        _sendQueue.Add(call);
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
        FlushSends();
        return true;
    }

    private bool OnWriteCompleted(WriteCompletedCommand command)
    {
        if (command.Generation != Volatile.Read(ref _linkGeneration))
            return true;

        if (command.Error is not null)
        {
            // A failed write always closes the link; do not wait for the reader to discover it.
            if (Volatile.Read(ref _linkSnapshot) is not null)
                DetachLink();
            return true;
        }

        command.Envelope.Call?.Activity?.AddEvent(new ActivityEvent("mtproto.sent"));
        FlushSends();
        return true;
    }

    private bool OnLinkFailed(LinkFailedCommand command)
    {
        if (command.Generation != Volatile.Read(ref _linkGeneration))
            return true;
        if (Volatile.Read(ref _linkSnapshot) is null)
            return true;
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
            CryptographicOperations.ZeroMemory(envelope.Payload);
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
        Volatile.Write(ref _connected, 0);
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
            CryptographicOperations.ZeroMemory(envelope.Payload);
        _pendingControl.Clear();
        _acks.Clear();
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
                FailNotSent(call, "the caller canceled before the request was handed to the writer");
                continue;
            }

            if (_options.TimeProvider.GetTimestamp() >= call.DeadlineTimestamp)
            {
                _sendQueue.RemoveAt(0);
                FailNotSent(call, "the deadline expired before the request was handed to the writer");
                continue;
            }

            OutboundEnvelope envelope;
            try
            {
                envelope = BuildCallEnvelope(call, snapshot.Generation);
            }
            catch (Exception error) when (error is InvalidDataException or InvalidOperationException)
            {
                _sendQueue.RemoveAt(0);
                FailNotSent(call, "the request could not be encrypted: " + error.Message);
                continue;
            }

            if (!_outbox.Writer.TryWrite(envelope))
                return;

            _sendQueue.RemoveAt(0);
            call.Phase = CallPhase.HandedOff;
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

    private void EnqueueControl(byte[] payload, OutboundKind kind)
    {
        LinkSnapshot? snapshot = Volatile.Read(ref _linkSnapshot);
        if (snapshot is null)
        {
            CryptographicOperations.ZeroMemory(payload);
            return;
        }

        var envelope = new OutboundEnvelope(snapshot.Generation, payload, kind, null);
        if (!_outbox.Writer.TryWrite(envelope))
            _pendingControl.Enqueue(envelope);
    }

    private void FlushAcks()
    {
        while (_acks.Count > 0)
        {
            int count = Math.Min(_acks.Count, MaxAckBatch);
            byte[] body = ServiceCodec.WriteAck(CollectionsMarshal.AsSpan(_acks).Slice(0, count));
            _acks.RemoveRange(0, count);
            byte[] payload = EncryptMessage(NextMessageId(contentRelated: false, out int seqNo), seqNo, body);
            EnqueueControl(payload, OutboundKind.Ack);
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

        byte[] payload;
        if (call.ForceContainer)
        {
            call.ForceContainer = false;
            if (call.OuterMessageId != 0)
                _callsByOuterId.Remove(call.OuterMessageId);
            // A msg_container itself is never content-related; only the messages inside it are.
            long outerId = NextMessageId(contentRelated: false, out int outerSeqNo);
            call.OuterMessageId = outerId;
            _callsByOuterId[outerId] = call;
            payload = EncryptContainer(call, outerId, outerSeqNo);
        }
        else
        {
            call.OuterMessageId = innerId;
            payload = EncryptMessage(innerId, seqNo, call.Query);
        }

        call.Activity?.SetTag("mtproto.req_msg_id", innerId);
        call.Activity?.SetTag("mtproto.envelope_msg_id", call.OuterMessageId);
        call.Activity?.SetTag("mtproto.link_generation", generation);
        return new OutboundEnvelope(generation, payload, OutboundKind.Call, call);
    }

    private byte[] EncryptMessage(long messageId, int seqNo, ReadOnlySpan<byte> body)
    {
        int clearLength = MessageHeaderLength + body.Length;
        if (clearLength + MaxPadding + ExternalHeaderLength > _options.MaxFrameBytes)
            throw new InvalidDataException("The encrypted message would exceed the frame budget.");

        byte[] clear = new byte[clearLength];
        try
        {
            var writer = new TlWriter(clear);
            writer.WriteInt64(_salt);
            writer.WriteInt64(_sessionId);
            writer.WriteInt64(messageId);
            writer.WriteInt32(seqNo);
            writer.WriteInt32(body.Length);
            writer.WriteRaw(body);
            if (writer.Written != clearLength)
                throw new InvalidOperationException("TL writer size mismatch for an MTProto message.");
            return _cipher.Encrypt(clear);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(clear);
        }
    }

    private byte[] EncryptContainer(PendingCall call, long outerId, int outerSeqNo)
    {
        int bodyLength = checked(4 + 4 + 8 + 4 + 4 + call.Query.Length);
        byte[] body = new byte[bodyLength];
        try
        {
            var writer = new TlWriter(body);
            writer.WriteUInt32(SessionService.ContainerId);
            writer.WriteInt32(1);
            writer.WriteInt64(call.RequestMessageId);
            writer.WriteInt32(call.SeqNo);
            writer.WriteInt32(call.Query.Length);
            writer.WriteRaw(call.Query);
            if (writer.Written != bodyLength)
                throw new InvalidOperationException("TL writer size mismatch for a msg_container.");
            return EncryptMessage(outerId, outerSeqNo, body);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(body);
        }
    }

    /// <summary>Monotonic message id with the server clock offset, and the matching sequence number.</summary>
    private long NextMessageId(bool contentRelated, out int seqNo)
    {
        long utcTicks = _options.TimeProvider.GetUtcNow().UtcTicks - DateTime.UnixEpoch.Ticks;
        long seconds = utcTicks / TimeSpan.TicksPerSecond + _clockOffsetSeconds;
        long fraction = ((utcTicks % TimeSpan.TicksPerSecond) << 32) / TimeSpan.TicksPerSecond;
        long candidate = (seconds << 32) | Math.Max(4, fraction & ~3L);
        _lastSentMessageId = Math.Max(_lastSentMessageId + 4, candidate);

        if (_contentCount >= int.MaxValue / 2)
            throw new InvalidOperationException("The session content-related sequence counter is exhausted.");

        seqNo = contentRelated ? 2 * _contentCount++ + 1 : 2 * _contentCount;
        return _lastSentMessageId;
    }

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
            byte[] payload = EncryptMessage(requestId, seqNo, SessionService.WriteMsgsStateReq(ids));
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
            byte[] plaintext = _cipher.Decrypt(memory.Span);
            try
            {
                ProcessPlaintext(plaintext);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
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

        ValidateServerMessage(messageId, seqNo);
        if ((seqNo & 1) != 0)
            Ack(messageId);
        if (!MarkSeen(messageId))
            return;
        ParsePayload(messageId, seqNo, body, allowContainer: true, gzipDepth: 0);
    }

    private void ValidateServerMessage(long messageId, int seqNo)
    {
        if ((messageId & 1) == 0)
            throw new InvalidDataException("Server message id must be odd.");
        long serverSeconds = messageId >> 32;
        long localSeconds = _options.TimeProvider.GetUtcNow().ToUnixTimeSeconds() + _clockOffsetSeconds;
        if (serverSeconds - localSeconds is < -300 or > 30)
            throw new InvalidDataException("Server message id is outside the accepted time window.");
        if (seqNo < 0)
            throw new InvalidDataException("Negative server sequence number.");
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
            _acks.Add(messageId);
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
            case SessionService.MsgDetailedInfoId:
            case SessionService.MsgNewDetailedInfoId:
            case SessionService.PongId:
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
                AdjustClock(notificationId);
                Reenvelope(call, "bad_msg_notification " + code);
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

    private void AdjustClock(long notificationId)
    {
        long serverSeconds = notificationId >> 32;
        long localSeconds = _options.TimeProvider.GetUtcNow().ToUnixTimeSeconds() + _clockOffsetSeconds;
        _clockOffsetSeconds += serverSeconds - localSeconds;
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
        byte[] payload = EncryptMessage(NextMessageId(contentRelated: false, out int seqNo), seqNo,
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
        call.Phase = CallPhase.Queued;
        call.Activity?.AddEvent(new ActivityEvent("mtproto.reenvelope",
            tags: new ActivityTagsCollection { ["reason"] = reason, ["attempt"] = call.ProtocolRetries }));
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
            {
                _sendQueue.Remove(call);
                FailNotSent(call, "the caller canceled before the request was handed to the writer");
            }
            else
            {
                EndWaitUncertain(call,
                    new OperationCanceledException("The caller canceled after the request was handed to the writer.",
                        call.UserToken), "canceled_late");
            }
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
            {
                _sendQueue.Remove(call);
                FailNotSent(call, "the deadline expired before the request was handed to the writer");
            }
            else
            {
                EndWaitUncertain(call,
                    new RpcOutcomeUnknownException(call.Method, call.OperationId,
                        "the deadline expired before an outcome arrived"), "deadline_unknown");
            }
        }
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
            bool notSent = call.Phase == CallPhase.Queued;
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
