namespace GrapeTD.SecretChats;

/// <summary>Outcome of checking one inbound sequence number pair.</summary>
public enum SecretChatSequenceStatus
{
    /// <summary>Next expected message; process and advance the counters.</summary>
    Accepted,

    /// <summary>Already processed; drop without touching counters.</summary>
    Duplicate,

    /// <summary>Arrived after a hole; store and request retransmission.</summary>
    Gap,

    /// <summary>Violates the parity or monotonicity rules; abort the chat.</summary>
    Abort,
}

/// <summary>Sequence check details.</summary>
public sealed record SecretChatSequenceCheck(
    SecretChatSequenceStatus Status,
    int OutIndex,
    int InIndex,
    string? Problem = null);

/// <summary>Transformed sequence numbers assigned to one outbound message.</summary>
public sealed record SecretChatOutboundSequence(int InSeqNo, int OutSeqNo, int OutIndex);

/// <summary>RPC used to deliver one outbound secret chat packet.</summary>
public enum SecretChatOutboundKind
{
    /// <summary><c>messages.sendEncrypted</c>.</summary>
    EncryptedMessage,

    /// <summary><c>messages.sendEncryptedService</c>.</summary>
    EncryptedService,

    /// <summary><c>messages.sendEncryptedFile</c>.</summary>
    EncryptedFile,
}

/// <summary>One stored outbound message retained for retransmission.</summary>
public sealed record SecretChatOutboundEntry(
    int OutIndex,
    long RandomId,
    SecretChatOutboundKind Kind,
    byte[] Packet,
    SecretChatFileInfo? File,
    bool Silent);

/// <summary>One inbound message waiting for a hole to be filled.</summary>
public sealed record SecretChatPendingEntry(int OutIndex, byte[] Packet, int Qts, int Date)
{
    public SecretChatFileInfo? File { get; init; }
}

/// <summary>A retransmission request expressed in transformed sequence numbers.</summary>
public sealed record SecretChatResendRequest(int StartSeqNo, int EndSeqNo, int StartIndex, int EndIndex);

/// <summary>
/// Secret chat sequence counters and gap bookkeeping, independent of transport. Outbound indices are zero-based
/// and transformed with the chat's <c>x</c>; inbound indices are the peer's zero-based indices.
/// </summary>
public sealed class SecretChatSequenceState
{
    private readonly SortedDictionary<int, SecretChatOutboundEntry> _outbound = new();
    private readonly SortedDictionary<int, SecretChatPendingEntry> _pending = new();

    /// <summary>Creates a fresh sequence state for one side of a chat.</summary>
    public SecretChatSequenceState(SecretChatRole role, int peerLayer)
    {
        Role = role;
        PeerLayer = peerLayer <= 0 ? SecretChatLayers.InitialPeerLayer : peerLayer;
    }

    /// <summary>This side's role, which fixes the transformed parity.</summary>
    public SecretChatRole Role { get; }

    /// <summary>Number of outbound messages created (also the next zero-based out index).</summary>
    public int SentCount { get; private set; }

    /// <summary>Number of inbound messages accepted (also the next expected zero-based out index).</summary>
    public int ReceivedCount { get; private set; }

    /// <summary>Number of this side's messages the peer has acknowledged by its in_seq_no.</summary>
    public int PeerAcknowledged { get; private set; }

    /// <summary>Highest peer layer observed in a message or notify action.</summary>
    public int PeerLayer { get; private set; }

    /// <summary>Highest pending end index already requested, or -1 when no request is outstanding.</summary>
    public int RequestedEndIndex { get; private set; } = -1;

    /// <summary>Pending inbound messages ordered by out index.</summary>
    public IReadOnlyDictionary<int, SecretChatPendingEntry> Pending => _pending;

    /// <summary>Unacknowledged outbound messages ordered by out index.</summary>
    public IReadOnlyDictionary<int, SecretChatOutboundEntry> Outbound => _outbound;

    /// <summary>Whether a gap is currently open.</summary>
    public bool HasGap => _pending.Count != 0;

    /// <summary>Returns the sequence numbers the next outbound message will use without consuming them.</summary>
    public SecretChatOutboundSequence PeekOutbound()
    {
        int index = SentCount;
        int inSeqNo = checked(ReceivedCount * 2 + (Role == SecretChatRole.Creator ? 0 : 1));
        int outSeqNo = checked((index + 1) * 2 - 1 - (Role == SecretChatRole.Creator ? 0 : 1));
        return new SecretChatOutboundSequence(inSeqNo, outSeqNo, index);
    }

    /// <summary>Consumes a peeked sequence and stores the packet for possible retransmission.</summary>
    public void CommitOutbound(
        SecretChatOutboundSequence sequence,
        long randomId,
        byte[] packet,
        SecretChatOutboundKind kind = SecretChatOutboundKind.EncryptedMessage,
        SecretChatFileInfo? file = null,
        bool silent = false)
    {
        ArgumentNullException.ThrowIfNull(sequence);
        ArgumentNullException.ThrowIfNull(packet);
        if (sequence.OutIndex != SentCount)
            throw new SecretChatProtocolException("Outbound sequence was not the next one.");
        if (kind == SecretChatOutboundKind.EncryptedFile && file is null)
            throw new ArgumentException("An encrypted file packet requires file information.", nameof(file));
        if (_outbound.Count >= SecretChatLimits.MaxUnacknowledgedOutbound)
            throw new SecretChatProtocolException(
                "Too many unacknowledged secret chat messages; wait for the peer before sending more.");
        ++SentCount;
        _outbound.Add(
            sequence.OutIndex,
            new SecretChatOutboundEntry(sequence.OutIndex, randomId, kind, packet, file, silent));
    }

    /// <summary>Assigns sequence numbers and stores the packet for possible retransmission.</summary>
    public SecretChatOutboundSequence AllocateOutbound(
        long randomId,
        byte[] packet,
        SecretChatOutboundKind kind = SecretChatOutboundKind.EncryptedMessage,
        SecretChatFileInfo? file = null,
        bool silent = false)
    {
        ArgumentNullException.ThrowIfNull(packet);
        SecretChatOutboundSequence sequence = PeekOutbound();
        CommitOutbound(sequence, randomId, packet, kind, file, silent);
        return sequence;
    }

    /// <summary>Checks an inbound pair against the parity, ordering, and layer rules.</summary>
    public SecretChatSequenceCheck Inspect(int inSeqNo, int outSeqNo, int layer)
    {
        if (inSeqNo < 0 || outSeqNo < 0)
        {
            if (layer < 17)
                return new SecretChatSequenceCheck(SecretChatSequenceStatus.Accepted, -1, -1);
            return new SecretChatSequenceCheck(
                SecretChatSequenceStatus.Abort, -1, -1, "Negative sequence numbers require layer below 17.");
        }
        int ownX = Role == SecretChatRole.Creator ? 0 : 1;
        if (inSeqNo % 2 != 1 - ownX || outSeqNo % 2 != ownX)
            return new SecretChatSequenceCheck(
                SecretChatSequenceStatus.Abort, -1, -1, "Bad sequence parity.");
        int outIndex = outSeqNo / 2;
        int inIndex = inSeqNo / 2;
        if (outIndex < ReceivedCount)
            return new SecretChatSequenceCheck(SecretChatSequenceStatus.Duplicate, outIndex, inIndex);
        if (outIndex > ReceivedCount)
            return new SecretChatSequenceCheck(SecretChatSequenceStatus.Gap, outIndex, inIndex);
        if (inIndex < PeerAcknowledged)
            return new SecretChatSequenceCheck(
                SecretChatSequenceStatus.Abort, outIndex, inIndex, "in_seq_no is not monotonic.");
        if (inIndex > SentCount)
            return new SecretChatSequenceCheck(
                SecretChatSequenceStatus.Abort, outIndex, inIndex, "in_seq_no is bigger than the messages sent.");
        if (layer < PeerLayer)
            return new SecretChatSequenceCheck(
                SecretChatSequenceStatus.Abort, outIndex, inIndex, "Peer layer is not monotonic.");
        return new SecretChatSequenceCheck(SecretChatSequenceStatus.Accepted, outIndex, inIndex);
    }

    /// <summary>Applies an accepted check and prunes acknowledged outbound entries.</summary>
    public void Accept(SecretChatSequenceCheck check, int layer)
    {
        ArgumentNullException.ThrowIfNull(check);
        if (check.Status != SecretChatSequenceStatus.Accepted)
            throw new ArgumentException("Only an accepted sequence check can be committed.", nameof(check));
        if (check.OutIndex < 0)
            return;
        ReceivedCount = check.OutIndex + 1;
        PeerAcknowledged = check.InIndex;
        PeerLayer = Math.Max(PeerLayer, layer);
        if (_pending.Count == 0)
            RequestedEndIndex = -1;
        List<int> acknowledged = [];
        foreach (int index in _outbound.Keys)
        {
            if (index >= PeerAcknowledged)
                break;
            acknowledged.Add(index);
        }
        foreach (int index in acknowledged)
            _outbound.Remove(index);
    }

    /// <summary>
    /// Commits a message that was dequeued from the pending queue. The pending queue already advanced
    /// <see cref="ReceivedCount"/>, so only the peer acknowledgement and layer are updated here.
    /// </summary>
    public void CommitPending(SecretChatPendingEntry entry, int inIndex, int layer)
    {
        ArgumentNullException.ThrowIfNull(entry);
        if (entry.OutIndex != ReceivedCount - 1)
            throw new SecretChatProtocolException("Pending message is not the last committed sequence number.");
        if (inIndex < PeerAcknowledged)
            throw new SecretChatProtocolException("in_seq_no is not monotonic.");
        if (inIndex > SentCount)
            throw new SecretChatProtocolException("in_seq_no is bigger than the messages sent.");
        if (layer < PeerLayer)
            throw new SecretChatProtocolException("Peer layer is not monotonic.");
        PeerAcknowledged = inIndex;
        PeerLayer = Math.Max(PeerLayer, layer);
        List<int> acknowledged = [];
        foreach (int index in _outbound.Keys)
        {
            if (index >= PeerAcknowledged)
                break;
            acknowledged.Add(index);
        }
        foreach (int index in acknowledged)
            _outbound.Remove(index);
        if (_pending.Count == 0)
            RequestedEndIndex = -1;
    }

    /// <summary>Updates the peer layer from a notify action without touching sequence numbers.</summary>
    public void ObservePeerLayer(int layer)
    {
        if (layer > 0)
            PeerLayer = Math.Max(PeerLayer, layer);
    }

    /// <summary>Stores a gapped message, bounded by the pending limit.</summary>
    public bool Queue(int outIndex, byte[] packet, int qts, int date) => Queue(outIndex, packet, qts, date, null);

    internal bool Queue(int outIndex, byte[] packet, int qts, int date, SecretChatFileInfo? file)
    {
        ArgumentNullException.ThrowIfNull(packet);
        if (outIndex <= ReceivedCount)
            return false;
        if (_pending.Count >= SecretChatLimits.MaxPendingInbound)
            throw new SecretChatProtocolException("Too many pending secret chat messages.");
        return _pending.TryAdd(outIndex, new SecretChatPendingEntry(outIndex, packet, qts, date) { File = file });
    }

    /// <summary>Removes and returns the single next contiguous pending message, if any.</summary>
    public SecretChatPendingEntry? TakeNextReady()
    {
        if (!_pending.Remove(ReceivedCount, out SecretChatPendingEntry? entry))
            return null;
        ++ReceivedCount;
        if (_pending.Count == 0)
            RequestedEndIndex = -1;
        return entry;
    }

    /// <summary>Removes and returns pending messages that became contiguous.</summary>
    public IReadOnlyList<SecretChatPendingEntry> TakeReady()
    {
        if (_pending.Count == 0 || !_pending.ContainsKey(ReceivedCount))
            return [];
        List<SecretChatPendingEntry> ready = [];
        while (_pending.Remove(ReceivedCount, out SecretChatPendingEntry? entry))
        {
            ready.Add(entry);
            ++ReceivedCount;
        }
        if (_pending.Count == 0)
            RequestedEndIndex = -1;
        return ready;
    }

    /// <summary>Builds the next retransmission request, or <see langword="null"/> when one is unnecessary.</summary>
    public SecretChatResendRequest? BuildResendRequest()
    {
        if (_pending.Count == 0)
            return null;
        int minPendingIndex = int.MaxValue;
        foreach (int index in _pending.Keys)
        {
            minPendingIndex = index;
            break;
        }
        int endIndex = minPendingIndex - 1;
        if (endIndex < ReceivedCount)
            return null;
        if (RequestedEndIndex >= endIndex)
            return null;
        int peerX = Role == SecretChatRole.Creator ? 1 : 0;
        int startSeq = checked(ReceivedCount * 2 + peerX);
        int endSeq = checked(endIndex * 2 + peerX);
        RequestedEndIndex = endIndex;
        return new SecretChatResendRequest(startSeq, endSeq, ReceivedCount, endIndex);
    }

    /// <summary>
    /// Resolves a peer retransmission request to stored packets. Returns <see langword="null"/> when any requested
    /// message is no longer available, which requires aborting the chat.
    /// </summary>
    public IReadOnlyList<SecretChatOutboundEntry>? CollectResend(int startSeqNo, int endSeqNo)
    {
        if (startSeqNo < 0 || endSeqNo < startSeqNo)
            return null;
        int startIndex = startSeqNo / 2;
        int endIndex = endSeqNo / 2;
        if (endIndex - startIndex >= SecretChatLimits.MaxResendCount)
            return null;
        List<SecretChatOutboundEntry> entries = [];
        for (int index = startIndex; index <= endIndex; ++index)
        {
            if (!_outbound.TryGetValue(index, out SecretChatOutboundEntry? entry))
                return null;
            entries.Add(entry);
        }
        return entries;
    }

    /// <summary>Replaces the counters from a trusted snapshot.</summary>
    internal void Restore(
        int sentCount,
        int receivedCount,
        int peerAcknowledged,
        int peerLayer,
        int requestedEndIndex,
        IEnumerable<SecretChatOutboundEntry> outbound,
        IEnumerable<SecretChatPendingEntry> pending)
    {
        if (sentCount < 0 || receivedCount < 0 || peerAcknowledged < 0 || peerAcknowledged > sentCount)
            throw new InvalidDataException("Secret chat sequence snapshot is inconsistent.");
        foreach (SecretChatPendingEntry entry in pending)
        {
            if (entry.OutIndex < receivedCount)
                throw new InvalidDataException("Secret chat pending snapshot is inconsistent.");
        }
        SentCount = sentCount;
        ReceivedCount = receivedCount;
        PeerAcknowledged = peerAcknowledged;
        PeerLayer = peerLayer <= 0 ? SecretChatLayers.InitialPeerLayer : peerLayer;
        RequestedEndIndex = requestedEndIndex;
        _outbound.Clear();
        _pending.Clear();
        foreach (SecretChatOutboundEntry entry in outbound)
            _outbound.Add(entry.OutIndex, entry);
        foreach (SecretChatPendingEntry entry in pending)
            _pending.Add(entry.OutIndex, entry);
    }
}
