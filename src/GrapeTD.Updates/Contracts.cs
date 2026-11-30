namespace GrapeTD.Updates;

/// <summary>
/// A single fully decoded update. <see cref="Payload"/> keeps its concrete typed DTO, so a
/// subscriber sees the same object the decoder produced and the engine never inspects TL bytes.
/// </summary>
public sealed class UpdateEvent
{
    public required object Payload { get; init; }

    /// <summary>Sequence contribution; <see cref="UpdateCursor.None"/> for an unordered update.</summary>
    public UpdateCursor Cursor { get; init; }

    public UpdateCategory Category { get; init; } = UpdateCategory.Normal;

    /// <summary>
    /// Coalescing key for <see cref="UpdateCategory.Live"/>: updates with an equal key collapse to
    /// the newest payload while a bounded count of skipped ones is retained. Zero disables coalescing.
    /// </summary>
    public long CoalesceKey { get; init; }

    public PeerKey? Sender { get; init; }

    /// <summary>Channel whose difference the server requested as part of this update.</summary>
    public long? ChannelGap { get; init; }

    public override string ToString() => $"{Payload.GetType().Name}[{Cursor.Scope}]";
}

/// <summary>
/// Updates delivered by one incoming message or one RPC result: typed updates plus the entity
/// snapshot that arrived with them. The engine stores the entities before any cursor advances.
/// </summary>
public sealed class UpdatesEnvelope
{
    public required IReadOnlyList<UpdateEvent> Updates { get; init; }

    public IReadOnlyList<PeerRecord> Users { get; init; } = [];

    public IReadOnlyList<PeerRecord> Chats { get; init; } = [];

    /// <summary>
    /// First sequence number covered by the container: <c>seq_start</c> of <c>updatesCombined</c>,
    /// or <see cref="Seq"/> of a plain <c>updates</c> container. Zero when the envelope has no
    /// sequence; the engine then checks only the per-update cursors.
    /// </summary>
    public int SeqStart { get; init; }

    /// <summary>Enclosing <c>updates</c>/<c>updatesCombined</c> sequence number, zero when the envelope has none.</summary>
    public int Seq { get; init; }

    /// <summary>Enclosing updates date, zero when the envelope has none.</summary>
    public int Date { get; init; }
}

/// <summary>The newest N available messages of a channel, used to replace the local history window.</summary>
public sealed class ChannelHistoryWindow
{
    public required IReadOnlyList<object> Messages { get; init; }

    public IReadOnlyList<PeerRecord> Users { get; init; } = [];

    public IReadOnlyList<PeerRecord> Chats { get; init; } = [];

    public long ChannelId { get; init; }

    public int Pts { get; init; }
}

/// <summary>
/// Account adapter that performs the typed Telegram RPCs the engine needs. The engine owns
/// ordering and cursor policy; the adapter owns wire calls, InputChannel resolution and
/// translation of protocol errors into the exceptions below.
/// </summary>
public interface IUpdateBackend
{
    /// <summary><c>updates.getState</c>; supplies the first-login base point.</summary>
    ValueTask<GlobalCursors> GetStateAsync(CancellationToken cancellationToken);

    /// <summary><c>updates.getDifference</c> from <paramref name="from"/>.</summary>
    ValueTask<GlobalDifferenceResult> GetDifferenceAsync(GlobalCursors from, int limit, CancellationToken cancellationToken);

    /// <summary><c>updates.getChannelDifference</c> from <paramref name="pts"/>.</summary>
    ValueTask<ChannelDifferenceResult> GetChannelDifferenceAsync(long channelId, int pts, int limit,
        CancellationToken cancellationToken);

    /// <summary><c>messages.getPeerDialogs</c> for the channel's <c>dialog.pts</c>; null when absent.</summary>
    ValueTask<int?> GetChannelDialogPtsAsync(long channelId, CancellationToken cancellationToken);

    /// <summary>Newest available channel messages for the replacement history window.</summary>
    ValueTask<ChannelHistoryWindow> GetChannelHistoryAsync(long channelId, int limit,
        CancellationToken cancellationToken);
}

public enum GlobalDifferenceKind
{
    /// <summary>A <c>differenceSlice</c>; more slices remain.</summary>
    Slice,

    /// <summary>A final <c>difference</c>; the sequence is caught up.</summary>
    Final,

    /// <summary><c>updates.differenceEmpty</c>.</summary>
    Empty,

    /// <summary><c>updates.differenceTooLong</c>; only <see cref="GlobalDifferenceResult.TooLongPts"/> is valid.</summary>
    TooLong,
}

/// <summary>Result of <c>updates.getDifference</c>.</summary>
public sealed class GlobalDifferenceResult
{
    public GlobalDifferenceKind Kind { get; init; }

    public UpdatesEnvelope? Envelope { get; init; }

    /// <summary>The resulting state cursor after this slice (<c>intermediate_state</c> or <c>state</c>).</summary>
    public GlobalCursors? NextCursors { get; init; }

    public int? TooLongPts { get; init; }
}

public enum ChannelDifferenceKind
{
    /// <summary><c>updates.channelDifferenceEmpty</c>; use <see cref="ChannelDifferenceResult.NewPts"/>.</summary>
    Empty,

    /// <summary>A channel difference with updates.</summary>
    Full,

    /// <summary><c>updates.channelDifferenceTooLong</c>; run the two-stage reset.</summary>
    TooLong,
}

/// <summary>Result of <c>updates.getChannelDifference</c>.</summary>
public sealed class ChannelDifferenceResult
{
    public ChannelDifferenceKind Kind { get; init; }

    /// <summary>The channel <c>pts</c> after this response.</summary>
    public int NewPts { get; init; }

    public bool Final { get; init; }

    public int TimeoutMs { get; init; }

    public UpdatesEnvelope? Envelope { get; init; }

    /// <summary><c>dialog.pts</c> carried by <c>channelDifferenceTooLong</c>, when the response includes it.</summary>
    public int? DialogPts { get; init; }
}

/// <summary>A fatal TL decode failure in <c>updates.getDifference</c>; automatic retries stop.</summary>
public sealed class UpdateDifferenceDecodeException(string message, Exception? inner = null)
    : Exception(message, inner);

/// <summary>
/// A channel cannot be addressed without an external source: the full access hash is missing and
/// cannot be recovered from the peer table. Sets <c>PeerResolutionRequired</c> for that channel only.
/// </summary>
public sealed class PeerResolutionRequiredException(long channelId, string message, Exception? inner = null)
    : Exception(message, inner)
{
    public long ChannelId { get; } = channelId;
}

/// <summary>A channel difference cannot be applied; the reset policy decides whether to skip it.</summary>
public sealed class ChannelResetRequiredException(long channelId, string message, Exception? inner = null)
    : Exception(message, inner)
{
    public long ChannelId { get; } = channelId;
}
