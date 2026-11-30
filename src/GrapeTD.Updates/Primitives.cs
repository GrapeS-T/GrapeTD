namespace GrapeTD.Updates;

/// <summary>Kind of addressable Telegram peer.</summary>
public enum PeerKind
{
    User,
    Chat,
    Channel,
}

/// <summary>Peer identity without an authorization context.</summary>
public readonly record struct PeerKey(PeerKind Kind, long Id);

/// <summary>Global update sequence: all four cursors advance independently.</summary>
public readonly record struct GlobalCursors(int Pts, int Qts, int Seq, int Date)
{
    /// <summary>The zero cursor used before a checkpoint exists.</summary>
    public static GlobalCursors Empty => default;
}

/// <summary>Sequence an update contributes to.</summary>
public enum UpdateScope
{
    /// <summary>The update carries no sequence cursor and never requires reconciliation.</summary>
    None,
    GlobalPts,
    GlobalQts,
    GlobalSeq,
    GlobalDate,
    ChannelPts,
}

/// <summary>
/// The cursor contribution of a single typed update. Only the fields belonging to
/// <see cref="Scope"/> are meaningful.
/// </summary>
public readonly record struct UpdateCursor
{
    public UpdateScope Scope { get; init; }

    /// <summary>The resulting <c>pts</c> for <see cref="UpdateScope.GlobalPts"/> and <see cref="UpdateScope.ChannelPts"/>.</summary>
    public int Pts { get; init; }

    /// <summary><c>pts_count</c> for the update; zero means the update does not advance a pts sequence.</summary>
    public int PtsCount { get; init; }

    public int Qts { get; init; }

    public int QtsCount { get; init; }

    public int Seq { get; init; }

    public int Date { get; init; }

    /// <summary>Channel id for <see cref="UpdateScope.ChannelPts"/>; the PeerStore key.</summary>
    public long ChannelId { get; init; }

    public static UpdateCursor None => default;

    public static UpdateCursor GlobalPts(int pts, int count) =>
        new() { Scope = UpdateScope.GlobalPts, Pts = pts, PtsCount = count };

    public static UpdateCursor GlobalQts(int qts, int count = 1) =>
        new() { Scope = UpdateScope.GlobalQts, Qts = qts, QtsCount = count };

    public static UpdateCursor GlobalSeq(int seq) =>
        new() { Scope = UpdateScope.GlobalSeq, Seq = seq };

    public static UpdateCursor GlobalDate(int date) =>
        new() { Scope = UpdateScope.GlobalDate, Date = date };

    public static UpdateCursor ChannelPts(long channelId, int pts, int count) =>
        new() { Scope = UpdateScope.ChannelPts, ChannelId = channelId, Pts = pts, PtsCount = count };
}

/// <summary>Delivery class of an update.</summary>
public enum UpdateCategory
{
    /// <summary>Ordinary update; coalescing is off.</summary>
    Normal,

    /// <summary>Ephemeral signal that may be coalesced per <see cref="UpdateEvent.CoalesceKey"/> (typing, presence).</summary>
    Live,

    /// <summary>Latency-sensitive signal such as a call; never coalesced and bounded separately.</summary>
    LatencyCritical,
}
