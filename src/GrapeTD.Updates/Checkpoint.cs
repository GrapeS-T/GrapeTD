namespace GrapeTD.Updates;

/// <summary>
/// Consumer-acknowledged checkpoint persisted in the account snapshot. It is deliberately
/// separate from the engine's live state: only <see cref="UpdateEngine.Acknowledge"/> moves it.
/// </summary>
public sealed class UpdateCheckpoint
{
    public const int CurrentVersion = 1;

    public int Version { get; init; } = CurrentVersion;

    public GlobalCursors Global { get; init; }

    /// <summary>
    /// Acknowledged channel points. Concrete collection types keep the checkpoint serializable by
    /// a source-generated <c>System.Text.Json</c> context without custom converters.
    /// </summary>
    public Dictionary<long, int> ChannelPts { get; init; } = new();

    /// <summary>Channels whose access hash is missing; recovery waits for external resolution.</summary>
    public HashSet<long> BrokenChannels { get; init; } = new();

    /// <summary>Channels whose difference could not be applied and were skipped by policy.</summary>
    public HashSet<long> ChannelsRequiringReset { get; init; } = new();

    /// <summary>
    /// Channels whose <c>pts</c> sequence has an unresolved gap. Kept separate from
    /// <see cref="BrokenChannels"/> (missing access hash) and <see cref="ChannelsRequiringReset"/>
    /// (skipped by policy) so a restored checkpoint keeps the exact recovery reason.
    /// </summary>
    public HashSet<long> ChannelsInGap { get; init; } = new();

    /// <summary>True when the global sequence has an unresolved gap.</summary>
    public bool GlobalGap { get; init; }

    /// <summary>Bounded peer snapshot belonging to the same consistent point as the cursors.</summary>
    public IReadOnlyList<PeerRecord> Peers { get; init; } = [];

    public static UpdateCheckpoint Empty => new();
}

/// <summary>Live, read-only view of the engine.</summary>
public sealed class UpdateEngineState
{
    public GlobalCursors Global { get; init; }

    /// <summary>Engine (not necessarily acknowledged) channel points.</summary>
    public IReadOnlyDictionary<long, int> ChannelPts { get; init; } = new Dictionary<long, int>();

    public bool GlobalGap { get; init; }

    /// <summary>At least one subscription overflowed and needs an explicit resync.</summary>
    public bool RequiresResync { get; init; }

    /// <summary>Global recovery stopped on a fatal decode failure; only an explicit resync clears it.</summary>
    public bool DifferenceDecodeFailed { get; init; }

    public IReadOnlySet<long> BrokenChannels { get; init; } = new HashSet<long>();

    public IReadOnlySet<long> ChannelsRequiringReset { get; init; } = new HashSet<long>();

    /// <summary>Channels whose pts sequence currently has an unresolved gap.</summary>
    public IReadOnlySet<long> ChannelsInGap { get; init; } = new HashSet<long>();

    /// <summary>At least one channel waits for an external InputChannel source.</summary>
    public bool PeerResolutionRequired { get; init; }

    public bool IsRecovering { get; init; }

    public int LiveBufferDepth { get; init; }

    public int TrackedChannels { get; init; }
}

public enum UpdateNoticeKind
{
    /// <summary>A gap episode ended successfully; emitted once per episode, per sequence.</summary>
    GapRecovered,

    /// <summary>A subscription overflowed; application resynchronization is required.</summary>
    ResyncRequired,

    DifferenceDecodeFailed,

    ChannelResetRequired,

    PeerResolutionRequired,

    /// <summary>The local history window was replaced; payload is <see cref="ChannelHistoryWindow"/>.</summary>
    HistoryWindowReplaced,

    LiveEventsLost,

    /// <summary>A channel could not be tracked without discarding another unresolved checkpoint.</summary>
    ChannelTrackingLimit,

    /// <summary>
    /// An <c>On&lt;T&gt;</c> handler threw. The event is not acknowledged and its sequence stops
    /// advancing the checkpoint until the application acknowledges explicitly; payload is the error.
    /// </summary>
    HandlerFailed,

    /// <summary>
    /// A global difference failed and is being retried. The gap stays open meanwhile, so live
    /// updates are buffered and not delivered; payload is the error.
    /// </summary>
    RecoveryFailed,

    /// <summary>
    /// One global difference attempt settled without closing the gap. Payload is a
    /// <see cref="RecoveryStep"/>: cursors and counters only, never a payload.
    /// </summary>
    RecoveryStep,

    /// <summary>A global <c>differenceTooLong</c> adopted a new server state without replaying missed updates.</summary>
    GlobalResetApplied,
}

/// <summary>Why one global difference attempt did not close the gap. Cursors and counters only.</summary>
public sealed record RecoveryStep(
    string Kind,
    int FromPts,
    int EnginePts,
    int? NextPts,
    int Buffered,
    bool Inconsistent,
    bool BufferOverflow);

/// <summary>Out-of-band engine state transition, independent of delivered update payloads.</summary>
public sealed record UpdateEngineNotice(UpdateNoticeKind Kind, long? ChannelId = null, object? Payload = null);
