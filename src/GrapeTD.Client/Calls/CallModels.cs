using GrapeTD.Api.Schema;
using GrapeTD.Crypto;

namespace GrapeTD.Client.Calls;

/// <summary>Who initiated a one-to-one call.</summary>
public enum PersonalCallDirection
{
    Outgoing,
    Incoming,
}

/// <summary>Signaling lifecycle of a one-to-one call. Media state is reported separately.</summary>
public enum PersonalCallState
{
    /// <summary><c>phone.requestCall</c> is in flight.</summary>
    Requesting,

    /// <summary>The callee's devices are ringing.</summary>
    Waiting,

    /// <summary>An incoming call is ringing locally and has not been accepted.</summary>
    Ringing,

    /// <summary><c>phone.acceptCall</c> is in flight on the callee.</summary>
    Accepting,

    /// <summary>The callee accepted and is waiting for the caller's final <c>phoneCall</c>.</summary>
    Accepted,

    /// <summary>The callee's <c>g_b</c> was received and the key is ready for confirmation.</summary>
    AwaitingConfirmation,

    /// <summary><c>phone.confirmCall</c> is in flight on the caller.</summary>
    Confirming,

    /// <summary>The final <c>phoneCall</c> arrived and the key commitment and fingerprint were verified.</summary>
    Confirmed,

    /// <summary>The call was discarded locally or by the peer.</summary>
    Ended,

    /// <summary>Signaling failed; no further transition is possible without a new call.</summary>
    Failed,
}

/// <summary>Reason reported by <c>phoneCallDiscarded</c>.</summary>
public enum CallEndReason
{
    None,
    Missed,
    Hangup,
    Busy,
    Disconnect,
    MigrateConferenceCall,
}

/// <summary>Snapshot of one one-to-one call. It never contains private key material.</summary>
public sealed class PersonalCallInfo
{
    public required long Id { get; init; }

    public required long AccessHash { get; init; }

    public required PersonalCallDirection Direction { get; init; }

    public required PersonalCallState State { get; init; }

    public required bool Video { get; init; }

    /// <summary>User id of the other party; zero if it cannot be derived from the request.</summary>
    public required long PeerUserId { get; init; }

    public required DateTimeOffset CreatedAt { get; init; }

    public required DateTimeOffset UpdatedAt { get; init; }

    /// <summary>Last received <c>phoneCall*</c> constructor, for full typed access.</summary>
    public PhoneCallBase? Latest { get; init; }

    public PhoneCallProtocol? Protocol { get; init; }

    /// <summary>True after the commitment and key fingerprint checks succeeded.</summary>
    public bool KeyVerified { get; init; }

    public long? KeyFingerprint { get; init; }

    /// <summary>Four emoji table indexes derived from <c>SHA256(key || g_a)</c>.</summary>
    public CallKeyEmoji? Emojis { get; init; }

    public bool P2pAllowed { get; init; }

    public bool ConferenceSupported { get; init; }

    public IReadOnlyList<CallConnectionInfo> Connections { get; init; } = [];

    public CallMediaState MediaState { get; init; }

    public string? MediaEngine { get; init; }

    public string? MediaError { get; init; }

    public int? ConnectDate { get; init; }

    public CallEndReason EndReason { get; init; }

    /// <summary>Conference slug from <c>phoneCallDiscardReasonMigrateConferenceCall</c>.</summary>
    public string? EndReasonSlug { get; init; }

    public int? DurationSeconds { get; init; }

    public bool NeedRating { get; init; }

    public bool NeedDebug { get; init; }

    public string? LastError { get; init; }

    /// <summary>True when call updates may have been lost and the peer's state cannot be re-fetched.</summary>
    public bool UpdatesLost { get; init; }

    public bool IsTerminal => State is PersonalCallState.Ended or PersonalCallState.Failed;
}

/// <summary>Snapshot of one group call and its cached participant list.</summary>
public sealed class GroupCallInfo
{
    public required long Id { get; init; }

    /// <summary>Last merged <c>groupCall</c> or <c>groupCallDiscarded</c> constructor.</summary>
    public required GroupCallBase Call { get; init; }

    public required int Version { get; init; }

    /// <summary>Participants in server order, including the local participant when present.</summary>
    public IReadOnlyList<GroupCallParticipant> Participants { get; init; } = [];

    public bool Joined { get; init; }

    public bool Joining { get; init; }

    /// <summary>Local audio source for the active join, or zero when it is unknown.</summary>
    public int SelfSource { get; init; }

    public bool SelfMuted { get; init; }

    public bool SelfVideoJoined { get; init; }

    public CallMediaState MediaState { get; init; }

    public CallMediaState PresentationMediaState { get; init; }

    public string? MediaError { get; init; }

    public bool UpdatesLost { get; init; }

    public DateTimeOffset UpdatedAt { get; init; }

    public bool Ended => Call is GroupCallDiscarded;

    public bool IsConference => Call is GroupCall { Conference: true };

    public bool IsRtmpStream => Call is GroupCall { RtmpStream: true };
}

/// <summary>What changed in a <see cref="GroupCallChanged"/> event.</summary>
public enum GroupCallChange
{
    State,
    Participants,
    Connection,
    Media,
    Ended,
}

/// <summary>Base class for events read through <see cref="CallManager.ReadEventAsync"/>.</summary>
public abstract class CallEvent
{
    /// <summary>Monotonic event sequence. Gaps mean the bounded event queue dropped older events.</summary>
    public long Sequence { get; init; }

    public DateTimeOffset Timestamp { get; init; }

    /// <summary>Personal or group call id; zero for engine-wide events.</summary>
    public long CallId { get; init; }
}

public sealed class PersonalCallChanged : CallEvent
{
    public required PersonalCallInfo Call { get; init; }

    public required PersonalCallState Previous { get; init; }
}

/// <summary>Opaque signaling received through <c>updatePhoneCallSignalingData</c>.</summary>
public sealed class PersonalCallSignalingData : CallEvent
{
    public required byte[] Data { get; init; }
}

public sealed class GroupCallChanged : CallEvent
{
    public required GroupCallInfo Call { get; init; }

    public required GroupCallChange Change { get; init; }
}

/// <summary>One or more call updates were dropped by a bounded subscription.</summary>
public sealed class CallUpdatesLost : CallEvent
{
    public required string Reason { get; init; }
}

/// <summary>The update engine recovered from a gap; call state was not replayed.</summary>
public sealed class CallUpdatesRestored : CallEvent
{
}

/// <summary>A non-fatal protocol or media-contract warning.</summary>
public sealed class CallWarning : CallEvent
{
    public required string Message { get; init; }
}

/// <summary>Bounds and optional media stack for one <see cref="CallManager"/>.</summary>
public sealed class CallManagerOptions
{
    /// <summary>
    /// Real media implementation. When null, signaling is still driven by updates but no media is
    /// started and group calls cannot be joined because the join payload is engine-generated.
    /// </summary>
    public ICallMediaEngine? MediaEngine { get; init; }

    /// <summary>
    /// Protocol advertised when no engine supplies versions. Empty library versions advertise no
    /// tgcalls stack; the peer may still accept the signaling handshake.
    /// </summary>
    public CallProtocolProfile? Protocol { get; init; }

    /// <summary>Clock for timeouts and event timestamps; defaults to the client account clock.</summary>
    public TimeProvider? TimeProvider { get; init; }

    /// <summary>Bounded application event queue; oldest events are dropped on overflow.</summary>
    public int EventCapacity { get; init; } = 128;

    /// <summary>Per-update-type latency-critical queue capacity.</summary>
    public int UpdateQueueCapacity { get; init; } = 64;

    /// <summary>Per-call signaling/transport queue capacity.</summary>
    public int MediaQueueCapacity { get; init; } = 64;

    /// <summary>Terminal one-to-one calls kept for diagnostics before the oldest is evicted.</summary>
    public int MaxRetainedEndedCalls { get; init; } = 32;

    /// <summary>Group calls tracked from updates before the oldest non-joined one is evicted.</summary>
    public int MaxTrackedGroupCalls { get; init; } = 16;

    /// <summary>Automatically call <c>phone.confirmCall</c> after <c>phoneCallAccepted</c>.</summary>
    public bool AutoConfirmOutgoing { get; init; } = true;

    /// <summary>Discard a call whose final key fingerprint does not match.</summary>
    public bool DiscardOnKeyMismatch { get; init; } = true;

    /// <summary>How long to wait for a missing group call version before refetching.</summary>
    public TimeSpan VersionGapWait { get; init; } = TimeSpan.FromSeconds(1);
}
