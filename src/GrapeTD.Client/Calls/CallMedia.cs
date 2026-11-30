using System.Text.Json;
using GrapeTD.Crypto;

namespace GrapeTD.Client.Calls;

/// <summary>State of the media plane for one call. Signaling state is reported separately.</summary>
public enum CallMediaState
{
    /// <summary>No media engine was asked to start media yet.</summary>
    NotStarted,

    /// <summary>The call has no media engine configured; signaling can complete but no audio or video flows.</summary>
    Unavailable,

    /// <summary>The media engine is creating a session.</summary>
    Starting,

    /// <summary>The engine reports a connected media path.</summary>
    Connected,

    /// <summary>The engine reports a temporary media interruption and is reconnecting its transport.</summary>
    Interrupted,

    /// <summary>The engine failed to start or lost media irrecoverably.</summary>
    Failed,

    /// <summary>The session was disposed because the call ended.</summary>
    Closed,
}

/// <summary>Protocol versions and layers advertised in <c>phoneCallProtocol</c>.</summary>
public sealed class CallProtocolProfile
{
    /// <summary>Largest number of advertised tgcalls library versions.</summary>
    public const int MaxLibraryVersions = 16;

    public CallProtocolProfile(
        IReadOnlyList<string> libraryVersions,
        int minLayer = 65,
        int maxLayer = 92,
        bool udpP2p = true,
        bool udpReflector = true)
    {
        ArgumentNullException.ThrowIfNull(libraryVersions);
        if (libraryVersions.Count > MaxLibraryVersions)
            throw new ArgumentOutOfRangeException(nameof(libraryVersions),
                $"At most {MaxLibraryVersions} library versions can be advertised.");
        var versions = new string[libraryVersions.Count];
        for (int i = 0; i < versions.Length; ++i)
        {
            string version = libraryVersions[i];
            if (string.IsNullOrWhiteSpace(version) || version.Length > 32)
                throw new ArgumentException("A call library version must be 1..32 non-blank characters.",
                    nameof(libraryVersions));
            versions[i] = version;
        }
        if (minLayer is < 1 or > 1000)
            throw new ArgumentOutOfRangeException(nameof(minLayer));
        if (maxLayer is < 1 or > 1000)
            throw new ArgumentOutOfRangeException(nameof(maxLayer));
        if (minLayer > maxLayer)
            throw new ArgumentException("minLayer must not exceed maxLayer.", nameof(minLayer));
        LibraryVersions = versions;
        MinLayer = minLayer;
        MaxLayer = maxLayer;
        UdpP2p = udpP2p;
        UdpReflector = udpReflector;
    }

    /// <summary>Advertised tgcalls versions, preferred first. Empty means no media stack is advertised.</summary>
    public IReadOnlyList<string> LibraryVersions { get; }

    public int MinLayer { get; }

    public int MaxLayer { get; }

    public bool UdpP2p { get; }

    public bool UdpReflector { get; }

    internal GrapeTD.Api.Schema.PhoneCallProtocol ToApi() => new()
    {
        UdpP2p = UdpP2p,
        UdpReflector = UdpReflector,
        MinLayer = MinLayer,
        MaxLayer = MaxLayer,
        LibraryVersions = [.. LibraryVersions],
    };
}

/// <summary>Kind of endpoint returned in a final <c>phoneCall</c>.</summary>
public enum CallConnectionKind
{
    Udp,
    Tcp,
    Webrtc,
}

/// <summary>One media endpoint from <c>phoneCall.connections</c>, without schema dependencies.</summary>
public sealed class CallConnectionInfo
{
    public required CallConnectionKind Kind { get; init; }

    public required long Id { get; init; }

    public string Ip { get; init; } = "";

    public string Ipv6 { get; init; } = "";

    public int Port { get; init; }

    /// <summary>Raw UDP/TCP peer tag; empty for WebRTC endpoints.</summary>
    public byte[] PeerTag { get; init; } = [];

    public bool Turn { get; init; }

    public bool Stun { get; init; }

    public string Username { get; init; } = "";

    public string Password { get; init; } = "";

    internal static CallConnectionInfo From(GrapeTD.Api.Schema.PhoneConnectionBase connection) => connection switch
    {
        GrapeTD.Api.Schema.PhoneConnection udp => new()
        {
            Kind = udp.Tcp ? CallConnectionKind.Tcp : CallConnectionKind.Udp,
            Id = udp.Id,
            Ip = udp.Ip,
            Ipv6 = udp.Ipv6,
            Port = udp.Port,
            PeerTag = [.. udp.PeerTag],
        },
        GrapeTD.Api.Schema.PhoneConnectionWebrtc webrtc => new()
        {
            Kind = CallConnectionKind.Webrtc,
            Id = webrtc.Id,
            Ip = webrtc.Ip,
            Ipv6 = webrtc.Ipv6,
            Port = webrtc.Port,
            Turn = webrtc.Turn,
            Stun = webrtc.Stun,
            Username = webrtc.Username,
            Password = webrtc.Password,
        },
        _ => throw new InvalidOperationException(
            $"Unknown call connection constructor {connection.GetType().Name}."),
    };
}

/// <summary>
/// Media request for one established one-to-one call. It is passed to an application-supplied
/// engine only after the DH key and both fingerprints have been validated.
/// </summary>
public sealed class PersonalCallMediaRequest
{
    public required long CallId { get; init; }

    /// <summary>Other party's user id; zero when it could not be derived from the request.</summary>
    public required long PeerUserId { get; init; }

    public required bool Outgoing { get; init; }

    public required bool Video { get; init; }

    /// <summary>
    /// Shared key, 256 bytes. The engine must copy it before <see cref="ICallMediaEngine.CreatePersonalCallAsync"/>
    /// completes if it needs to retain it. The manager zeroes the request buffer when creation completes.
    /// </summary>
    public required ReadOnlyMemory<byte> EncryptionKey { get; init; }

    public required long KeyFingerprint { get; init; }

    public required CallKeyEmoji Emojis { get; init; }

    public required IReadOnlyList<CallConnectionInfo> Connections { get; init; }

    public required bool P2pAllowed { get; init; }

    public required CallProtocolProfile Protocol { get; init; }

    public string? CustomParametersJson { get; init; }

    /// <summary>
    /// Sends opaque signaling through <c>phone.sendSignalingData</c>. The engine must treat a
    /// failure as a media failure; the manager never retries a signaling send with an unknown
    /// outcome.
    /// </summary>
    public required Func<ReadOnlyMemory<byte>, ValueTask> SendSignalingDataAsync { get; init; }

    /// <summary>Reports media state. Errors are advisory diagnostics, not a signaling state.</summary>
    public required Func<CallMediaState, string?, ValueTask> ReportStateAsync { get; init; }
}

/// <summary>Media request for a group call or live story.</summary>
public sealed class GroupCallMediaRequest
{
    public required long CallId { get; init; }

    public required bool Video { get; init; }

    public required bool RtmpStream { get; init; }

    /// <summary>Reports media state. Errors are advisory diagnostics, not a signaling state.</summary>
    public required Func<CallMediaState, string?, ValueTask> ReportStateAsync { get; init; }

    /// <summary>
    /// Reports the separate presentation connection state when the engine distinguishes it.
    /// Null means the engine does not report presentation state separately.
    /// </summary>
    public Func<CallMediaState, string?, ValueTask>? ReportPresentationStateAsync { get; init; }
}

/// <summary>Join flags for <c>phone.joinGroupCall</c>, also passed to the media engine.</summary>
public sealed class GroupCallJoinOptions
{
    public bool Muted { get; init; }

    public bool VideoStopped { get; init; }
}

/// <summary>The <c>params</c> JSON produced by the media engine for joining a group call.</summary>
public sealed class GroupCallJoinPayload
{
    /// <summary>Largest accepted join payload, a local resource bound.</summary>
    public const int MaxJsonLength = 64 * 1024;

    public GroupCallJoinPayload(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
            throw new ArgumentException("Group call join params must not be empty.", nameof(json));
        if (json.Length > MaxJsonLength)
            throw new ArgumentException($"Group call join params exceed {MaxJsonLength} characters.", nameof(json));
        try
        {
            using var document = JsonDocument.Parse(json);
            if (document.RootElement.ValueKind == JsonValueKind.Object &&
                document.RootElement.TryGetProperty("ssrc", out var source) &&
                source.ValueKind == JsonValueKind.Number)
            {
                if (source.TryGetInt32(out int signed))
                    AudioSource = signed;
                else if (source.TryGetUInt32(out uint unsigned))
                    AudioSource = unchecked((int)unsigned);
            }
        }
        catch (JsonException error)
        {
            throw new ArgumentException("Group call join params must be valid JSON.", nameof(json), error);
        }
        Json = json;
    }

    public string Json { get; }

    /// <summary>Local audio SSRC as a TL <c>int</c>, or zero if the engine did not report it.</summary>
    public int AudioSource { get; }
}

/// <summary>
/// Application-supplied media stack. GrapeTD does not ship a native engine: joining or placing a
/// call with media requires an implementation backed by a real Telegram-compatible engine.
/// </summary>
/// <remarks>
/// The engine must honour cancellation and dispose sessions deterministically. A session is the
/// only owner of its native resources; GrapeTD never simulates media.
/// </remarks>
public interface ICallMediaEngine
{
    /// <summary>Diagnostic engine name.</summary>
    string Name { get; }

    /// <summary>tgcalls protocol versions the engine supports, preferred first.</summary>
    IReadOnlyList<string> SupportedProtocolVersions { get; }

    ValueTask<ICallMediaSession> CreatePersonalCallAsync(
        PersonalCallMediaRequest request,
        CancellationToken cancellationToken);

    ValueTask<IGroupCallMediaSession> CreateGroupCallAsync(
        GroupCallMediaRequest request,
        CancellationToken cancellationToken);
}

/// <summary>
/// Optional companion contract for an engine that also knows the tgcalls protocol descriptor
/// (layers and UDP flags) it implements, not only its library version strings.
/// </summary>
public interface ICallProtocolProvider
{
    CallProtocolProfile Protocol { get; }
}

/// <summary>One-to-one call media session created after key verification.</summary>
public interface ICallMediaSession : IAsyncDisposable
{
    /// <summary>Feeds opaque data from <c>updatePhoneCallSignalingData</c> to the engine.</summary>
    ValueTask PushSignalingDataAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken);

    ValueTask SetMutedAsync(bool muted, CancellationToken cancellationToken);

    ValueTask SetVideoEnabledAsync(bool enabled, CancellationToken cancellationToken);
}

/// <summary>
/// Group call media session. The engine generates join params, accepts the server transport
/// params from <c>updateGroupCallConnection</c>, and reconnects its own media transport.
/// </summary>
public interface IGroupCallMediaSession : IAsyncDisposable
{
    ValueTask<GroupCallJoinPayload> PrepareJoinAsync(
        GroupCallJoinOptions options,
        CancellationToken cancellationToken);

    ValueTask ApplyServerTransportAsync(
        string paramsJson,
        bool presentation,
        CancellationToken cancellationToken);

    ValueTask SetMutedAsync(bool muted, CancellationToken cancellationToken);

    ValueTask SetVideoEnabledAsync(bool enabled, CancellationToken cancellationToken);

    ValueTask<GroupCallJoinPayload> PreparePresentationJoinAsync(CancellationToken cancellationToken);

    ValueTask StopPresentationAsync(CancellationToken cancellationToken);
}

/// <summary>One SSRC group of a remote video track, mirroring <c>groupCallParticipantVideoSourceGroup</c>.</summary>
public sealed record GroupCallVideoSourceGroup(string Semantics, IReadOnlyList<uint> Sources);

/// <summary>
/// One remote video stream of an accepted group call participant. Camera and presentation streams
/// are described by separate tracks; the descriptor itself carries no variant marker.
/// </summary>
/// <param name="PeerId">Telegram dialog ID: a positive user ID or a channel ID encoded as −1,000,000,000,000 minus the raw ID.</param>
/// <param name="Endpoint">Remote endpoint reported by Telegram.</param>
/// <param name="SourceGroups">RTP source groups reported for the endpoint.</param>
public sealed record GroupCallVideoTrack(long PeerId, string Endpoint,
    IReadOnlyList<GroupCallVideoSourceGroup> SourceGroups);

/// <summary>
/// Optional companion contract for a group media session that can receive remote video. The
/// manager uses it only when <see cref="ReceivesVideo"/> is true and never requires the
/// application to opt in.
/// </summary>
public interface IGroupCallVideoReceiver
{
    /// <summary>
    /// Opts in to remote video. When false the manager performs no video work at all and never
    /// calls <see cref="SynchronizeVideoTracksAsync"/>.
    /// </summary>
    bool ReceivesVideo { get; }

    /// <summary>
    /// Applies the complete desired set of remote video tracks for the current media attempt.
    /// Calls are coalesced and never overlap; an empty list releases every track. The
    /// implementation must remove tracks that are absent from <paramref name="tracks"/> and may
    /// ignore tracks it already receives.
    /// </summary>
    ValueTask SynchronizeVideoTracksAsync(IReadOnlyList<GroupCallVideoTrack> tracks,
        CancellationToken cancellationToken);
}

/// <summary>Base exception for call signaling and media-contract failures.</summary>
public class CallException : Exception
{
    public CallException(string message) : base(message) { }

    public CallException(string message, Exception innerException) : base(message, innerException) { }
}

/// <summary>The operation needs a real media engine that the application did not provide.</summary>
public sealed class CallMediaUnavailableException : CallException
{
    public CallMediaUnavailableException(string message) : base(message) { }

    public CallMediaUnavailableException(string message, Exception innerException) : base(message, innerException) { }
}

/// <summary>A call constructor, DH value, commitment or fingerprint violated the protocol.</summary>
public sealed class CallProtocolException : CallException
{
    public CallProtocolException(string message) : base(message) { }

    public CallProtocolException(string message, Exception innerException) : base(message, innerException) { }
}

/// <summary>The requested transition is not valid in the current call state.</summary>
public sealed class CallStateException : CallException
{
    public CallStateException(string message) : base(message) { }
}

/// <summary>The call id is not tracked by this manager.</summary>
public sealed class CallNotFoundException : CallException
{
    public CallNotFoundException(long callId) : base($"Call {callId} is not tracked by this client.") { }
}

/// <summary>The call feature exists in the schema but is intentionally not implemented.</summary>
public sealed class CallNotSupportedException : CallException
{
    public CallNotSupportedException(string message) : base(message) { }
}
