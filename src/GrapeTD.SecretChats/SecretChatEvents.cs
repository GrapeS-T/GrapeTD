namespace GrapeTD.SecretChats;

/// <summary>Lifecycle state of one secret chat.</summary>
public enum SecretChatSessionState
{
    /// <summary>No handshake result yet.</summary>
    Empty,

    /// <summary>This side sent <c>messages.requestEncryption</c> and awaits <c>encryptedChat</c>.</summary>
    WaitRequestResponse,

    /// <summary>This side sent <c>messages.acceptEncryption</c> and awaits confirmation.</summary>
    WaitAcceptResponse,

    /// <summary>Keys are installed and messages may be exchanged.</summary>
    Ready,

    /// <summary>The chat was discarded; keys are destroyed.</summary>
    Discarded,
}

/// <summary>Delivery outcome of one inbound encrypted message.</summary>
public enum SecretChatDelivery
{
    /// <summary>The message was authenticated, ordered, and is delivered in this result.</summary>
    Delivered,

    /// <summary>The message is authentic but follows a hole; it is durably queued.</summary>
    Queued,

    /// <summary>The message was already processed; it is not delivered again.</summary>
    Duplicate,

    /// <summary>The message violated the protocol; the chat is discarded.</summary>
    Fatal,
}

/// <summary>Event produced by the secret chat protocol for the application.</summary>
public abstract record SecretChatEvent(long ChatId);

/// <summary>An ordinary text message.</summary>
public sealed record SecretChatTextEvent(long ChatId, int Date, SecretTextContent Content) : SecretChatEvent(ChatId)
{
    /// <summary>Location of the file carried with this message, including after gap recovery.</summary>
    public SecretChatFileInfo? File { get; init; }
}

/// <summary>A service message.</summary>
public sealed record SecretChatServiceEvent(long ChatId, int Date, SecretServiceAction Action) : SecretChatEvent(ChatId);

/// <summary>The chat default self-destruct timer changed.</summary>
public sealed record SecretChatTtlChangedEvent(long ChatId, int TtlSeconds) : SecretChatEvent(ChatId);

/// <summary>The peer marked messages as read.</summary>
public sealed record SecretChatReadEvent(long ChatId, IReadOnlyList<long> RandomIds) : SecretChatEvent(ChatId);

/// <summary>The peer deleted messages.</summary>
public sealed record SecretChatDeletedEvent(long ChatId, IReadOnlyList<long> RandomIds) : SecretChatEvent(ChatId);

/// <summary>The peer reported a screenshot.</summary>
public sealed record SecretChatScreenshotEvent(long ChatId, IReadOnlyList<long> RandomIds) : SecretChatEvent(ChatId);

/// <summary>The peer flushed the chat history.</summary>
public sealed record SecretChatHistoryFlushedEvent(long ChatId) : SecretChatEvent(ChatId);

/// <summary>The peer's typing state changed.</summary>
public sealed record SecretChatTypingEvent(long ChatId, SendMessageAction Action) : SecretChatEvent(ChatId);

/// <summary>The peer reported a new secret chat layer.</summary>
public sealed record SecretChatPeerLayerEvent(long ChatId, int Layer) : SecretChatEvent(ChatId);

/// <summary>The peer's layer is newer than this implementation, so some constructors may be unknown.</summary>
public sealed record SecretChatPeerLayerNewerEvent(long ChatId, int Layer) : SecretChatEvent(ChatId);

/// <summary>A re-key completed and the current key changed.</summary>
public sealed record SecretChatKeyChangedEvent(long ChatId, long Fingerprint, bool LocalInitiated) : SecretChatEvent(ChatId);

/// <summary>A re-key instance was aborted.</summary>
public sealed record SecretChatKeyAbortedEvent(long ChatId, long ExchangeId) : SecretChatEvent(ChatId);

/// <summary>The previous key was discarded after all gaps closed.</summary>
public sealed record SecretChatOldKeyForgottenEvent(long ChatId) : SecretChatEvent(ChatId);

/// <summary>A sequence hole was detected and a retransmission request was produced.</summary>
public sealed record SecretChatGapEvent(long ChatId, int StartIndex, int EndIndex) : SecretChatEvent(ChatId);

/// <summary>A message from a newer peer layer used a constructor this build cannot decode.</summary>
public sealed record SecretChatUnsupportedMessageEvent(long ChatId, int Layer) : SecretChatEvent(ChatId);

/// <summary>The chat was discarded and its keys destroyed.</summary>
public sealed record SecretChatDiscardedEvent(long ChatId, bool HistoryDeleted) : SecretChatEvent(ChatId);

/// <summary>A protocol violation; the chat is discarded.</summary>
public sealed record SecretChatFatalEvent(long ChatId, string Reason) : SecretChatEvent(ChatId);

/// <summary>An encrypted packet ready for a transport RPC.</summary>
public sealed record SecretChatOutboundPacket(
    long RandomId,
    SecretChatOutboundKind Kind,
    byte[] Packet,
    SecretChatFileInfo? File,
    bool Silent = false);

/// <summary>Result of feeding one encrypted packet into a session.</summary>
public sealed record SecretChatReceiveResult(
    SecretChatDelivery Delivery,
    IReadOnlyList<SecretChatEvent> Events,
    IReadOnlyList<SecretChatOutboundPacket> Outbound,
    IReadOnlyList<SecretChatOutboundEntry> Resend,
    string? Problem = null);

/// <summary>Options for sending one ordinary secret chat message.</summary>
public sealed record SecretChatSendOptions
{
    /// <summary>Self-destruct timer for this message in seconds; zero means the chat default.</summary>
    public int TtlSeconds { get; init; }

    /// <summary>Random identifier of the message being replied to.</summary>
    public long? ReplyToRandomId { get; init; }

    /// <summary>Album identifier.</summary>
    public long? GroupedId { get; init; }

    /// <summary>Send without notification.</summary>
    public bool Silent { get; init; }

    /// <summary>Bot username that produced the message.</summary>
    public string? ViaBotName { get; init; }

    /// <summary>Formatting entities.</summary>
    public IReadOnlyList<SecretMessageEntity>? Entities { get; init; }

    /// <summary>Media to attach.</summary>
    public SecretMedia? Media { get; init; }

    /// <summary>Uploaded encrypted file information when <see cref="Media"/> is encrypted media.</summary>
    public SecretChatFileInfo? File { get; init; }
}

/// <summary>An inbound <c>updateEncryption</c>, independent of the generated API schema.</summary>
public abstract record SecretChatUpdate(long ChatId);

/// <summary>An inbound chat request from the peer.</summary>
public sealed record SecretChatRequestedUpdate(
    long ChatId,
    long AccessHash,
    int Date,
    long AdminId,
    long ParticipantId,
    byte[] GA,
    int? FolderId) : SecretChatUpdate(ChatId);

/// <summary>The server created the chat and awaits this side's decision.</summary>
public sealed record SecretChatWaitingUpdate(
    long ChatId,
    long AccessHash,
    int Date,
    long AdminId,
    long ParticipantId) : SecretChatUpdate(ChatId);

/// <summary>The peer accepted and supplied its Diffie-Hellman public value.</summary>
public sealed record SecretChatAcceptedUpdate(
    long ChatId,
    long AccessHash,
    int Date,
    long AdminId,
    long ParticipantId,
    byte[] GAOrB,
    long KeyFingerprint) : SecretChatUpdate(ChatId);

/// <summary>The chat was discarded.</summary>
public sealed record SecretChatDiscardedUpdate(long ChatId, bool HistoryDeleted) : SecretChatUpdate(ChatId);

/// <summary>An empty placeholder update.</summary>
public sealed record SecretChatEmptyUpdate(long ChatId) : SecretChatUpdate(ChatId);

/// <summary>Diffie-Hellman configuration returned by <c>messages.getDhConfig</c>.</summary>
public sealed record SecretChatDhConfig(int G, byte[] P, int Version);

/// <summary>Chat identity returned by request/accept encryption.</summary>
public sealed record SecretChatChatInfo(long ChatId, long AccessHash, int Date);

/// <summary>
/// Transport operations a secret chat manager needs. The account client implements this over its RPC layer;
/// the manager never fabricates a transport or reports a send that did not happen.
/// </summary>
public interface ISecretChatRpc
{
    /// <summary>Calls <c>messages.getDhConfig</c>.</summary>
    ValueTask<SecretChatDhConfig> GetDhConfigAsync(int version, CancellationToken cancellationToken = default);

    /// <summary>Calls <c>messages.requestEncryption</c>.</summary>
    ValueTask<SecretChatChatInfo> RequestEncryptionAsync(
        long userId,
        long userAccessHash,
        int randomId,
        byte[] gA,
        CancellationToken cancellationToken = default);

    /// <summary>Calls <c>messages.acceptEncryption</c>.</summary>
    ValueTask<SecretChatChatInfo> AcceptEncryptionAsync(
        long chatId,
        long accessHash,
        byte[] gB,
        long keyFingerprint,
        CancellationToken cancellationToken = default);

    /// <summary>Calls <c>messages.discardEncryption</c>.</summary>
    ValueTask DiscardEncryptionAsync(long chatId, bool deleteHistory, CancellationToken cancellationToken = default);

    /// <summary>Calls <c>messages.sendEncrypted</c> and returns the server date.</summary>
    ValueTask<int> SendEncryptedAsync(
        long chatId,
        long accessHash,
        long randomId,
        byte[] data,
        bool silent,
        CancellationToken cancellationToken = default);

    /// <summary>Calls <c>messages.sendEncryptedService</c> and returns the server date.</summary>
    ValueTask<int> SendEncryptedServiceAsync(
        long chatId,
        long accessHash,
        long randomId,
        byte[] data,
        CancellationToken cancellationToken = default);

    /// <summary>Calls <c>messages.sendEncryptedFile</c> and returns the server date.</summary>
    ValueTask<int> SendEncryptedFileAsync(
        long chatId,
        long accessHash,
        long randomId,
        byte[] data,
        SecretChatFileInfo file,
        bool silent,
        CancellationToken cancellationToken = default);

    /// <summary>Calls <c>messages.setEncryptedTyping</c>.</summary>
    ValueTask SetTypingAsync(long chatId, long accessHash, bool typing, CancellationToken cancellationToken = default);

    /// <summary>Calls <c>messages.receivedQueue</c> for a durable qts value.</summary>
    ValueTask<IReadOnlyList<long>> ReceivedQueueAsync(int maxQts, CancellationToken cancellationToken = default);
}

/// <summary>Result of applying an <c>updateEncryption</c>.</summary>
public sealed record SecretChatUpdateResult(
    SecretChatSessionState State,
    IReadOnlyList<SecretChatEvent> Events,
    IReadOnlyList<SecretChatOutboundPacket> Outbound);

/// <summary>Result of an inbound encrypted message after qts bookkeeping.</summary>
public sealed record SecretChatInboundResult(
    long ChatId,
    SecretChatDelivery Delivery,
    IReadOnlyList<SecretChatEvent> Events,
    int DurableQts,
    string? Problem = null)
{
    /// <summary>Outer delivery identifier for idempotent processing of the entire batch.</summary>
    public long RandomId { get; init; }
}

/// <summary>Public summary of one managed secret chat.</summary>
public sealed record SecretChatInfo(
    long ChatId,
    long AccessHash,
    long PeerUserId,
    SecretChatRole Role,
    SecretChatSessionState State,
    int Layer,
    int TtlSeconds,
    long CurrentFingerprint);
