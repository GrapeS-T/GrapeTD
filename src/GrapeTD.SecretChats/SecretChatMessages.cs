namespace GrapeTD.SecretChats;

/// <summary>Plaintext of one secret chat message, normalized across all supported layers.</summary>
public abstract record SecretMessageContent
{
    /// <summary>Sender-chosen message identifier, used by read/delete/screenshot actions.</summary>
    public required long RandomId { get; init; }
}

/// <summary>An ordinary text message, optionally carrying media and entities.</summary>
public sealed record SecretTextContent : SecretMessageContent
{
    /// <summary>Message text.</summary>
    public required string Text { get; init; }

    /// <summary>Self-destruct timer for this message, in seconds; zero means no timer.</summary>
    public int TtlSeconds { get; init; }

    /// <summary>Attached media, or <see langword="null"/> for a plain message.</summary>
    public SecretMedia? Media { get; init; }

    /// <summary>Text formatting entities, or <see langword="null"/> when there are none.</summary>
    public IReadOnlyList<SecretMessageEntity>? Entities { get; init; }

    /// <summary>Bot username that produced the message, or <see langword="null"/>.</summary>
    public string? ViaBotName { get; init; }

    /// <summary>Random identifier of the message this one replies to, or <see langword="null"/>.</summary>
    public long? ReplyToRandomId { get; init; }

    /// <summary>Album identifier, or <see langword="null"/>.</summary>
    public long? GroupedId { get; init; }

    /// <summary>Whether the message was sent silently.</summary>
    public bool Silent { get; init; }
}

/// <summary>A service message carrying one <see cref="SecretServiceAction"/>.</summary>
public sealed record SecretServiceContent : SecretMessageContent
{
    /// <summary>The action carried by this service message.</summary>
    public required SecretServiceAction Action { get; init; }
}

/// <summary>
/// A message from a peer that advertises a layer newer than this implementation and uses a constructor this
/// build does not know. It is acknowledged in the sequence so the chat can continue, but not delivered as content.
/// </summary>
public sealed record SecretUnknownContent : SecretMessageContent;

/// <summary>Service actions defined by the secret chat schema.</summary>
public abstract record SecretServiceAction;

/// <summary>Sets the default self-destruct timer for the chat.</summary>
public sealed record SecretSetMessageTtlAction(int TtlSeconds) : SecretServiceAction;

/// <summary>Marks messages as read.</summary>
public sealed record SecretReadMessagesAction(IReadOnlyList<long> RandomIds) : SecretServiceAction;

/// <summary>Deletes messages on the peer.</summary>
public sealed record SecretDeleteMessagesAction(IReadOnlyList<long> RandomIds) : SecretServiceAction;

/// <summary>Reports that the user took a screenshot.</summary>
public sealed record SecretScreenshotMessagesAction(IReadOnlyList<long> RandomIds) : SecretServiceAction;

/// <summary>Deletes the whole chat history on the peer.</summary>
public sealed record SecretFlushHistoryAction : SecretServiceAction;

/// <summary>Requests retransmission of an inclusive transformed sequence range.</summary>
public sealed record SecretResendAction(int StartSeqNo, int EndSeqNo) : SecretServiceAction;

/// <summary>Reports the sender's current secret chat layer.</summary>
public sealed record SecretNotifyLayerAction(int Layer) : SecretServiceAction;

/// <summary>Reports the peer's typing state.</summary>
public sealed record SecretTypingAction(SendMessageAction Action) : SecretServiceAction;

/// <summary>Starts a re-keying instance.</summary>
public sealed record SecretRequestKeyAction(long ExchangeId, byte[] GA) : SecretServiceAction;

/// <summary>Answers a re-keying request with the responder's public value and key fingerprint.</summary>
public sealed record SecretAcceptKeyAction(long ExchangeId, byte[] GB, long KeyFingerprint) : SecretServiceAction;

/// <summary>Aborts a re-keying instance.</summary>
public sealed record SecretAbortKeyAction(long ExchangeId) : SecretServiceAction;

/// <summary>Commits a re-keying instance and switches the initiator to the new key.</summary>
public sealed record SecretCommitKeyAction(long ExchangeId, long KeyFingerprint) : SecretServiceAction;

/// <summary>A no-op used to let the peer discard the previous key.</summary>
public sealed record SecretNoopAction : SecretServiceAction;

/// <summary>Media attached to a secret chat message.</summary>
public abstract record SecretMedia;

/// <summary>No media.</summary>
public sealed record SecretEmptyMedia : SecretMedia;

/// <summary>An encrypted photo.</summary>
public sealed record SecretPhotoMedia(
    byte[] Thumb,
    int ThumbWidth,
    int ThumbHeight,
    int Width,
    int Height,
    int Size,
    byte[] Key,
    byte[] Iv,
    string Caption) : SecretMedia;

/// <summary>An encrypted video.</summary>
public sealed record SecretVideoMedia(
    byte[] Thumb,
    int ThumbWidth,
    int ThumbHeight,
    int Duration,
    string MimeType,
    int Width,
    int Height,
    int Size,
    byte[] Key,
    byte[] Iv,
    string Caption) : SecretMedia;

/// <summary>An encrypted document, including the attributes needed to interpret it.</summary>
public sealed record SecretDocumentMedia(
    byte[] Thumb,
    int ThumbWidth,
    int ThumbHeight,
    string MimeType,
    long Size,
    byte[] Key,
    byte[] Iv,
    IReadOnlyList<DocumentAttribute> Attributes,
    string Caption) : SecretMedia;

/// <summary>An encrypted voice/audio note.</summary>
public sealed record SecretAudioMedia(int Duration, string MimeType, int Size, byte[] Key, byte[] Iv) : SecretMedia;

/// <summary>A geographic point.</summary>
public sealed record SecretGeoPointMedia(double Latitude, double Longitude) : SecretMedia;

/// <summary>A shared contact.</summary>
public sealed record SecretContactMedia(string PhoneNumber, string FirstName, string LastName, int UserId) : SecretMedia;

/// <summary>A venue.</summary>
public sealed record SecretVenueMedia(
    double Latitude,
    double Longitude,
    string Title,
    string Address,
    string Provider,
    string VenueId) : SecretMedia;

/// <summary>A web page preview.</summary>
public sealed record SecretWebPageMedia(string Url) : SecretMedia;

/// <summary>A document already stored on Telegram, referenced by file identifier.</summary>
public sealed record SecretExternalDocumentMedia(
    long Id,
    long AccessHash,
    int Date,
    string MimeType,
    int Size,
    PhotoSize Thumb,
    int DcId,
    IReadOnlyList<DocumentAttribute> Attributes) : SecretMedia;

/// <summary>Document attributes used by secret chat media.</summary>
public abstract record DocumentAttribute;

/// <summary>Image dimensions.</summary>
public sealed record DocumentImageSizeAttribute(int Width, int Height) : DocumentAttribute;

/// <summary>Marks an animated (GIF) document.</summary>
public sealed record DocumentAnimatedAttribute : DocumentAttribute;

/// <summary>Marks a sticker; layer 46 and later carries the alternative text and sticker set.</summary>
public sealed record DocumentStickerAttribute(string AlternativeText, InputStickerSet StickerSet) : DocumentAttribute;

/// <summary>Sticker marker for peers below layer 46.</summary>
public sealed record DocumentLegacyStickerAttribute : DocumentAttribute;

/// <summary>Video dimensions and duration; layer 66 adds the round-video flag.</summary>
public sealed record DocumentVideoAttribute(bool RoundMessage, int Duration, int Width, int Height) : DocumentAttribute;

/// <summary>Video dimensions and duration for peers below layer 66.</summary>
public sealed record DocumentLegacyVideoAttribute(int Duration, int Width, int Height) : DocumentAttribute;

/// <summary>Audio metadata; fields beyond duration require the layer that introduced them.</summary>
public sealed record DocumentAudioAttribute(
    bool Voice,
    int Duration,
    string? Title,
    string? Performer,
    byte[]? Waveform) : DocumentAttribute;

/// <summary>Audio metadata for peers below layer 46 (layer 45 shape).</summary>
public sealed record DocumentLegacyAudioAttribute(int Duration, string Title, string Performer) : DocumentAttribute;

/// <summary>Original file name.</summary>
public sealed record DocumentFilenameAttribute(string FileName) : DocumentAttribute;

/// <summary>Message text entity, normalized across layers.</summary>
public abstract record SecretMessageEntity(int Offset, int Length);

/// <summary>Unknown entity kind.</summary>
public sealed record SecretUnknownEntity(int Offset, int Length) : SecretMessageEntity(Offset, Length);

/// <summary>Mention of a user name.</summary>
public sealed record SecretMentionEntity(int Offset, int Length) : SecretMessageEntity(Offset, Length);

/// <summary>Hashtag.</summary>
public sealed record SecretHashtagEntity(int Offset, int Length) : SecretMessageEntity(Offset, Length);

/// <summary>Bot command.</summary>
public sealed record SecretBotCommandEntity(int Offset, int Length) : SecretMessageEntity(Offset, Length);

/// <summary>URL.</summary>
public sealed record SecretUrlEntity(int Offset, int Length) : SecretMessageEntity(Offset, Length);

/// <summary>Email address.</summary>
public sealed record SecretEmailEntity(int Offset, int Length) : SecretMessageEntity(Offset, Length);

/// <summary>Bold text.</summary>
public sealed record SecretBoldEntity(int Offset, int Length) : SecretMessageEntity(Offset, Length);

/// <summary>Italic text.</summary>
public sealed record SecretItalicEntity(int Offset, int Length) : SecretMessageEntity(Offset, Length);

/// <summary>Monospace text.</summary>
public sealed record SecretCodeEntity(int Offset, int Length) : SecretMessageEntity(Offset, Length);

/// <summary>Preformatted text with an optional language.</summary>
public sealed record SecretPreEntity(int Offset, int Length, string Language) : SecretMessageEntity(Offset, Length);

/// <summary>Text with an explicit URL.</summary>
public sealed record SecretTextUrlEntity(int Offset, int Length, string Url) : SecretMessageEntity(Offset, Length);

/// <summary>Mention of a user by identifier.</summary>
public sealed record SecretMentionNameEntity(int Offset, int Length, long UserId) : SecretMessageEntity(Offset, Length);

/// <summary>Phone number.</summary>
public sealed record SecretPhoneEntity(int Offset, int Length) : SecretMessageEntity(Offset, Length);

/// <summary>Cashtag.</summary>
public sealed record SecretCashtagEntity(int Offset, int Length) : SecretMessageEntity(Offset, Length);

/// <summary>Bank card number.</summary>
public sealed record SecretBankCardEntity(int Offset, int Length) : SecretMessageEntity(Offset, Length);

/// <summary>Underlined text (layer 101).</summary>
public sealed record SecretUnderlineEntity(int Offset, int Length) : SecretMessageEntity(Offset, Length);

/// <summary>Struck-through text (layer 101).</summary>
public sealed record SecretStrikeEntity(int Offset, int Length) : SecretMessageEntity(Offset, Length);

/// <summary>Block quote (layer 101).</summary>
public sealed record SecretBlockquoteEntity(int Offset, int Length) : SecretMessageEntity(Offset, Length);

/// <summary>Spoiler text (layer 144).</summary>
public sealed record SecretSpoilerEntity(int Offset, int Length) : SecretMessageEntity(Offset, Length);

/// <summary>Custom emoji (layer 144).</summary>
public sealed record SecretCustomEmojiEntity(int Offset, int Length, long DocumentId) : SecretMessageEntity(Offset, Length);

/// <summary>Typing/upload action.</summary>
public abstract record SendMessageAction;

/// <summary>Typing.</summary>
public sealed record SendTypingAction : SendMessageAction;

/// <summary>Cancel any previous action.</summary>
public sealed record SendCancelAction : SendMessageAction;

/// <summary>Recording a video.</summary>
public sealed record SendRecordVideoAction : SendMessageAction;

/// <summary>Uploading a video.</summary>
public sealed record SendUploadVideoAction : SendMessageAction;

/// <summary>Recording audio.</summary>
public sealed record SendRecordAudioAction : SendMessageAction;

/// <summary>Uploading audio.</summary>
public sealed record SendUploadAudioAction : SendMessageAction;

/// <summary>Uploading a photo.</summary>
public sealed record SendUploadPhotoAction : SendMessageAction;

/// <summary>Uploading a document.</summary>
public sealed record SendUploadDocumentAction : SendMessageAction;

/// <summary>Choosing a location.</summary>
public sealed record SendGeoLocationAction : SendMessageAction;

/// <summary>Choosing a contact.</summary>
public sealed record SendChooseContactAction : SendMessageAction;

/// <summary>Recording a round video (layer 66).</summary>
public sealed record SendRecordRoundAction : SendMessageAction;

/// <summary>Uploading a round video (layer 66).</summary>
public sealed record SendUploadRoundAction : SendMessageAction;

/// <summary>A sticker set reference used by document attributes.</summary>
public abstract record InputStickerSet;

/// <summary>No sticker set.</summary>
public sealed record InputStickerSetEmpty : InputStickerSet;

/// <summary>A sticker set referenced by its short name.</summary>
public sealed record InputStickerSetShortName(string ShortName) : InputStickerSet;

/// <summary>One photo size, used by external document thumbnails.</summary>
public abstract record PhotoSize;

/// <summary>An empty photo size.</summary>
public sealed record PhotoSizeEmpty(string Type) : PhotoSize;

/// <summary>A remote photo size.</summary>
public sealed record PhotoSizeRemote(string Type, FileLocation Location, int Width, int Height, int Size) : PhotoSize;

/// <summary>A cached photo size with inline bytes.</summary>
public sealed record PhotoSizeCached(string Type, FileLocation Location, int Width, int Height, byte[] Bytes) : PhotoSize;

/// <summary>Location of a file used by a photo size.</summary>
public abstract record FileLocation;

/// <summary>An unavailable file location.</summary>
public sealed record FileLocationUnavailable(long VolumeId, int LocalId, long Secret) : FileLocation;

/// <summary>A file location on a data center.</summary>
public sealed record FileLocationDc(int DcId, long VolumeId, int LocalId, long Secret) : FileLocation;

/// <summary>Outer <c>encryptedMessage.file</c> information for an encrypted file.</summary>
public sealed record SecretChatFileInfo(long Id, long AccessHash, long Size, int DcId, int KeyFingerprint);

/// <summary>One decoded <c>decryptedMessageLayer</c>.</summary>
public sealed record DecryptedMessageLayer(
    byte[] RandomBytes,
    int Layer,
    int InSeqNo,
    int OutSeqNo,
    SecretMessageContent Message);
