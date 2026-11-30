using GrapeTD.Api.Schema;

namespace GrapeTD.Client;

public enum MediaAlbumKind
{
    Photo,
    Document,
    Video,
    Voice,
}

/// <summary>Per-message options for uploaded media. Captions are plain text plus optional entities.</summary>
public sealed class MediaSendOptions
{
    public static MediaSendOptions Default { get; } = new();

    /// <summary>Caption of a single media message; albums use each item's own caption.</summary>
    public string Caption { get; init; } = "";

    public MessageEntityBase[]? Entities { get; init; }

    public InputReplyToBase? ReplyTo { get; init; }

    public bool Silent { get; init; }

    public bool Background { get; init; }

    public bool ClearDraft { get; init; }

    public bool NoForwards { get; init; }

    public int? ScheduleDate { get; init; }

    public InputPeerBase? SendAs { get; init; }

    /// <summary>Reuse the original random ID only when retrying the same single-media operation.</summary>
    public long? RandomId { get; init; }
}

/// <summary>One album item: an upload source plus the typed attributes Telegram stores for it.</summary>
public sealed class MediaAlbumItem
{
    private MediaAlbumItem(MediaAlbumKind kind) => Kind = kind;

    public MediaAlbumKind Kind { get; }

    public Stream Content { get; private init; } = null!;

    public long? Length { get; private init; }

    public string FileName { get; private init; } = "";

    public string MimeType { get; private init; } = "";

    public string Caption { get; private init; } = "";

    public MessageEntityBase[]? Entities { get; private init; }

    public bool Spoiler { get; private init; }

    public int? TtlSeconds { get; private init; }

    public double Duration { get; private init; }

    public int Width { get; private init; }

    public int Height { get; private init; }

    public bool SupportsStreaming { get; private init; }

    public bool NoSound { get; private init; }

    public bool ForceFile { get; private init; }

    public static MediaAlbumItem Photo(
        Stream content,
        string fileName,
        long? length = null,
        string caption = "",
        MessageEntityBase[]? entities = null,
        bool spoiler = false,
        int? ttlSeconds = null) =>
        new(MediaAlbumKind.Photo)
        {
            Content = content,
            FileName = fileName,
            Length = length,
            Caption = caption,
            Entities = entities,
            Spoiler = spoiler,
            TtlSeconds = ttlSeconds,
        };

    public static MediaAlbumItem Document(
        Stream content,
        string fileName,
        string mimeType,
        long? length = null,
        string caption = "",
        MessageEntityBase[]? entities = null,
        bool forceFile = false,
        bool spoiler = false,
        int? ttlSeconds = null) =>
        new(MediaAlbumKind.Document)
        {
            Content = content,
            FileName = fileName,
            MimeType = mimeType,
            Length = length,
            Caption = caption,
            Entities = entities,
            ForceFile = forceFile,
            Spoiler = spoiler,
            TtlSeconds = ttlSeconds,
        };

    public static MediaAlbumItem Video(
        Stream content,
        string fileName,
        string mimeType,
        double duration,
        int width,
        int height,
        long? length = null,
        string caption = "",
        MessageEntityBase[]? entities = null,
        bool supportsStreaming = true,
        bool noSound = false,
        bool spoiler = false,
        int? ttlSeconds = null) =>
        new(MediaAlbumKind.Video)
        {
            Content = content,
            FileName = fileName,
            MimeType = mimeType,
            Duration = duration,
            Width = width,
            Height = height,
            Length = length,
            Caption = caption,
            Entities = entities,
            SupportsStreaming = supportsStreaming,
            NoSound = noSound,
            Spoiler = spoiler,
            TtlSeconds = ttlSeconds,
        };

    public static MediaAlbumItem Voice(
        Stream content,
        int duration,
        long? length = null,
        string caption = "",
        MessageEntityBase[]? entities = null,
        string fileName = "voice.ogg",
        string mimeType = "audio/ogg",
        bool spoiler = false) =>
        new(MediaAlbumKind.Voice)
        {
            Content = content,
            FileName = fileName,
            MimeType = mimeType,
            Duration = duration,
            Length = length,
            Caption = caption,
            Entities = entities,
            Spoiler = spoiler,
        };
}

public sealed partial class TelegramClient
{
    private MediaTransferClient? _media;

    /// <summary>Streaming upload/download for the same account and session as <see cref="Raw"/>.</summary>
    public MediaTransferClient Media
    {
        get
        {
            MediaTransferClient? existing = Volatile.Read(ref _media);
            if (existing is not null)
                return existing;
            var created = new MediaTransferClient(Raw);
            return Interlocked.CompareExchange(ref _media, created, null) ?? created;
        }
    }

    /// <summary>Uploads a photo and sends it as an <c>inputMediaUploadedPhoto</c>.</summary>
    public async ValueTask<UpdatesBase> SendPhotoAsync(
        InputPeerBase peer,
        Stream content,
        string fileName,
        long? length = null,
        bool spoiler = false,
        int? ttlSeconds = null,
        MediaSendOptions? options = null,
        MediaTransferOptions? transfer = null,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        long size = ResolveLength(content, length);
        MediaUploadResult upload = await Media.UploadAsync(content, size, fileName, transfer, cancellationToken)
            .ConfigureAwait(false);
        var media = new InputMediaUploadedPhoto
        {
            File = upload.File,
            Spoiler = spoiler,
            TtlSeconds = ttlSeconds,
        };
        return await SendUploadedMediaAsync(peer, media, options ?? MediaSendOptions.Default, timeout, cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>Uploads a file with a caller-supplied MIME type and typed document attributes.</summary>
    public async ValueTask<UpdatesBase> SendDocumentAsync(
        InputPeerBase peer,
        Stream content,
        string fileName,
        string mimeType,
        long? length = null,
        bool forceFile = false,
        bool spoiler = false,
        int? ttlSeconds = null,
        DocumentAttributeBase[]? attributes = null,
        MediaSendOptions? options = null,
        MediaTransferOptions? transfer = null,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(fileName);
        ArgumentException.ThrowIfNullOrEmpty(mimeType);
        long size = ResolveLength(content, length);
        MediaUploadResult upload = await Media.UploadAsync(content, size, fileName, transfer, cancellationToken)
            .ConfigureAwait(false);
        var typed = new List<DocumentAttributeBase> { new DocumentAttributeFilename { FileName = fileName } };
        if (attributes is not null)
            typed.AddRange(attributes);
        var media = new InputMediaUploadedDocument
        {
            File = upload.File,
            MimeType = mimeType,
            Attributes = [.. typed],
            ForceFile = forceFile,
            Spoiler = spoiler,
            TtlSeconds = ttlSeconds,
        };
        return await SendUploadedMediaAsync(peer, media, options ?? MediaSendOptions.Default, timeout, cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>Uploads a video as an <c>inputMediaUploadedDocument</c> with <c>documentAttributeVideo</c>.</summary>
    public async ValueTask<UpdatesBase> SendVideoAsync(
        InputPeerBase peer,
        Stream content,
        string fileName,
        string mimeType,
        double duration,
        int width,
        int height,
        long? length = null,
        bool supportsStreaming = true,
        bool noSound = false,
        bool round = false,
        bool spoiler = false,
        int? ttlSeconds = null,
        MediaSendOptions? options = null,
        MediaTransferOptions? transfer = null,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(fileName);
        ArgumentException.ThrowIfNullOrEmpty(mimeType);
        if (duration < 0 || double.IsNaN(duration) || double.IsInfinity(duration))
            throw new ArgumentOutOfRangeException(nameof(duration));
        ArgumentOutOfRangeException.ThrowIfNegative(width);
        ArgumentOutOfRangeException.ThrowIfNegative(height);
        long size = ResolveLength(content, length);
        MediaUploadResult upload = await Media.UploadAsync(content, size, fileName, transfer, cancellationToken)
            .ConfigureAwait(false);
        var media = new InputMediaUploadedDocument
        {
            File = upload.File,
            MimeType = mimeType,
            Attributes =
            [
                new DocumentAttributeFilename { FileName = fileName },
                new DocumentAttributeVideo
                {
                    Duration = duration,
                    W = width,
                    H = height,
                    SupportsStreaming = supportsStreaming,
                    RoundMessage = round,
                    Nosound = noSound,
                },
            ],
            NosoundVideo = noSound,
            Spoiler = spoiler,
            TtlSeconds = ttlSeconds,
        };
        return await SendUploadedMediaAsync(peer, media, options ?? MediaSendOptions.Default, timeout, cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>Uploads a voice message as an <c>inputMediaUploadedDocument</c> with <c>documentAttributeAudio</c>.</summary>
    public async ValueTask<UpdatesBase> SendVoiceAsync(
        InputPeerBase peer,
        Stream content,
        int duration,
        long? length = null,
        string fileName = "voice.ogg",
        string mimeType = "audio/ogg",
        bool spoiler = false,
        MediaSendOptions? options = null,
        MediaTransferOptions? transfer = null,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(duration);
        ArgumentException.ThrowIfNullOrEmpty(fileName);
        ArgumentException.ThrowIfNullOrEmpty(mimeType);
        long size = ResolveLength(content, length);
        MediaUploadResult upload = await Media.UploadAsync(content, size, fileName, transfer, cancellationToken)
            .ConfigureAwait(false);
        var media = new InputMediaUploadedDocument
        {
            File = upload.File,
            MimeType = mimeType,
            Attributes =
            [
                new DocumentAttributeFilename { FileName = fileName },
                new DocumentAttributeAudio { Voice = true, Duration = duration },
            ],
            Spoiler = spoiler,
        };
        return await SendUploadedMediaAsync(peer, media, options ?? MediaSendOptions.Default, timeout, cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>Uploads and sends up to ten typed items as one album.</summary>
    public async ValueTask<UpdatesBase> SendAlbumAsync(
        InputPeerBase peer,
        IReadOnlyList<MediaAlbumItem> items,
        MediaSendOptions? options = null,
        MediaTransferOptions? transfer = null,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(items);
        if (items.Count is < 1 or > 10)
            throw new ArgumentOutOfRangeException(nameof(items), items.Count, "An album holds between 1 and 10 items.");
        MediaSendOptions sendOptions = options ?? MediaSendOptions.Default;
        var singles = new InputSingleMedia[items.Count];
        for (int index = 0; index < items.Count; index++)
        {
            MediaAlbumItem item = items[index] ?? throw new ArgumentException("An album item is null.", nameof(items));
            InputMediaBase media = await PrepareAlbumItemAsync(item, transfer, cancellationToken).ConfigureAwait(false);
            singles[index] = new InputSingleMedia
            {
                Media = media,
                RandomId = CreateRandomId(),
                Message = item.Caption,
                Entities = item.Entities,
            };
        }
        return await Raw.InvokeFacadeAsync(new MessagesSendMultiMedia
        {
            Peer = peer,
            MultiMedia = singles,
            Silent = sendOptions.Silent,
            Background = sendOptions.Background,
            ClearDraft = sendOptions.ClearDraft,
            Noforwards = sendOptions.NoForwards,
            ReplyTo = sendOptions.ReplyTo,
            ScheduleDate = sendOptions.ScheduleDate,
            SendAs = sendOptions.SendAs,
        }, timeout, unknownRetries: 1, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Uploads media without sending it. The returned typed media can be reused in several messages, but
    /// Telegram may expire the uploaded file; do not treat it as permanent storage.
    /// </summary>
    public ValueTask<MessageMediaBase> UploadMediaAsync(
        InputPeerBase peer,
        InputMediaBase media,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(media);
        return Raw.InvokeFacadeAsync(new MessagesUploadMedia { Peer = peer, Media = media }, timeout,
            unknownRetries: 0, cancellationToken);
    }

    private async ValueTask<InputMediaBase> PrepareAlbumItemAsync(
        MediaAlbumItem item,
        MediaTransferOptions? transfer,
        CancellationToken cancellationToken)
    {
        long size = ResolveLength(item.Content, item.Length);
        MediaUploadResult upload = await Media.UploadAsync(item.Content, size, item.FileName, transfer, cancellationToken)
            .ConfigureAwait(false);
        return item.Kind switch
        {
            MediaAlbumKind.Photo => new InputMediaUploadedPhoto
            {
                File = upload.File,
                Spoiler = item.Spoiler,
                TtlSeconds = item.TtlSeconds,
            },
            MediaAlbumKind.Video => new InputMediaUploadedDocument
            {
                File = upload.File,
                MimeType = item.MimeType,
                Attributes =
                [
                    new DocumentAttributeFilename { FileName = item.FileName },
                    new DocumentAttributeVideo
                    {
                        Duration = item.Duration,
                        W = item.Width,
                        H = item.Height,
                        SupportsStreaming = item.SupportsStreaming,
                        Nosound = item.NoSound,
                    },
                ],
                NosoundVideo = item.NoSound,
                Spoiler = item.Spoiler,
                TtlSeconds = item.TtlSeconds,
            },
            MediaAlbumKind.Voice => new InputMediaUploadedDocument
            {
                File = upload.File,
                MimeType = item.MimeType,
                Attributes =
                [
                    new DocumentAttributeFilename { FileName = item.FileName },
                    new DocumentAttributeAudio { Voice = true, Duration = (int)item.Duration },
                ],
                Spoiler = item.Spoiler,
            },
            _ => new InputMediaUploadedDocument
            {
                File = upload.File,
                MimeType = item.MimeType,
                Attributes = [new DocumentAttributeFilename { FileName = item.FileName }],
                ForceFile = item.ForceFile,
                Spoiler = item.Spoiler,
                TtlSeconds = item.TtlSeconds,
            },
        };
    }

    private ValueTask<UpdatesBase> SendUploadedMediaAsync(
        InputPeerBase peer,
        InputMediaBase media,
        MediaSendOptions options,
        TimeSpan? timeout,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(peer);
        if (options.RandomId == 0)
            throw new ArgumentOutOfRangeException(nameof(options), "The random ID cannot be zero.");
        return Raw.InvokeFacadeAsync(new MessagesSendMedia
        {
            Peer = peer,
            Media = media,
            Message = options.Caption,
            Entities = options.Entities,
            ReplyTo = options.ReplyTo,
            Silent = options.Silent,
            Background = options.Background,
            ClearDraft = options.ClearDraft,
            Noforwards = options.NoForwards,
            ScheduleDate = options.ScheduleDate,
            SendAs = options.SendAs,
            RandomId = options.RandomId ?? CreateRandomId(),
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    private static long ResolveLength(Stream content, long? length)
    {
        ArgumentNullException.ThrowIfNull(content);
        if (length is { } explicitLength)
        {
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(explicitLength);
            return explicitLength;
        }
        if (content.CanSeek)
        {
            long remaining = content.Length - content.Position;
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(remaining, nameof(content));
            return remaining;
        }
        throw new ArgumentException("Pass the content length for a non-seekable stream.", nameof(length));
    }
}
