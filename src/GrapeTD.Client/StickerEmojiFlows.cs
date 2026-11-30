using GrapeTD.Api.Schema;

namespace GrapeTD.Client;

public sealed partial class TelegramClient
{
    /// <summary>Reads a sticker set. A retry re-reads the snapshot.</summary>
    public ValueTask<MessagesStickerSetBase> GetStickerSetAsync(InputStickerSetBase set, int hash = 0,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(set);
        return Raw.InvokeFacadeAsync(new MessagesGetStickerSet { Stickerset = set, Hash = hash },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads installed sticker sets. A retry re-reads the snapshot.</summary>
    public ValueTask<MessagesAllStickersBase> GetAllStickersAsync(long hash = 0, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new MessagesGetAllStickers { Hash = hash },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads installed mask sets. A retry re-reads the snapshot.</summary>
    public ValueTask<MessagesAllStickersBase> GetMaskStickersAsync(long hash = 0, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new MessagesGetMaskStickers { Hash = hash },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads installed emoji sets. A retry re-reads the snapshot.</summary>
    public ValueTask<MessagesAllStickersBase> GetEmojiStickersAsync(long hash = 0, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new MessagesGetEmojiStickers { Hash = hash },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads featured sticker sets. A retry re-reads the snapshot.</summary>
    public ValueTask<MessagesFeaturedStickersBase> GetFeaturedStickersAsync(long hash = 0, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new MessagesGetFeaturedStickers { Hash = hash },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads featured emoji sets. A retry re-reads the snapshot.</summary>
    public ValueTask<MessagesFeaturedStickersBase> GetFeaturedEmojiStickersAsync(long hash = 0,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new MessagesGetFeaturedEmojiStickers { Hash = hash },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads recent stickers. A retry re-reads the snapshot.</summary>
    public ValueTask<MessagesRecentStickersBase> GetRecentStickersAsync(bool attached = false, long hash = 0,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new MessagesGetRecentStickers { Attached = attached, Hash = hash },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads favourite stickers. A retry re-reads the snapshot.</summary>
    public ValueTask<MessagesFavedStickersBase> GetFavedStickersAsync(long hash = 0, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new MessagesGetFavedStickers { Hash = hash },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads archived sticker sets. A retry reads a new page snapshot.</summary>
    public ValueTask<MessagesArchivedStickers> GetArchivedStickersAsync(long offsetId = 0, int limit = 100,
        bool masks = false, bool emojis = false, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        if (limit is < 1 or > 100)
            throw new ArgumentOutOfRangeException(nameof(limit));
        ArgumentOutOfRangeException.ThrowIfNegative(offsetId);
        return Raw.InvokeFacadeAsync(new MessagesGetArchivedStickers
        {
            OffsetId = offsetId,
            Limit = limit,
            Masks = masks,
            Emojis = emojis,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads sticker sets created by the account. A retry reads a new page snapshot.</summary>
    public ValueTask<MessagesMyStickers> GetMyStickersAsync(long offsetId = 0, int limit = 100,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        if (limit is < 1 or > 100)
            throw new ArgumentOutOfRangeException(nameof(limit));
        ArgumentOutOfRangeException.ThrowIfNegative(offsetId);
        return Raw.InvokeFacadeAsync(new MessagesGetMyStickers { OffsetId = offsetId, Limit = limit },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads sticker sets attached to a media item. A retry re-reads the snapshot.</summary>
    public ValueTask<StickerSetCoveredBase[]> GetAttachedStickersAsync(InputStickeredMediaBase media,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(media);
        return Raw.InvokeFacadeAsync(new MessagesGetAttachedStickers { Media = media },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Searches sticker sets. A retry reads a new result snapshot.</summary>
    public ValueTask<MessagesFoundStickerSetsBase> SearchStickerSetsAsync(string query, bool excludeFeatured = false,
        long hash = 0, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        return Raw.InvokeFacadeAsync(new MessagesSearchStickerSets
        {
            Q = query,
            ExcludeFeatured = excludeFeatured,
            Hash = hash,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Searches emoji sticker sets. A retry reads a new result snapshot.</summary>
    public ValueTask<MessagesFoundStickerSetsBase> SearchEmojiStickerSetsAsync(string query,
        bool excludeFeatured = false, long hash = 0, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        return Raw.InvokeFacadeAsync(new MessagesSearchEmojiStickerSets
        {
            Q = query,
            ExcludeFeatured = excludeFeatured,
            Hash = hash,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Installs a sticker set. Installing an installed set is harmless.</summary>
    public ValueTask<MessagesStickerSetInstallResultBase> InstallStickerSetAsync(InputStickerSetBase set,
        bool archived = false, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(set);
        return Raw.InvokeFacadeAsync(new MessagesInstallStickerSet { Stickerset = set, Archived = archived },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Uninstalls a sticker set. Removing an absent set is harmless.</summary>
    public ValueTask<bool> UninstallStickerSetAsync(InputStickerSetBase set, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(set);
        return Raw.InvokeFacadeAsync(new MessagesUninstallStickerSet { Stickerset = set },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Adds or removes a favourite sticker. Repeating the same value is safe.</summary>
    public ValueTask<bool> FaveStickerAsync(InputDocumentBase sticker, bool unfave = false, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(sticker);
        return Raw.InvokeFacadeAsync(new MessagesFaveSticker { Id = sticker, Unfave = unfave },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Adds or removes a recent sticker. Repeating the same value is safe.</summary>
    public ValueTask<bool> SaveRecentStickerAsync(InputDocumentBase sticker, bool unsave = false,
        bool attached = false, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(sticker);
        return Raw.InvokeFacadeAsync(new MessagesSaveRecentSticker
        {
            Id = sticker,
            Unsave = unsave,
            Attached = attached,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Marks featured sets as read. Repeating the marker is safe.</summary>
    public ValueTask<bool> ReadFeaturedStickersAsync(long[] setIds, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(setIds);
        return Raw.InvokeFacadeAsync(new MessagesReadFeaturedStickers { Id = setIds },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Checks a proposed sticker-set short name. A retry re-reads the answer.</summary>
    public ValueTask<bool> CheckStickerShortNameAsync(string shortName, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(shortName);
        return Raw.InvokeFacadeAsync(new StickersCheckShortName { ShortName = shortName },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Suggests a sticker-set short name from a title. A retry re-reads the answer.</summary>
    public ValueTask<StickersSuggestedShortName> SuggestStickerShortNameAsync(string title,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(title);
        return Raw.InvokeFacadeAsync(new StickersSuggestShortName { Title = title },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>
    /// Creates a sticker or emoji set. Documents must already be uploaded through the media pipeline.
    /// An unknown outcome is not replayed.
    /// </summary>
    public ValueTask<MessagesStickerSetBase> CreateStickerSetAsync(InputUserBase owner, string title,
        string shortName, InputStickerSetItem[] stickers, bool masks = false, bool emojis = false,
        bool textColor = false, InputDocumentBase? thumb = null, string? software = null, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(owner);
        ArgumentException.ThrowIfNullOrWhiteSpace(title);
        ArgumentException.ThrowIfNullOrWhiteSpace(shortName);
        ArgumentNullException.ThrowIfNull(stickers);
        return Raw.InvokeFacadeAsync(new StickersCreateStickerSet
        {
            UserId = owner,
            Title = title,
            ShortName = shortName,
            Stickers = stickers,
            Masks = masks,
            Emojis = emojis,
            TextColor = textColor,
            Thumb = thumb,
            Software = software,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Adds a sticker to an owned set. An unknown outcome is not replayed.</summary>
    public ValueTask<MessagesStickerSetBase> AddStickerToSetAsync(InputStickerSetBase set,
        InputStickerSetItem sticker, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(set);
        ArgumentNullException.ThrowIfNull(sticker);
        return Raw.InvokeFacadeAsync(new StickersAddStickerToSet { Stickerset = set, Sticker = sticker },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Removes a sticker from an owned set. An unknown outcome is not replayed.</summary>
    public ValueTask<MessagesStickerSetBase> RemoveStickerFromSetAsync(InputDocumentBase sticker,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(sticker);
        return Raw.InvokeFacadeAsync(new StickersRemoveStickerFromSet { Sticker = sticker },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Moves a sticker inside its set. An unknown outcome is not replayed.</summary>
    public ValueTask<MessagesStickerSetBase> ChangeStickerPositionAsync(InputDocumentBase sticker, int position,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(sticker);
        ArgumentOutOfRangeException.ThrowIfNegative(position);
        return Raw.InvokeFacadeAsync(new StickersChangeStickerPosition
        {
            Sticker = sticker,
            Position = position,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Replaces a sticker in an owned set. An unknown outcome is not replayed.</summary>
    public ValueTask<MessagesStickerSetBase> ReplaceStickerAsync(InputDocumentBase sticker,
        InputStickerSetItem newSticker, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(sticker);
        ArgumentNullException.ThrowIfNull(newSticker);
        return Raw.InvokeFacadeAsync(new StickersReplaceSticker { Sticker = sticker, NewSticker = newSticker },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Changes sticker metadata. An unknown outcome is not replayed.</summary>
    public ValueTask<MessagesStickerSetBase> ChangeStickerAsync(InputDocumentBase sticker, string? emoji = null,
        MaskCoords? maskCoords = null, string? keywords = null, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(sticker);
        return Raw.InvokeFacadeAsync(new StickersChangeSticker
        {
            Sticker = sticker,
            Emoji = emoji,
            MaskCoords = maskCoords,
            Keywords = keywords,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Sets a sticker-set thumbnail. An unknown outcome is not replayed.</summary>
    public ValueTask<MessagesStickerSetBase> SetStickerSetThumbAsync(InputStickerSetBase set,
        InputDocumentBase? thumb = null, long? thumbDocumentId = null, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(set);
        return Raw.InvokeFacadeAsync(new StickersSetStickerSetThumb
        {
            Stickerset = set,
            Thumb = thumb,
            ThumbDocumentId = thumbDocumentId,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Renames an owned sticker set. An unknown outcome is not replayed.</summary>
    public ValueTask<MessagesStickerSetBase> RenameStickerSetAsync(InputStickerSetBase set, string title,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(set);
        ArgumentException.ThrowIfNullOrWhiteSpace(title);
        return Raw.InvokeFacadeAsync(new StickersRenameStickerSet { Stickerset = set, Title = title },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Deletes an owned sticker set. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> DeleteStickerSetAsync(InputStickerSetBase set, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(set);
        return Raw.InvokeFacadeAsync(new StickersDeleteStickerSet { Stickerset = set },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Reads emoji keywords for a language. A retry re-reads the snapshot.</summary>
    public ValueTask<EmojiKeywordsDifference> GetEmojiKeywordsAsync(string languageCode, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(languageCode);
        return Raw.InvokeFacadeAsync(new MessagesGetEmojiKeywords { LangCode = languageCode },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads an emoji keyword delta since a version. A retry re-reads the delta.</summary>
    public ValueTask<EmojiKeywordsDifference> GetEmojiKeywordsDifferenceAsync(string languageCode, int fromVersion,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(languageCode);
        ArgumentOutOfRangeException.ThrowIfNegative(fromVersion);
        return Raw.InvokeFacadeAsync(new MessagesGetEmojiKeywordsDifference
        {
            LangCode = languageCode,
            FromVersion = fromVersion,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads emoji keyword language metadata. A retry re-reads the snapshot.</summary>
    public ValueTask<EmojiLanguage[]> GetEmojiKeywordLanguagesAsync(string[] languageCodes, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(languageCodes);
        return Raw.InvokeFacadeAsync(new MessagesGetEmojiKeywordsLanguages { LangCodes = languageCodes },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads the emoji keyword URL for a language. A retry re-reads it.</summary>
    public ValueTask<EmojiURL> GetEmojiUrlAsync(string languageCode, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(languageCode);
        return Raw.InvokeFacadeAsync(new MessagesGetEmojiURL { LangCode = languageCode },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads custom emoji documents by ID. A retry re-reads the documents.</summary>
    public ValueTask<DocumentBase[]> GetCustomEmojiDocumentsAsync(long[] documentIds, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(documentIds);
        return Raw.InvokeFacadeAsync(new MessagesGetCustomEmojiDocuments { DocumentId = documentIds },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Searches custom emoji by emoticon. A retry re-reads the result.</summary>
    public ValueTask<EmojiListBase> SearchCustomEmojiAsync(string emoticon, long hash = 0,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(emoticon);
        return Raw.InvokeFacadeAsync(new MessagesSearchCustomEmoji { Emoticon = emoticon, Hash = hash },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads emoji groups used in messages. A retry re-reads the snapshot.</summary>
    public ValueTask<MessagesEmojiGroupsBase> GetEmojiGroupsAsync(int hash = 0, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new MessagesGetEmojiGroups { Hash = hash },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads emoji status groups. A retry re-reads the snapshot.</summary>
    public ValueTask<MessagesEmojiGroupsBase> GetEmojiStatusGroupsAsync(int hash = 0, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new MessagesGetEmojiStatusGroups { Hash = hash },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads emoji profile-photo groups. A retry re-reads the snapshot.</summary>
    public ValueTask<MessagesEmojiGroupsBase> GetEmojiProfilePhotoGroupsAsync(int hash = 0,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new MessagesGetEmojiProfilePhotoGroups { Hash = hash },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads emoji sticker groups. A retry re-reads the snapshot.</summary>
    public ValueTask<MessagesEmojiGroupsBase> GetEmojiStickerGroupsAsync(int hash = 0, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new MessagesGetEmojiStickerGroups { Hash = hash },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads emoji metadata used by games. A retry re-reads the snapshot.</summary>
    public ValueTask<MessagesEmojiGameInfoBase> GetEmojiGameInfoAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new MessagesGetEmojiGameInfo(), timeout, unknownRetries: 1, cancellationToken);
}
