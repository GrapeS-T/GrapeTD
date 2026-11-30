using GrapeTD.Api.Schema;

namespace GrapeTD.Client;

/// <summary>Result of a story post that first checks the daily quota.</summary>
public closed record class StoryPostOutcome;
/// <summary>The server accepted the story.</summary>
public sealed record class StoryPosted(UpdatesBase Updates) : StoryPostOutcome;
/// <summary>The account cannot post another story in the current period.</summary>
public sealed record class StoryQuotaExhausted(int Remaining) : StoryPostOutcome;

public sealed partial class TelegramClient
{
    /// <summary>Reads how many stories this account can still post. A retry re-reads the answer.</summary>
    public ValueTask<StoriesCanSendStoryCount> CanSendStoryAsync(InputPeerBase peer, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        return Raw.InvokeFacadeAsync(new StoriesCanSendStory { Peer = peer },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>
    /// Checks the story quota, then posts. Pass the original random ID again only to resume the same story;
    /// an unknown outcome is not replayed by the client.
    /// </summary>
    public async ValueTask<StoryPostOutcome> PostStoryAsync(InputPeerBase peer, InputMediaBase media,
        string? caption = null, MessageEntityBase[]? entities = null, InputPrivacyRuleBase[]? privacyRules = null,
        bool pinned = false, bool noforwards = false, int? periodSeconds = null, int[]? albums = null,
        InputDocumentBase? music = null, long? randomId = null, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(media);
        if (randomId == 0)
            throw new ArgumentOutOfRangeException(nameof(randomId));
        var quota = await CanSendStoryAsync(peer, timeout, cancellationToken).ConfigureAwait(false);
        if (quota.CountRemains <= 0)
            return new StoryQuotaExhausted(quota.CountRemains);
        var updates = await SendStoryAsync(peer, media, caption, entities, privacyRules, pinned, noforwards,
            periodSeconds, albums, music, randomId, timeout, cancellationToken).ConfigureAwait(false);
        return new StoryPosted(updates);
    }

    /// <summary>
    /// Posts a story without a quota precheck. Pass the original random ID again only to resume the same story;
    /// an unknown outcome is not replayed.
    /// </summary>
    public ValueTask<UpdatesBase> SendStoryAsync(InputPeerBase peer, InputMediaBase media, string? caption = null,
        MessageEntityBase[]? entities = null, InputPrivacyRuleBase[]? privacyRules = null, bool pinned = false,
        bool noforwards = false, int? periodSeconds = null, int[]? albums = null, InputDocumentBase? music = null,
        long? randomId = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(media);
        if (randomId == 0)
            throw new ArgumentOutOfRangeException(nameof(randomId));
        return Raw.InvokeFacadeAsync(new StoriesSendStory
        {
            Peer = peer,
            Media = media,
            Caption = caption,
            Entities = entities,
            PrivacyRules = privacyRules ?? [],
            Pinned = pinned,
            Noforwards = noforwards,
            Period = periodSeconds,
            Albums = albums,
            Music = music,
            RandomId = randomId ?? CreateRandomId(),
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Edits an existing story. An unknown outcome is not replayed.</summary>
    public ValueTask<UpdatesBase> EditStoryAsync(InputPeerBase peer, int storyId, InputMediaBase? media = null,
        MediaAreaBase[]? mediaAreas = null, string? caption = null, MessageEntityBase[]? entities = null,
        InputPrivacyRuleBase[]? privacyRules = null, InputDocumentBase? music = null, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(storyId);
        if (caption is null && entities is not null)
            throw new ArgumentException("A story caption is required when setting its entities.", nameof(caption));
        return Raw.InvokeFacadeAsync(new StoriesEditStory
        {
            Peer = peer,
            Id = storyId,
            Media = media,
            MediaAreas = mediaAreas,
            Caption = caption,
            Entities = caption is null ? null : entities ?? [],
            PrivacyRules = privacyRules,
            Music = music,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Deletes stories. An unknown outcome is not replayed.</summary>
    public ValueTask<int[]> DeleteStoriesAsync(InputPeerBase peer, int[] storyIds, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(storyIds);
        return Raw.InvokeFacadeAsync(new StoriesDeleteStories { Peer = peer, Id = storyIds },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Reads pinned stories of a peer. A retry reads a new page snapshot.</summary>
    public ValueTask<StoriesStories> GetPinnedStoriesAsync(InputPeerBase peer, int offsetId = 0, int limit = 100,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        if (limit is < 1 or > 100)
            throw new ArgumentOutOfRangeException(nameof(limit));
        ArgumentOutOfRangeException.ThrowIfNegative(offsetId);
        return Raw.InvokeFacadeAsync(new StoriesGetPinnedStories
        {
            Peer = peer,
            OffsetId = offsetId,
            Limit = limit,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads archived stories of a peer. A retry reads a new page snapshot.</summary>
    public ValueTask<StoriesStories> GetStoriesArchiveAsync(InputPeerBase peer, int offsetId = 0, int limit = 100,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        if (limit is < 1 or > 100)
            throw new ArgumentOutOfRangeException(nameof(limit));
        ArgumentOutOfRangeException.ThrowIfNegative(offsetId);
        return Raw.InvokeFacadeAsync(new StoriesGetStoriesArchive
        {
            Peer = peer,
            OffsetId = offsetId,
            Limit = limit,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads specific stories of a peer. A retry re-reads the snapshot.</summary>
    public ValueTask<StoriesStories> GetStoriesByIdAsync(InputPeerBase peer, int[] storyIds,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(storyIds);
        return Raw.InvokeFacadeAsync(new StoriesGetStoriesByID { Peer = peer, Id = storyIds },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads the current story state of a peer. A retry re-reads the snapshot.</summary>
    public ValueTask<StoriesPeerStories> GetPeerStoriesAsync(InputPeerBase peer, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        return Raw.InvokeFacadeAsync(new StoriesGetPeerStories { Peer = peer },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads the newest story IDs of peers. A retry re-reads the snapshot.</summary>
    public ValueTask<RecentStory[]> GetPeerMaxIdsAsync(InputPeerBase[] peers, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peers);
        return Raw.InvokeFacadeAsync(new StoriesGetPeerMaxIDs { Id = peers },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads the story feed. A retry reads a new page snapshot.</summary>
    public ValueTask<StoriesAllStoriesBase> GetAllStoriesAsync(string? state = null, bool next = false,
        bool hidden = false, TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new StoriesGetAllStories { State = state, Next = next, Hidden = hidden },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Marks all known peer stories as read. Repeating the marker is safe.</summary>
    public ValueTask<UpdatesBase> GetAllReadPeerStoriesAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new StoriesGetAllReadPeerStories(), timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Marks stories up to an ID as read. Repeating the marker is safe.</summary>
    public ValueTask<int[]> ReadStoriesAsync(InputPeerBase peer, int maxId, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentOutOfRangeException.ThrowIfNegative(maxId);
        return Raw.InvokeFacadeAsync(new StoriesReadStories { Peer = peer, MaxId = maxId },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Registers story views. This increments counters; an unknown outcome is not replayed.</summary>
    public ValueTask<bool> IncrementStoryViewsAsync(InputPeerBase peer, int[] storyIds, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(storyIds);
        return Raw.InvokeFacadeAsync(new StoriesIncrementStoryViews { Peer = peer, Id = storyIds },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Reads aggregate views of stories. A retry re-reads the snapshot.</summary>
    public ValueTask<StoriesStoryViews> GetStoryViewsAsync(InputPeerBase peer, int[] storyIds,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(storyIds);
        return Raw.InvokeFacadeAsync(new StoriesGetStoriesViews { Peer = peer, Id = storyIds },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads one page of story viewers. A retry reads a new page snapshot.</summary>
    public ValueTask<StoriesStoryViewsList> GetStoryViewersAsync(InputPeerBase peer, int storyId,
        string offset = "", int limit = 100, string? query = null, bool justContacts = false,
        bool reactionsFirst = false, bool forwardsFirst = false, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(storyId);
        ArgumentNullException.ThrowIfNull(offset);
        if (limit is < 1 or > 100)
            throw new ArgumentOutOfRangeException(nameof(limit));
        return Raw.InvokeFacadeAsync(new StoriesGetStoryViewsList
        {
            Peer = peer,
            Id = storyId,
            Offset = offset,
            Limit = limit,
            Q = query,
            JustContacts = justContacts,
            ReactionsFirst = reactionsFirst,
            ForwardsFirst = forwardsFirst,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads one page of story reactions. A retry reads a new page snapshot.</summary>
    public ValueTask<StoriesStoryReactionsList> GetStoryReactionsAsync(InputPeerBase peer, int storyId,
        ReactionBase? reaction = null, string? offset = null, int limit = 100, bool forwardsFirst = false,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(storyId);
        if (limit is < 1 or > 100)
            throw new ArgumentOutOfRangeException(nameof(limit));
        return Raw.InvokeFacadeAsync(new StoriesGetStoryReactionsList
        {
            Peer = peer,
            Id = storyId,
            Reaction = reaction,
            Offset = offset,
            Limit = limit,
            ForwardsFirst = forwardsFirst,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Sets a reaction to a story. Repeating the same reaction is safe.</summary>
    public ValueTask<UpdatesBase> SendStoryReactionAsync(InputPeerBase peer, int storyId, ReactionBase reaction,
        bool addToRecent = false, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(storyId);
        ArgumentNullException.ThrowIfNull(reaction);
        return Raw.InvokeFacadeAsync(new StoriesSendReaction
        {
            Peer = peer,
            StoryId = storyId,
            Reaction = reaction,
            AddToRecent = addToRecent,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Hides or shows all stories. Repeating the same value is safe.</summary>
    public ValueTask<bool> ToggleAllStoriesHiddenAsync(bool hidden, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new StoriesToggleAllStoriesHidden { Hidden = hidden },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Hides or shows a peer's stories. Repeating the same value is safe.</summary>
    public ValueTask<bool> TogglePeerStoriesHiddenAsync(InputPeerBase peer, bool hidden, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        return Raw.InvokeFacadeAsync(new StoriesTogglePeerStoriesHidden { Peer = peer, Hidden = hidden },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Pins or unpins stories at the top of a profile. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> TogglePinnedStoriesAsync(InputPeerBase peer, int[] storyIds, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(storyIds);
        return Raw.InvokeFacadeAsync(new StoriesTogglePinnedToTop { Peer = peer, Id = storyIds },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Activates a limited stealth window. The window is time-based; an unknown outcome is not replayed.</summary>
    public ValueTask<UpdatesBase> ActivateStealthModeAsync(bool past = false, bool future = false,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new StoriesActivateStealthMode { Past = past, Future = future },
            timeout, unknownRetries: 0, cancellationToken);

    /// <summary>Exports a t.me link for a story. A retry re-reads the same link.</summary>
    public ValueTask<ExportedStoryLink> ExportStoryLinkAsync(InputPeerBase peer, int storyId,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(storyId);
        return Raw.InvokeFacadeAsync(new StoriesExportStoryLink { Peer = peer, Id = storyId },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads peers where this account may post stories. A retry re-reads the snapshot.</summary>
    public ValueTask<MessagesChatsBase> GetChatsToSendStoriesAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new StoriesGetChatsToSend(), timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads story albums of a peer. A retry re-reads the snapshot.</summary>
    public ValueTask<StoriesAlbumsBase> GetStoryAlbumsAsync(InputPeerBase peer, long hash = 0,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        return Raw.InvokeFacadeAsync(new StoriesGetAlbums { Peer = peer, Hash = hash },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads one page of album stories. A retry reads a new page snapshot.</summary>
    public ValueTask<StoriesStories> GetStoryAlbumStoriesAsync(InputPeerBase peer, int albumId, int offset = 0,
        int limit = 100, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(albumId);
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        if (limit is < 1 or > 100)
            throw new ArgumentOutOfRangeException(nameof(limit));
        return Raw.InvokeFacadeAsync(new StoriesGetAlbumStories
        {
            Peer = peer,
            AlbumId = albumId,
            Offset = offset,
            Limit = limit,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Creates a story album. An unknown outcome is not replayed.</summary>
    public ValueTask<StoryAlbum> CreateStoryAlbumAsync(InputPeerBase peer, string title, int[] stories,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentException.ThrowIfNullOrWhiteSpace(title);
        ArgumentNullException.ThrowIfNull(stories);
        return Raw.InvokeFacadeAsync(new StoriesCreateAlbum { Peer = peer, Title = title, Stories = stories },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Edits a story album. An unknown outcome is not replayed.</summary>
    public ValueTask<StoryAlbum> UpdateStoryAlbumAsync(InputPeerBase peer, int albumId, string? title = null,
        int[]? deleteStories = null, int[]? addStories = null, int[]? order = null, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(albumId);
        return Raw.InvokeFacadeAsync(new StoriesUpdateAlbum
        {
            Peer = peer,
            AlbumId = albumId,
            Title = title,
            DeleteStories = deleteStories,
            AddStories = addStories,
            Order = order,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Reorders story albums by ID. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> ReorderStoryAlbumsAsync(InputPeerBase peer, int[] order, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(order);
        return Raw.InvokeFacadeAsync(new StoriesReorderAlbums { Peer = peer, Order = order },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Deletes a story album. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> DeleteStoryAlbumAsync(InputPeerBase peer, int albumId, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(albumId);
        return Raw.InvokeFacadeAsync(new StoriesDeleteAlbum { Peer = peer, AlbumId = albumId },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Searches public stories. A retry reads a new page snapshot.</summary>
    public ValueTask<StoriesFoundStories> SearchStoriesAsync(string? hashtag = null, MediaAreaBase? area = null,
        InputPeerBase? peer = null, string offset = "", int limit = 100, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(offset);
        if (limit is < 1 or > 100)
            throw new ArgumentOutOfRangeException(nameof(limit));
        return Raw.InvokeFacadeAsync(new StoriesSearchPosts
        {
            Hashtag = hashtag,
            Area = area,
            Peer = peer,
            Offset = offset,
            Limit = limit,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>
    /// Starts a live story. Streaming credentials and the RTMP transport are external to this client;
    /// an unknown outcome is not replayed.
    /// </summary>
    public ValueTask<UpdatesBase> StartLiveStoryAsync(InputPeerBase peer, bool rtmpStream = true,
        string? caption = null, MessageEntityBase[]? entities = null, InputPrivacyRuleBase[]? privacyRules = null,
        bool pinned = false, bool noforwards = false, bool? messagesEnabled = null, long? sendPaidMessagesStars = null,
        long? randomId = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        if (randomId == 0)
            throw new ArgumentOutOfRangeException(nameof(randomId));
        return Raw.InvokeFacadeAsync(new StoriesStartLive
        {
            Peer = peer,
            RtmpStream = rtmpStream,
            Caption = caption,
            Entities = entities,
            PrivacyRules = privacyRules ?? [],
            Pinned = pinned,
            Noforwards = noforwards,
            MessagesEnabled = messagesEnabled,
            SendPaidMessagesStars = sendPaidMessagesStars,
            RandomId = randomId ?? CreateRandomId(),
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Reports stories. An unknown outcome is not replayed.</summary>
    public ValueTask<ReportResultBase> ReportStoryAsync(InputPeerBase peer, int[] storyIds, byte[] option,
        string message = "", TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(storyIds);
        ArgumentNullException.ThrowIfNull(option);
        return Raw.InvokeFacadeAsync(new StoriesReport
        {
            Peer = peer,
            Id = storyIds,
            Option = option,
            Message = message,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Pins or unpins stories on a peer profile. Repeating the same value is safe.</summary>
    public ValueTask<int[]> TogglePinnedAsync(InputPeerBase peer, int[] storyIds, bool pinned,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(storyIds);
        return Raw.InvokeFacadeAsync(new StoriesTogglePinned { Peer = peer, Id = storyIds, Pinned = pinned },
            timeout, unknownRetries: 1, cancellationToken);
    }
}
