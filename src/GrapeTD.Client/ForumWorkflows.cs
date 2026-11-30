using GrapeTD.Api.Schema;
using GrapeTD.Updates;

namespace GrapeTD.Client;

public sealed partial class TelegramClient
{
    /// <summary>Loads one page of forum topics with optional search and state filters.</summary>
    public async ValueTask<MessagesForumTopics> GetForumTopicsAsync(PeerTarget forum,
        ForumTopicQuery? query = null, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        query ??= new ForumTopicQuery();
        if (query.Limit is < 1 or > 100)
            throw new ArgumentOutOfRangeException(nameof(query), "The topic limit must be between 1 and 100.");
        if (query.OffsetDate < 0 || query.OffsetId < 0 || query.OffsetTopic < 0)
            throw new ArgumentOutOfRangeException(nameof(query), "Topic offsets cannot be negative.");
        if (query.IconEmojiId is <= 0)
            throw new ArgumentOutOfRangeException(nameof(query), "The icon emoji ID must be positive.");
        var target = await ResolveTargetAsync(forum, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesGetForumTopics
        {
            Peer = target,
            Q = query.Query,
            IconEmojiId = query.IconEmojiId,
            Closed = query.Closed,
            OffsetDate = query.OffsetDate,
            OffsetId = query.OffsetId,
            OffsetTopic = query.OffsetTopic,
            Limit = query.Limit,
        }, timeout, WorkflowRetry.Read, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Loads specific forum topics by their identifiers.</summary>
    public async ValueTask<MessagesForumTopics> GetForumTopicsByIdAsync(PeerTarget forum,
        IReadOnlyList<int> topicIds, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        var target = await ResolveTargetAsync(forum, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesGetForumTopicsByID
        {
            Peer = target,
            Topics = CopyIds(topicIds, nameof(topicIds)),
        }, timeout, WorkflowRetry.Read, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Creates a forum topic; the assigned topic ID equals the root message ID.</summary>
    public async ValueTask<SentMessage> CreateForumTopicAsync(PeerTarget forum, string title,
        int? iconColor = null, long? iconEmojiId = null, long? randomId = null,
        PeerTarget? sendAs = null, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(title);
        if (iconColor is < 0)
            throw new ArgumentOutOfRangeException(nameof(iconColor));
        if (iconEmojiId is <= 0)
            throw new ArgumentOutOfRangeException(nameof(iconEmojiId));
        long id = randomId ?? CreateRandomId();
        if (id == 0)
            throw new ArgumentOutOfRangeException(nameof(randomId), "A topic random ID must be non-zero.");
        var target = await ResolveTargetAsync(forum, cancellationToken).ConfigureAwait(false);
        InputPeerBase? sender = null;
        if (sendAs is { } sendAsTarget)
            sender = await ResolveTargetAsync(sendAsTarget, cancellationToken).ConfigureAwait(false);
        var updates = await Raw.InvokeFacadeAsync(new MessagesCreateForumTopic
        {
            Peer = target,
            Title = title,
            IconColor = iconColor,
            IconEmojiId = iconEmojiId,
            RandomId = id,
            SendAs = sender,
        }, timeout, WorkflowRetry.Idempotent, cancellationToken).ConfigureAwait(false);
        return new SentMessage
        {
            Updates = updates,
            RandomId = id,
            MessageId = WorkflowProjection.FindMessageId(updates, id),
        };
    }

    /// <summary>Changes a topic title, icon or open/closed and hidden state.</summary>
    public async ValueTask<UpdatesBase> EditForumTopicAsync(PeerTarget forum, int topicId,
        string? title = null, bool? closed = null, bool? hidden = null, long? iconEmojiId = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        if (topicId <= 0)
            throw new ArgumentOutOfRangeException(nameof(topicId));
        if (title is not null)
            ArgumentException.ThrowIfNullOrWhiteSpace(title);
        if (iconEmojiId is < 0)
            throw new ArgumentOutOfRangeException(nameof(iconEmojiId));
        if (title is null && closed is null && hidden is null && iconEmojiId is null)
            throw new ArgumentException("At least one topic property must change.");
        var target = await ResolveTargetAsync(forum, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesEditForumTopic
        {
            Peer = target,
            TopicId = topicId,
            Title = title,
            Closed = closed,
            Hidden = hidden,
            IconEmojiId = iconEmojiId,
        }, timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Pins or unpins a forum topic.</summary>
    public async ValueTask<UpdatesBase> SetForumTopicPinnedAsync(PeerTarget forum, int topicId, bool pinned,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        if (topicId <= 0)
            throw new ArgumentOutOfRangeException(nameof(topicId));
        var target = await ResolveTargetAsync(forum, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesUpdatePinnedForumTopic
        {
            Peer = target,
            TopicId = topicId,
            Pinned = pinned,
        }, timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Stores the pinned topic order of a forum.</summary>
    public async ValueTask<UpdatesBase> ReorderPinnedForumTopicsAsync(PeerTarget forum,
        IReadOnlyList<int> topicIds, bool force = false, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        var target = await ResolveTargetAsync(forum, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesReorderPinnedForumTopics
        {
            Peer = target,
            Order = CopyIds(topicIds, nameof(topicIds)),
            Force = force,
        }, timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Loads the discussion message that links a channel post to its comments.</summary>
    public async ValueTask<MessagesDiscussionMessage> GetDiscussionMessageAsync(PeerTarget peer,
        int messageId, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        if (messageId <= 0)
            throw new ArgumentOutOfRangeException(nameof(messageId));
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesGetDiscussionMessage
        {
            Peer = target,
            MsgId = messageId,
        }, timeout, WorkflowRetry.Read, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Marks a discussion as read up to the given message.</summary>
    public async ValueTask<bool> ReadDiscussionAsync(PeerTarget peer, int messageId, int readMaxId,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        if (messageId <= 0)
            throw new ArgumentOutOfRangeException(nameof(messageId));
        if (readMaxId < 0)
            throw new ArgumentOutOfRangeException(nameof(readMaxId));
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesReadDiscussion
        {
            Peer = target,
            MsgId = messageId,
            ReadMaxId = readMaxId,
        }, timeout, WorkflowRetry.Idempotent, cancellationToken).ConfigureAwait(false);
    }
}
