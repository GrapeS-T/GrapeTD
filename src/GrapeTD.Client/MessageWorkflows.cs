using GrapeTD.Api.Schema;
using GrapeTD.Updates;

namespace GrapeTD.Client;

public sealed partial class TelegramClient
{
    /// <summary>Sends text with entities, reply target, flags and an optional schedule.</summary>
    public async ValueTask<SentMessage> SendAsync(PeerTarget peer, OutgoingMessage message,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(message);
        ArgumentException.ThrowIfNullOrEmpty(message.Text);
        long randomId = message.RandomId ?? CreateRandomId();
        if (randomId == 0)
            throw new ArgumentOutOfRangeException(nameof(message), "A send random ID must be non-zero.");
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        InputPeerBase? sendAs = null;
        if (message.SendAs is { } sendAsTarget)
            sendAs = await ResolveTargetAsync(sendAsTarget, cancellationToken).ConfigureAwait(false);
        var updates = await Raw.InvokeFacadeAsync(new MessagesSendMessage
        {
            Peer = target,
            Message = message.Text,
            Entities = message.Entities,
            RandomId = randomId,
            ReplyTo = BuildReply(message.ReplyToMessageId, message.TopMessageId),
            Silent = message.Silent,
            Background = message.Background,
            NoWebpage = message.NoWebpage,
            Noforwards = message.NoForwards,
            ClearDraft = message.ClearDraft,
            InvertMedia = message.InvertMedia,
            SendAs = sendAs,
            Effect = message.Effect,
            ReplyMarkup = message.ReplyMarkup,
            ScheduleDate = ScheduleSeconds(message.ScheduleAt, nameof(message)),
        }, timeout, WorkflowRetry.Idempotent, cancellationToken).ConfigureAwait(false);
        return new SentMessage
        {
            Updates = updates,
            RandomId = randomId,
            MessageId = WorkflowProjection.FindMessageId(updates, randomId),
        };
    }

    /// <summary>Replaces the text of a message; scheduled messages accept a new schedule.</summary>
    public async ValueTask<UpdatesBase> EditMessageAsync(PeerTarget peer, int messageId, string text,
        MessageEntityBase[]? entities = null, bool noWebpage = false, DateTimeOffset? scheduleAt = null,
        ReplyMarkupBase? replyMarkup = null, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        if (messageId <= 0)
            throw new ArgumentOutOfRangeException(nameof(messageId));
        ArgumentException.ThrowIfNullOrEmpty(text);
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesEditMessage
        {
            Peer = target,
            Id = messageId,
            Message = text,
            Entities = entities,
            NoWebpage = noWebpage,
            ReplyMarkup = replyMarkup,
            ScheduleDate = ScheduleSeconds(scheduleAt, nameof(scheduleAt)),
        }, timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Loads the server's edit metadata for a message.</summary>
    public async ValueTask<MessagesMessageEditData> GetMessageEditDataAsync(PeerTarget peer, int messageId,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        if (messageId <= 0)
            throw new ArgumentOutOfRangeException(nameof(messageId));
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesGetMessageEditData { Peer = target, Id = messageId },
            timeout, WorkflowRetry.Read, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Forwards messages; pass the result's random IDs again only to resume the same operation.</summary>
    public async ValueTask<ForwardResult> ForwardMessagesAsync(PeerTarget from, IReadOnlyList<int> messageIds,
        PeerTarget to, ForwardOptions? options = null, IReadOnlyList<long>? randomIds = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        var fromPeer = await ResolveTargetAsync(from, cancellationToken).ConfigureAwait(false);
        var toPeer = await ResolveTargetAsync(to, cancellationToken).ConfigureAwait(false);
        var ids = CopyIds(messageIds, nameof(messageIds));
        var random = new long[ids.Length];
        if (randomIds is null)
        {
            for (int i = 0; i < random.Length; ++i)
                random[i] = CreateRandomId();
        }
        else
        {
            if (randomIds.Count != ids.Length)
                throw new ArgumentException("One random ID is required per forwarded message.", nameof(randomIds));
            for (int i = 0; i < random.Length; ++i)
            {
                long value = randomIds[i];
                if (value == 0)
                    throw new ArgumentOutOfRangeException(nameof(randomIds),
                        $"Random ID at index {i} must be non-zero.");
                random[i] = value;
            }
        }
        options ??= new ForwardOptions();
        InputPeerBase? sendAs = null;
        if (options.SendAs is { } sendAsTarget)
            sendAs = await ResolveTargetAsync(sendAsTarget, cancellationToken).ConfigureAwait(false);
        InputReplyToBase? replyTo = options.ReplyToMessageId is { } replyToId
            ? BuildReply(replyToId, null)
            : null;
        var updates = await Raw.InvokeFacadeAsync(new MessagesForwardMessages
        {
            FromPeer = fromPeer,
            Id = ids,
            RandomId = random,
            ToPeer = toPeer,
            Silent = options.Silent,
            Background = options.Background,
            DropAuthor = options.DropAuthor,
            DropMediaCaptions = options.DropMediaCaptions,
            Noforwards = options.NoForwards,
            WithMyScore = options.WithMyScore,
            TopMsgId = options.TopMessageId,
            ReplyTo = replyTo,
            ScheduleDate = ScheduleSeconds(options.ScheduleAt, nameof(options)),
            SendAs = sendAs,
            Effect = options.Effect,
        }, timeout, WorkflowRetry.Idempotent, cancellationToken).ConfigureAwait(false);
        return new ForwardResult { Updates = updates, RandomIds = random };
    }

    /// <summary>Deletes messages for this account or for everyone; channel messages are always deleted for everyone.</summary>
    public async ValueTask<MessagesAffectedMessages> DeleteMessagesAsync(PeerTarget peer,
        IReadOnlyList<int> messageIds, bool revoke = true, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        var ids = CopyIds(messageIds, nameof(messageIds));
        if (target is InputPeerChannel or InputPeerChannelFromMessage)
        {
            return await Raw.InvokeFacadeAsync(new ChannelsDeleteMessages
            {
                Channel = ToInputChannel(target),
                Id = ids,
            }, timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
        }
        return await Raw.InvokeFacadeAsync(new MessagesDeleteMessages { Revoke = revoke, Id = ids },
            timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Deletes dialog history up to <paramref name="maxId"/>; channels support only the maximum ID and revoke flag.</summary>
    public async ValueTask<HistoryDeletionResult> DeleteHistoryAsync(PeerTarget peer, int maxId = 0,
        bool revoke = true, bool justClear = false, DateTimeOffset? minDate = null,
        DateTimeOffset? maxDate = null, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        if (maxId < 0)
            throw new ArgumentOutOfRangeException(nameof(maxId));
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        if (target is InputPeerChannel or InputPeerChannelFromMessage)
        {
            if (justClear || minDate is not null || maxDate is not null)
                throw new NotSupportedException("Channel history deletion supports only maxId and revoke.");
            var updates = await Raw.InvokeFacadeAsync(new ChannelsDeleteHistory
            {
                ForEveryone = revoke,
                Channel = ToInputChannel(target),
                MaxId = maxId,
            }, timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
            return new HistoryDeletionResult { Updates = updates };
        }

        var affected = await Raw.InvokeFacadeAsync(new MessagesDeleteHistory
        {
            Peer = target,
            MaxId = maxId,
            Revoke = revoke,
            JustClear = justClear,
            MinDate = minDate is null ? null : UnixSeconds(minDate, nameof(minDate)),
            MaxDate = maxDate is null ? null : UnixSeconds(maxDate, nameof(maxDate)),
        }, timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
        return new HistoryDeletionResult
        {
            Pts = affected.Pts,
            PtsCount = affected.PtsCount,
            Offset = affected.Offset,
        };
    }

    /// <summary>Loads a history page with explicit offsets, date bounds and a forum topic.</summary>
    public async ValueTask<MessagesMessagesBase> GetHistoryAsync(PeerTarget peer, int limit = 100,
        int offsetId = 0, int offsetDate = 0, int addOffset = 0, int maxId = 0, int minId = 0,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        if (limit is < 1 or > 100)
            throw new ArgumentOutOfRangeException(nameof(limit));
        if (offsetId < 0 || offsetDate < 0 || maxId < 0 || minId < 0)
            throw new ArgumentOutOfRangeException(nameof(offsetId));
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesGetHistory
        {
            Peer = target,
            OffsetId = offsetId,
            OffsetDate = offsetDate,
            AddOffset = addOffset,
            Limit = limit,
            MaxId = maxId,
            MinId = minId,
            Hash = 0,
        }, timeout, WorkflowRetry.Read, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Searches messages in one dialog, optionally inside a forum topic or by sender.</summary>
    public async ValueTask<MessagesMessagesBase> SearchMessagesAsync(PeerTarget peer, string query,
        MessagesFilterBase? filter = null, int limit = 50, int offsetId = 0, int addOffset = 0,
        int? topMessageId = null, PeerTarget? from = null, DateTimeOffset? minDate = null,
        DateTimeOffset? maxDate = null, int maxId = 0, int minId = 0, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        if (limit is < 1 or > 100)
            throw new ArgumentOutOfRangeException(nameof(limit));
        if (offsetId < 0 || maxId < 0 || minId < 0)
            throw new ArgumentOutOfRangeException(nameof(offsetId));
        if (topMessageId is <= 0)
            throw new ArgumentOutOfRangeException(nameof(topMessageId));
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        InputPeerBase? fromPeer = null;
        if (from is { } fromTarget)
            fromPeer = await ResolveTargetAsync(fromTarget, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesSearch
        {
            Peer = target,
            Q = query,
            FromId = fromPeer,
            TopMsgId = topMessageId,
            Filter = filter ?? new InputMessagesFilterEmpty(),
            MinDate = UnixSeconds(minDate, nameof(minDate)),
            MaxDate = UnixSeconds(maxDate, nameof(maxDate)),
            OffsetId = offsetId,
            AddOffset = addOffset,
            Limit = limit,
            MaxId = maxId,
            MinId = minId,
            Hash = 0,
        }, timeout, WorkflowRetry.Read, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Searches messages across all dialogs.</summary>
    public async ValueTask<MessagesMessagesBase> SearchGlobalAsync(string query, int limit = 50,
        int offsetRate = 0, int offsetId = 0, PeerTarget? offsetPeer = null, int? folderId = null,
        MessagesFilterBase? filter = null, DateTimeOffset? minDate = null, DateTimeOffset? maxDate = null,
        bool broadcastsOnly = false, bool groupsOnly = false, bool usersOnly = false,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        if (limit is < 1 or > 100)
            throw new ArgumentOutOfRangeException(nameof(limit));
        if (offsetRate < 0 || offsetId < 0)
            throw new ArgumentOutOfRangeException(nameof(offsetRate));
        if (folderId is < 0)
            throw new ArgumentOutOfRangeException(nameof(folderId));
        if ((broadcastsOnly ? 1 : 0) + (groupsOnly ? 1 : 0) + (usersOnly ? 1 : 0) > 1)
            throw new ArgumentException("At most one of broadcastsOnly, groupsOnly and usersOnly may be set.");
        InputPeerBase offset = new InputPeerEmpty();
        if (offsetPeer is { } offsetTarget)
            offset = await ResolveTargetAsync(offsetTarget, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesSearchGlobal
        {
            BroadcastsOnly = broadcastsOnly,
            GroupsOnly = groupsOnly,
            UsersOnly = usersOnly,
            FolderId = folderId,
            Q = query,
            Filter = filter ?? new InputMessagesFilterEmpty(),
            MinDate = UnixSeconds(minDate, nameof(minDate)),
            MaxDate = UnixSeconds(maxDate, nameof(maxDate)),
            OffsetRate = offsetRate,
            OffsetPeer = offset,
            OffsetId = offsetId,
            Limit = limit,
        }, timeout, WorkflowRetry.Read, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Fetches specific messages; channel messages use the channel method automatically.</summary>
    public async ValueTask<MessagesMessagesBase> GetMessagesAsync(PeerTarget peer,
        IReadOnlyList<int> messageIds, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        var ids = CopyIds(messageIds, nameof(messageIds));
        var inputs = new InputMessageBase[ids.Length];
        for (int i = 0; i < inputs.Length; ++i)
            inputs[i] = new InputMessageID { Id = ids[i] };
        if (target is InputPeerChannel or InputPeerChannelFromMessage)
        {
            return await Raw.InvokeFacadeAsync(new ChannelsGetMessages
            {
                Channel = ToInputChannel(target),
                Id = inputs,
            }, timeout, WorkflowRetry.Read, cancellationToken).ConfigureAwait(false);
        }
        return await Raw.InvokeFacadeAsync(new MessagesGetMessages { Id = inputs },
            timeout, WorkflowRetry.Read, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Fetches one message or returns <see langword="null"/> when the server omits it.</summary>
    public async ValueTask<MessageBase?> GetMessageAsync(PeerTarget peer, int messageId,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        if (messageId <= 0)
            throw new ArgumentOutOfRangeException(nameof(messageId));
        var result = await GetMessagesAsync(peer, [messageId], timeout, cancellationToken).ConfigureAwait(false);
        var message = WorkflowProjection.FirstMessage(result);
        return message is MessageEmpty ? null : message;
    }

    /// <summary>Loads replies (comments) of a channel post; the post ID is the topic root.</summary>
    public async ValueTask<MessagesMessagesBase> GetRepliesAsync(PeerTarget peer, int messageId,
        int limit = 100, int offsetId = 0, int offsetDate = 0, int addOffset = 0, int maxId = 0,
        int minId = 0, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        if (messageId <= 0)
            throw new ArgumentOutOfRangeException(nameof(messageId));
        if (limit is < 1 or > 100)
            throw new ArgumentOutOfRangeException(nameof(limit));
        if (offsetId < 0 || offsetDate < 0 || maxId < 0 || minId < 0)
            throw new ArgumentOutOfRangeException(nameof(offsetId));
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesGetReplies
        {
            Peer = target,
            MsgId = messageId,
            OffsetId = offsetId,
            OffsetDate = offsetDate,
            AddOffset = addOffset,
            Limit = limit,
            MaxId = maxId,
            MinId = minId,
            Hash = 0,
        }, timeout, WorkflowRetry.Read, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Loads pinned messages, optionally inside a forum topic.</summary>
    public ValueTask<MessagesMessagesBase> GetPinnedMessagesAsync(PeerTarget peer, int limit = 100,
        int? topMessageId = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        SearchMessagesAsync(peer, "", new InputMessagesFilterPinned(), limit, topMessageId: topMessageId,
            timeout: timeout, cancellationToken: cancellationToken);

    /// <summary>Loads all scheduled messages of a dialog.</summary>
    public async ValueTask<MessagesMessagesBase> GetScheduledMessagesAsync(PeerTarget peer,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesGetScheduledHistory { Peer = target, Hash = 0 },
            timeout, WorkflowRetry.Read, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Sends previously scheduled messages now.</summary>
    public async ValueTask<UpdatesBase> SendScheduledMessagesAsync(PeerTarget peer,
        IReadOnlyList<int> messageIds, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesSendScheduledMessages
        {
            Peer = target,
            Id = CopyIds(messageIds, nameof(messageIds)),
        }, timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Deletes scheduled messages without sending them.</summary>
    public async ValueTask<UpdatesBase> DeleteScheduledMessagesAsync(PeerTarget peer,
        IReadOnlyList<int> messageIds, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesDeleteScheduledMessages
        {
            Peer = target,
            Id = CopyIds(messageIds, nameof(messageIds)),
        }, timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Stores a draft; an empty text clears it. Saving the same draft again is idempotent.</summary>
    public async ValueTask<bool> SaveDraftAsync(PeerTarget peer, string? text,
        MessageEntityBase[]? entities = null, int? replyToMessageId = null, int? topMessageId = null,
        bool noWebpage = false, bool invertMedia = false, long? effect = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        if (entities is { Length: > 0 } && string.IsNullOrEmpty(text))
            throw new ArgumentException("Draft entities need draft text.", nameof(entities));
        return await Raw.InvokeFacadeAsync(new MessagesSaveDraft
        {
            Peer = target,
            Message = text ?? "",
            Entities = entities,
            ReplyTo = BuildReply(replyToMessageId, topMessageId),
            NoWebpage = noWebpage,
            InvertMedia = invertMedia,
            Effect = effect,
        }, timeout, WorkflowRetry.Idempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Clears the draft of a dialog.</summary>
    public ValueTask<bool> ClearDraftAsync(PeerTarget peer, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        SaveDraftAsync(peer, "", timeout: timeout, cancellationToken: cancellationToken);

    /// <summary>Requests all drafts; the server answers with draft updates through the update engine.</summary>
    public ValueTask<UpdatesBase> GetAllDraftsAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new MessagesGetAllDrafts(), timeout, WorkflowRetry.Read, cancellationToken);
}
