using GrapeTD.Api.Schema;
using GrapeTD.Updates;

namespace GrapeTD.Client;

public sealed partial class TelegramClient
{
    /// <summary>Sets or replaces this account's reaction on a message; a null or empty list removes it.</summary>
    public async ValueTask<UpdatesBase> SetReactionAsync(PeerTarget peer, int messageId,
        IReadOnlyList<ReactionBase>? reactions, bool big = false, bool addToRecent = true,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        if (messageId <= 0)
            throw new ArgumentOutOfRangeException(nameof(messageId));
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        ReactionBase[]? reaction = null;
        if (reactions is { Count: > 0 })
        {
            reaction = new ReactionBase[reactions.Count];
            for (int i = 0; i < reaction.Length; ++i)
                reaction[i] = reactions[i];
        }
        return await Raw.InvokeFacadeAsync(new MessagesSendReaction
        {
            Peer = target,
            MsgId = messageId,
            Reaction = reaction,
            Big = big,
            AddToRecent = addToRecent,
        }, timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Removes this account's reaction from a message.</summary>
    public ValueTask<UpdatesBase> ClearReactionAsync(PeerTarget peer, int messageId,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        SetReactionAsync(peer, messageId, null, timeout: timeout, cancellationToken: cancellationToken);

    /// <summary>Lists the peers that reacted to a message.</summary>
    public async ValueTask<MessagesMessageReactionsList> GetReactionListAsync(PeerTarget peer, int messageId,
        ReactionBase? reaction = null, string? offset = null, int limit = 100,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        if (messageId <= 0)
            throw new ArgumentOutOfRangeException(nameof(messageId));
        if (limit is < 1 or > 100)
            throw new ArgumentOutOfRangeException(nameof(limit));
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesGetMessageReactionsList
        {
            Peer = target,
            Id = messageId,
            Reaction = reaction,
            Offset = offset,
            Limit = limit,
        }, timeout, WorkflowRetry.Read, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Loads the reaction catalog; pass the previous hash to receive a not-modified answer.</summary>
    public ValueTask<MessagesAvailableReactionsBase> GetAvailableReactionsAsync(int hash = 0,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new MessagesGetAvailableReactions { Hash = hash },
            timeout, WorkflowRetry.Read, cancellationToken);

    /// <summary>Requests reaction summaries for several messages at once.</summary>
    public async ValueTask<UpdatesBase> GetMessagesReactionsAsync(PeerTarget peer,
        IReadOnlyList<int> messageIds, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesGetMessagesReactions
        {
            Peer = target,
            Id = CopyIds(messageIds, nameof(messageIds)),
        }, timeout, WorkflowRetry.Read, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Creates a poll in a dialog; the caption and its entities are optional.</summary>
    public async ValueTask<SentMessage> SendPollAsync(PeerTarget peer, PollDraft poll,
        string caption = "", MessageEntityBase[]? captionEntities = null,
        int? replyToMessageId = null, int? topMessageId = null, bool silent = false,
        bool background = false, bool clearDraft = false, DateTimeOffset? scheduleAt = null,
        long? randomId = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(poll);
        ArgumentNullException.ThrowIfNull(caption);
        if (captionEntities is { Length: > 0 } && caption.Length == 0)
            throw new ArgumentException("Caption entities need caption text.", nameof(captionEntities));
        long id = randomId ?? CreateRandomId();
        if (id == 0)
            throw new ArgumentOutOfRangeException(nameof(randomId), "A send random ID must be non-zero.");
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        var media = BuildPollMedia(poll);
        var updates = await Raw.InvokeFacadeAsync(new MessagesSendMedia
        {
            Peer = target,
            Media = media,
            Message = caption,
            Entities = captionEntities,
            RandomId = id,
            ReplyTo = BuildReply(replyToMessageId, topMessageId),
            Silent = silent,
            Background = background,
            ClearDraft = clearDraft,
            ScheduleDate = ScheduleSeconds(scheduleAt, nameof(scheduleAt)),
        }, timeout, WorkflowRetry.Idempotent, cancellationToken).ConfigureAwait(false);
        return new SentMessage
        {
            Updates = updates,
            RandomId = id,
            MessageId = WorkflowProjection.FindMessageId(updates, id),
        };
    }

    /// <summary>Votes in a poll with the given answer option identifiers.</summary>
    public async ValueTask<UpdatesBase> VotePollAsync(PeerTarget peer, int messageId,
        IReadOnlyList<byte[]> options, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        if (messageId <= 0)
            throw new ArgumentOutOfRangeException(nameof(messageId));
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesSendVote
        {
            Peer = target,
            MsgId = messageId,
            Options = CopyOptions(options, nameof(options)),
        }, timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Requests fresh poll results; the hash comes from the message media poll.</summary>
    public async ValueTask<UpdatesBase> GetPollResultsAsync(PeerTarget peer, int messageId, long pollHash,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        if (messageId <= 0)
            throw new ArgumentOutOfRangeException(nameof(messageId));
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesGetPollResults
        {
            Peer = target,
            MsgId = messageId,
            PollHash = pollHash,
        }, timeout, WorkflowRetry.Read, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Fetches the poll message and requests its fresh results without a manual hash lookup.</summary>
    public async ValueTask<UpdatesBase> GetPollResultsAsync(PeerTarget peer, int messageId,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        var message = await GetMessageAsync(peer, messageId, timeout, cancellationToken).ConfigureAwait(false);
        if (message is not Message { Media: MessageMediaPoll { Poll: var poll } })
            throw new InvalidDataException("The message does not contain a poll.");
        return await GetPollResultsAsync(peer, messageId, poll.Hash, timeout, cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>Lists voters of a poll, optionally for one answer option.</summary>
    public async ValueTask<MessagesVotesList> GetPollVotesAsync(PeerTarget peer, int messageId,
        byte[]? option = null, string? offset = null, int limit = 100,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        if (messageId <= 0)
            throw new ArgumentOutOfRangeException(nameof(messageId));
        if (limit is < 1 or > 100)
            throw new ArgumentOutOfRangeException(nameof(limit));
        if (option is { Length: 0 })
            throw new ArgumentException("A poll option cannot be empty.", nameof(option));
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesGetPollVotes
        {
            Peer = target,
            Id = messageId,
            Option = option is null ? null : (byte[])option.Clone(),
            Offset = offset,
            Limit = limit,
        }, timeout, WorkflowRetry.Read, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Pins a message in a dialog, optionally without a notification.</summary>
    public async ValueTask<UpdatesBase> PinMessageAsync(PeerTarget peer, int messageId, bool silent = false,
        bool forEachSide = false, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        if (messageId <= 0)
            throw new ArgumentOutOfRangeException(nameof(messageId));
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesUpdatePinnedMessage
        {
            Silent = silent,
            PmOneside = forEachSide,
            Peer = target,
            Id = messageId,
        }, timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Unpins one message in a dialog.</summary>
    public async ValueTask<UpdatesBase> UnpinMessageAsync(PeerTarget peer, int messageId,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        if (messageId <= 0)
            throw new ArgumentOutOfRangeException(nameof(messageId));
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesUpdatePinnedMessage
        {
            Unpin = true,
            Peer = target,
            Id = messageId,
        }, timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Unpins all messages in a dialog or forum topic.</summary>
    public async ValueTask<MessagesAffectedHistory> UnpinAllMessagesAsync(PeerTarget peer,
        int? topMessageId = null, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        if (topMessageId is <= 0)
            throw new ArgumentOutOfRangeException(nameof(topMessageId));
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesUnpinAllMessages
        {
            Peer = target,
            TopMsgId = topMessageId,
        }, timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Marks history as read up to <paramref name="maxId"/>; zero reads everything.</summary>
    public async ValueTask<ReadReceipt> ReadHistoryAsync(PeerTarget peer, int maxId = 0,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        if (maxId < 0)
            throw new ArgumentOutOfRangeException(nameof(maxId));
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        if (target is InputPeerChannel or InputPeerChannelFromMessage)
        {
            bool accepted = await Raw.InvokeFacadeAsync(new ChannelsReadHistory
            {
                Channel = ToInputChannel(target),
                MaxId = maxId,
            }, timeout, WorkflowRetry.Idempotent, cancellationToken).ConfigureAwait(false);
            return new ReadReceipt(accepted, 0, 0);
        }
        var affected = await Raw.InvokeFacadeAsync(new MessagesReadHistory { Peer = target, MaxId = maxId },
            timeout, WorkflowRetry.Idempotent, cancellationToken).ConfigureAwait(false);
        return new ReadReceipt(true, affected.Pts, affected.PtsCount);
    }

    /// <summary>Marks specific messages as read, including media contents.</summary>
    public async ValueTask<ReadReceipt> ReadMessagesAsync(PeerTarget peer, IReadOnlyList<int> messageIds,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        var ids = CopyIds(messageIds, nameof(messageIds));
        if (target is InputPeerChannel or InputPeerChannelFromMessage)
        {
            bool accepted = await Raw.InvokeFacadeAsync(new ChannelsReadMessageContents
            {
                Channel = ToInputChannel(target),
                Id = ids,
            }, timeout, WorkflowRetry.Idempotent, cancellationToken).ConfigureAwait(false);
            return new ReadReceipt(accepted, 0, 0);
        }
        var affected = await Raw.InvokeFacadeAsync(new MessagesReadMessageContents { Id = ids },
            timeout, WorkflowRetry.Idempotent, cancellationToken).ConfigureAwait(false);
        return new ReadReceipt(true, affected.Pts, affected.PtsCount);
    }

    /// <summary>Marks mentions as read in a dialog or forum topic.</summary>
    public async ValueTask<ReadReceipt> ReadMentionsAsync(PeerTarget peer, int? topMessageId = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        if (topMessageId is <= 0)
            throw new ArgumentOutOfRangeException(nameof(topMessageId));
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        var affected = await Raw.InvokeFacadeAsync(new MessagesReadMentions
        {
            Peer = target,
            TopMsgId = topMessageId,
        }, timeout, WorkflowRetry.Idempotent, cancellationToken).ConfigureAwait(false);
        return new ReadReceipt(true, affected.Pts, affected.PtsCount);
    }

    /// <summary>Marks reactions as read in a dialog or forum topic.</summary>
    public async ValueTask<ReadReceipt> ReadReactionsAsync(PeerTarget peer, int? topMessageId = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        if (topMessageId is <= 0)
            throw new ArgumentOutOfRangeException(nameof(topMessageId));
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        var affected = await Raw.InvokeFacadeAsync(new MessagesReadReactions
        {
            Peer = target,
            TopMsgId = topMessageId,
        }, timeout, WorkflowRetry.Idempotent, cancellationToken).ConfigureAwait(false);
        return new ReadReceipt(true, affected.Pts, affected.PtsCount);
    }

    /// <summary>Loads unread mentions, optionally inside a forum topic.</summary>
    public async ValueTask<MessagesMessagesBase> GetUnreadMentionsAsync(PeerTarget peer, int limit = 100,
        int? topMessageId = null, int offsetId = 0, int addOffset = 0, int maxId = 0, int minId = 0,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        if (limit is < 1 or > 100)
            throw new ArgumentOutOfRangeException(nameof(limit));
        if (topMessageId is <= 0)
            throw new ArgumentOutOfRangeException(nameof(topMessageId));
        if (offsetId < 0 || maxId < 0 || minId < 0)
            throw new ArgumentOutOfRangeException(nameof(offsetId));
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesGetUnreadMentions
        {
            Peer = target,
            TopMsgId = topMessageId,
            OffsetId = offsetId,
            AddOffset = addOffset,
            Limit = limit,
            MaxId = maxId,
            MinId = minId,
        }, timeout, WorkflowRetry.Read, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Reports a peer for spam.</summary>
    public async ValueTask<bool> ReportSpamAsync(PeerTarget peer, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesReportSpam { Peer = target },
            timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
    }
}
