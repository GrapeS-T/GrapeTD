using GrapeTD.Api.Schema;
using GrapeTD.Updates;

namespace GrapeTD.Client;

/// <summary>Addresses a dialog by its authorization-specific key or by an already resolved input peer.</summary>
/// <remarks>A key is resolved lazily through the account peer cache; a key without a cached access hash
/// requires a dialog refresh and can fail with <see cref="PeerResolutionRequiredException"/>.</remarks>
public readonly struct PeerTarget
{
    private readonly InputPeerBase? _resolved;
    private readonly PeerKey _key;
    private readonly bool _hasKey;

    /// <summary>Creates a target from an authorization-specific dialog key.</summary>
    public PeerTarget(PeerKey key)
    {
        if (key.Id <= 0)
            throw new ArgumentOutOfRangeException(nameof(key), "A peer ID must be positive.");
        _key = key;
        _hasKey = true;
    }

    /// <summary>Creates a target from an input peer whose access hash is already known.</summary>
    public PeerTarget(InputPeerBase peer)
    {
        ArgumentNullException.ThrowIfNull(peer);
        if (peer is InputPeerEmpty)
            throw new ArgumentException("An empty input peer does not address a dialog.", nameof(peer));
        _resolved = peer;
    }

    public static implicit operator PeerTarget(PeerKey key) => new(key);

    public static implicit operator PeerTarget(InputPeerBase peer) => new(peer);

    /// <summary>The dialog key when this target was built from one; otherwise <see langword="null"/>.</summary>
    public PeerKey? Key => _hasKey ? _key : null;

    /// <summary>The input peer when this target was built from one; otherwise <see langword="null"/>.</summary>
    public InputPeerBase? ResolvedPeer => _resolved;

    /// <summary>The dialog kind reported by the key or by the resolved input peer.</summary>
    public PeerKind Kind
    {
        get
        {
            if (_resolved is not null)
                return KindOf(_resolved);
            if (_hasKey)
                return _key.Kind;
            throw new InvalidOperationException("The peer target is empty.");
        }
    }

    internal bool IsEmpty => _resolved is null && !_hasKey;

    private static PeerKind KindOf(InputPeerBase peer) => peer switch
    {
        InputPeerUser or InputPeerUserFromMessage or InputPeerSelf => PeerKind.User,
        InputPeerChat => PeerKind.Chat,
        InputPeerChannel or InputPeerChannelFromMessage => PeerKind.Channel,
        _ => throw new ArgumentException($"Input peer {peer.GetType().Name} does not identify a dialog.", nameof(peer)),
    };
}

/// <summary>A text message to send, including entities, reply target, flags and schedule.</summary>
public sealed class OutgoingMessage
{
    /// <summary>Message text; entity offsets count UTF-16 code units.</summary>
    public required string Text { get; init; }

    /// <summary>Typed message entities applied to <see cref="Text"/>.</summary>
    public MessageEntityBase[]? Entities { get; init; }

    /// <summary>Message ID this text replies to; zero is allowed when only <see cref="TopMessageId"/> is set.</summary>
    public int? ReplyToMessageId { get; init; }

    /// <summary>Forum topic root message ID when sending into a topic.</summary>
    public int? TopMessageId { get; init; }

    /// <summary>Delivers the message without a notification sound.</summary>
    public bool Silent { get; init; }

    /// <summary>Sends the message in the background, without opening the dialog.</summary>
    public bool Background { get; init; }

    /// <summary>Disables the web page preview for the first link.</summary>
    public bool NoWebpage { get; init; }

    /// <summary>Prevents forwarding of the sent message.</summary>
    public bool NoForwards { get; init; }

    /// <summary>Clears the dialog draft as part of the send.</summary>
    public bool ClearDraft { get; init; }

    /// <summary>Marks the media as inverted; meaningful only for media sends.</summary>
    public bool InvertMedia { get; init; }

    /// <summary>Sends on behalf of this peer when the account may post as it.</summary>
    public PeerTarget? SendAs { get; init; }

    /// <summary>Message effect identifier.</summary>
    public long? Effect { get; init; }

    /// <summary>Inline keyboard attached to the message.</summary>
    public ReplyMarkupBase? ReplyMarkup { get; init; }

    /// <summary>Server time at which the message is scheduled instead of sent immediately.</summary>
    public DateTimeOffset? ScheduleAt { get; init; }

    /// <summary>Stable random ID used for server-side deduplication; generated when omitted.</summary>
    public long? RandomId { get; init; }
}

/// <summary>The server answer to a send, with the assigned message ID when the server reported it.</summary>
public sealed class SentMessage
{
    public required UpdatesBase Updates { get; init; }

    /// <summary>The random ID used by this send; pass it again only when resuming the same operation.</summary>
    public long RandomId { get; init; }

    /// <summary>Server message ID, or the forum topic ID for a created topic.</summary>
    public int? MessageId { get; init; }
}

/// <summary>Forward flags for <see cref="TelegramClient.ForwardMessagesAsync"/>.</summary>
public sealed class ForwardOptions
{
    public bool Silent { get; init; }
    public bool Background { get; init; }
    public bool DropAuthor { get; init; }
    public bool DropMediaCaptions { get; init; }
    public bool NoForwards { get; init; }
    public bool WithMyScore { get; init; }

    /// <summary>Destination forum topic root message ID.</summary>
    public int? TopMessageId { get; init; }

    /// <summary>Destination message ID to reply to.</summary>
    public int? ReplyToMessageId { get; init; }

    public PeerTarget? SendAs { get; init; }
    public DateTimeOffset? ScheduleAt { get; init; }
    public long? Effect { get; init; }
}

/// <summary>The server answer to a forward, including the random IDs that deduplicate a retry.</summary>
public sealed class ForwardResult
{
    public required UpdatesBase Updates { get; init; }

    public required IReadOnlyList<long> RandomIds { get; init; }
}

/// <summary>A continuation anchor for <see cref="TelegramClient.GetDialogsAsync"/>.</summary>
public readonly record struct DialogOffset(int Date, int MessageId, PeerKey Peer);

/// <summary>A dialog together with its resolved peer and top message.</summary>
public sealed class DialogEntry
{
    public required DialogBase Dialog { get; init; }

    /// <summary>The dialog peer; <see langword="null"/> for folder and community entries.</summary>
    public PeerKey? Peer { get; init; }

    /// <summary>An input peer that can be used immediately; <see langword="null"/> when the access hash is not cached.</summary>
    public InputPeerBase? Target { get; init; }

    /// <summary>The top message when it was included in the dialogs response.</summary>
    public MessageBase? TopMessage { get; init; }

    public int TopMessageId => Dialog switch
    {
        Dialog dialog => dialog.TopMessage,
        DialogFolder folder => folder.TopMessage,
        _ => 0,
    };

    public int? FolderId => Dialog is DialogFolder folder ? folder.Folder.Id : null;

    public bool Pinned => Dialog switch
    {
        Dialog dialog => dialog.Pinned,
        DialogFolder folder => folder.Pinned,
        DialogCommunity community => community.Pinned,
        _ => false,
    };

    public bool UnreadMark => Dialog is Dialog { UnreadMark: true };

    public int UnreadCount => Dialog switch
    {
        Dialog dialog => dialog.UnreadCount,
        DialogFolder folder => folder.UnreadMutedMessagesCount + folder.UnreadUnmutedMessagesCount,
        _ => 0,
    };
}

/// <summary>One page of dialogs with its entity tables and continuation anchor.</summary>
public sealed class DialogPage
{
    public required IReadOnlyList<DialogEntry> Entries { get; init; }

    public required IReadOnlyList<UserBase> Users { get; init; }

    public required IReadOnlyList<ChatBase> Chats { get; init; }

    /// <summary>Total dialog count when the server reported it; <see langword="null"/> for a complete list.</summary>
    public int? TotalCount { get; init; }

    /// <summary>Anchor for the next page; <see langword="null"/> when the list is complete.</summary>
    public DialogOffset? Next { get; init; }

    public bool HasMore => Next is not null;
}

/// <summary>Normalized result of marking messages as read.</summary>
public readonly record struct ReadReceipt(bool Accepted, int Pts, int PtsCount);

/// <summary>Parameters for creating a broadcast channel or a megagroup.</summary>
public sealed class ChannelDefinition
{
    public required string Title { get; init; }

    public string About { get; init; } = "";

    /// <summary>Creates a broadcast channel.</summary>
    public bool Broadcast { get; init; } = true;

    /// <summary>Creates a megagroup.</summary>
    public bool Megagroup { get; init; }

    /// <summary>Enables forum topics; requires <see cref="Megagroup"/>.</summary>
    public bool Forum { get; init; }

    public int? TtlPeriodSeconds { get; init; }

    public InputGeoPointBase? GeoPoint { get; init; }

    public string? Address { get; init; }
}

/// <summary>The server answer to a chat or channel creation.</summary>
public sealed class ChatCreated
{
    public required UpdatesBase Updates { get; init; }

    /// <summary>The new peer when the answer identified it.</summary>
    public PeerKey? Peer { get; init; }
}

/// <summary>The result of joining a channel or importing an invite.</summary>
public sealed class ChannelJoinResult
{
    /// <summary>Updates applied by the account; <see langword="null"/> when the server requested a web view.</summary>
    public UpdatesBase? Updates { get; init; }

    /// <summary>True when the invite must be completed through a bot web view.</summary>
    public bool RequiresWebView { get; init; }

    public long? BotId { get; init; }

    public long? QueryId { get; init; }

    public IReadOnlyList<UserBase> Users { get; init; } = [];
}

/// <summary>The result of inviting members into a channel or megagroup.</summary>
public sealed class InvitationResult
{
    public required UpdatesBase Updates { get; init; }

    /// <summary>Invitees that could not be added, with the reason reported by the server.</summary>
    public required IReadOnlyList<MissingInvitee> MissingInvitees { get; init; }
}

/// <summary>One page of channel participants.</summary>
public sealed class ParticipantPage
{
    public required IReadOnlyList<ChannelParticipantBase> Participants { get; init; }

    public required IReadOnlyList<UserBase> Users { get; init; }

    public required IReadOnlyList<ChatBase> Chats { get; init; }

    public int TotalCount { get; init; }

    /// <summary>Offset for the next page; <see langword="null"/> when this page is the last one.</summary>
    public int? NextOffset { get; init; }
}

/// <summary>Definition of a poll to create with <see cref="TelegramClient.SendPollAsync"/>.</summary>
public sealed class PollDraft
{
    public required string Question { get; init; }

    /// <summary>Answer texts; between 2 and 10 entries.</summary>
    public required IReadOnlyList<string> Answers { get; init; }

    /// <summary>Hides who voted; public polls set this to <see langword="false"/>.</summary>
    public bool Anonymous { get; init; } = true;

    public bool MultipleChoice { get; init; }

    /// <summary>Creates a quiz; exactly one correct answer is required.</summary>
    public bool Quiz { get; init; }

    /// <summary>Zero-based indexes of correct answers; required for a quiz.</summary>
    public IReadOnlyList<int>? CorrectAnswers { get; init; }

    public string? Solution { get; init; }

    public MessageEntityBase[]? SolutionEntities { get; init; }

    public MessageEntityBase[]? QuestionEntities { get; init; }

    /// <summary>Closes the poll after this period; mutually exclusive with <see cref="CloseAt"/>.</summary>
    public TimeSpan? CloseAfter { get; init; }

    /// <summary>Closes the poll at this server time; mutually exclusive with <see cref="CloseAfter"/>.</summary>
    public DateTimeOffset? CloseAt { get; init; }

    public bool ShuffleAnswers { get; init; }

    public bool HideResultsUntilClose { get; init; }

    public bool RevotingDisabled { get; init; }

    /// <summary>Stable poll identifier; generated when omitted.</summary>
    public long? Id { get; init; }
}

/// <summary>Options for exporting a chat invite link.</summary>
public sealed class ChatInviteOptions
{
    public DateTimeOffset? ExpiresAt { get; init; }

    public int? UsageLimit { get; init; }

    public bool RequestNeeded { get; init; }

    public string? Title { get; init; }

    /// <summary>Revokes the previous permanent link while exporting a new one.</summary>
    public bool RevokePermanent { get; init; }
}

/// <summary>Changes to an exported chat invite link; null fields keep the current value.</summary>
public sealed class ChatInviteEdit
{
    public DateTimeOffset? ExpiresAt { get; init; }

    public int? UsageLimit { get; init; }

    public bool? RequestNeeded { get; init; }

    public string? Title { get; init; }

    public bool Revoke { get; init; }
}

/// <summary>A query over a channel's admin log.</summary>
public sealed class AdminLogQuery
{
    public string Query { get; init; } = "";

    public ChannelAdminLogEventsFilter? Events { get; init; }

    /// <summary>Only events performed by these admins; all admins when empty.</summary>
    public IReadOnlyList<PeerTarget>? Admins { get; init; }

    public long MaxId { get; init; }

    public long MinId { get; init; }

    public int Limit { get; init; } = 100;
}

/// <summary>Paging and filters for a forum topic list.</summary>
public sealed class ForumTopicQuery
{
    public string? Query { get; init; }

    public long? IconEmojiId { get; init; }

    /// <summary>When set, only open or only closed topics are returned.</summary>
    public bool? Closed { get; init; }

    public int OffsetDate { get; init; }

    public int OffsetId { get; init; }

    public int OffsetTopic { get; init; }

    public int Limit { get; init; } = 100;
}

/// <summary>Result of deleting dialog history.</summary>
public sealed class HistoryDeletionResult
{
    public int Pts { get; init; }

    public int PtsCount { get; init; }

    public int Offset { get; init; }

    /// <summary>Channel updates when the history belonged to a channel.</summary>
    public UpdatesBase? Updates { get; init; }
}

/// <summary>Result of deleting or leaving a dialog.</summary>
public sealed class ChatDeletion
{
    public UpdatesBase? Updates { get; init; }

    public bool Deleted { get; init; }
}

/// <summary>Typed constructors for the participant filters used by <see cref="TelegramClient.GetParticipantsAsync"/>.</summary>
public static class ParticipantFilters
{
    public static ChannelParticipantsFilterBase Recent() => new ChannelParticipantsRecent();

    public static ChannelParticipantsFilterBase Admins() => new ChannelParticipantsAdmins();

    public static ChannelParticipantsFilterBase Bots() => new ChannelParticipantsBots();

    public static ChannelParticipantsFilterBase Search(string query) =>
        new ChannelParticipantsSearch { Q = RequireQuery(query) };

    public static ChannelParticipantsFilterBase Contacts(string query) =>
        new ChannelParticipantsContacts { Q = RequireQuery(query) };

    public static ChannelParticipantsFilterBase Kicked(string query) =>
        new ChannelParticipantsKicked { Q = RequireQuery(query) };

    public static ChannelParticipantsFilterBase Banned(string query) =>
        new ChannelParticipantsBanned { Q = RequireQuery(query) };

    public static ChannelParticipantsFilterBase Mentions(string? query = null, int? topMessageId = null) =>
        new ChannelParticipantsMentions { Q = query, TopMsgId = topMessageId };

    private static string RequireQuery(string query)
    {
        ArgumentNullException.ThrowIfNull(query);
        return query;
    }
}
