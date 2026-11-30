using GrapeTD.Api.Schema;
using GrapeTD.Updates;

namespace GrapeTD.Client;

public sealed partial class TelegramClient
{
    /// <summary>Creates a basic group with the given members.</summary>
    public async ValueTask<ChatCreated> CreateGroupAsync(string title, IReadOnlyList<PeerTarget> members,
        int? ttlPeriodSeconds = null, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(title);
        ArgumentNullException.ThrowIfNull(members);
        if (members.Count == 0)
            throw new ArgumentException("A new group needs at least one member.", nameof(members));
        if (ttlPeriodSeconds is <= 0)
            throw new ArgumentOutOfRangeException(nameof(ttlPeriodSeconds));
        var users = new InputUserBase[members.Count];
        for (int i = 0; i < users.Length; ++i)
            users[i] = await ResolveUserTargetAsync(members[i], cancellationToken).ConfigureAwait(false);
        var result = await Raw.InvokeFacadeAsync(new MessagesCreateChat
        {
            Users = users,
            Title = title,
            TtlPeriod = ttlPeriodSeconds,
        }, timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
        return new ChatCreated
        {
            Updates = result.Updates,
            Peer = WorkflowProjection.FindCreatedPeer(result.Updates, PeerKind.Chat),
        };
    }

    /// <summary>Creates a broadcast channel or a megagroup.</summary>
    public async ValueTask<ChatCreated> CreateChannelAsync(ChannelDefinition definition,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(definition);
        ArgumentException.ThrowIfNullOrWhiteSpace(definition.Title);
        if (definition.Broadcast == definition.Megagroup)
            throw new ArgumentException("Specify exactly one of Broadcast or Megagroup.", nameof(definition));
        if (definition.Forum && !definition.Megagroup)
            throw new ArgumentException("A forum must be a megagroup.", nameof(definition));
        if (definition.TtlPeriodSeconds is <= 0)
            throw new ArgumentOutOfRangeException(nameof(definition));
        if ((definition.GeoPoint is null) != (definition.Address is null))
            throw new ArgumentException("A location needs both a geo point and an address.", nameof(definition));
        var updates = await Raw.InvokeFacadeAsync(new ChannelsCreateChannel
        {
            Broadcast = definition.Broadcast,
            Megagroup = definition.Megagroup,
            Forum = definition.Forum,
            Title = definition.Title,
            About = definition.About,
            GeoPoint = definition.GeoPoint,
            Address = definition.Address,
            TtlPeriod = definition.TtlPeriodSeconds,
        }, timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
        return new ChatCreated
        {
            Updates = updates,
            Peer = WorkflowProjection.FindCreatedPeer(updates, PeerKind.Channel),
        };
    }

    /// <summary>Upgrades a basic group to a megagroup.</summary>
    public async ValueTask<UpdatesBase> UpgradeToMegagroupAsync(PeerTarget group, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        var target = await ResolveTargetAsync(group, cancellationToken).ConfigureAwait(false);
        if (target is not InputPeerChat chat)
            throw new ArgumentException("Only a basic group can be upgraded.", nameof(group));
        return await Raw.InvokeFacadeAsync(new MessagesMigrateChat { ChatId = chat.ChatId },
            timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Deletes a group or channel for this account.</summary>
    public async ValueTask<ChatDeletion> DeleteChatAsync(PeerTarget peer, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        switch (target)
        {
            case InputPeerChannel:
            case InputPeerChannelFromMessage:
                var updates = await Raw.InvokeFacadeAsync(new ChannelsDeleteChannel
                {
                    Channel = ToInputChannel(target),
                }, timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
                return new ChatDeletion { Updates = updates, Deleted = true };
            case InputPeerChat chat:
                bool deleted = await Raw.InvokeFacadeAsync(new MessagesDeleteChat { ChatId = chat.ChatId },
                    timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
                return new ChatDeletion { Deleted = deleted };
            default:
                throw new ArgumentException("Only groups and channels can be deleted.", nameof(peer));
        }
    }

    /// <summary>Leaves a channel or removes a basic group from this account.</summary>
    public async ValueTask<ChatDeletion> LeaveChatAsync(PeerTarget peer, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        switch (target)
        {
            case InputPeerChannel:
            case InputPeerChannelFromMessage:
                var updates = await Raw.InvokeFacadeAsync(new ChannelsLeaveChannel
                {
                    Channel = ToInputChannel(target),
                }, timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
                return new ChatDeletion { Updates = updates, Deleted = true };
            case InputPeerChat chat:
                bool deleted = await Raw.InvokeFacadeAsync(new MessagesDeleteChat { ChatId = chat.ChatId },
                    timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
                return new ChatDeletion { Deleted = deleted };
            default:
                throw new ArgumentException("Only groups and channels can be left.", nameof(peer));
        }
    }

    /// <summary>Joins a channel or megagroup that the account may join.</summary>
    public async ValueTask<ChannelJoinResult> JoinChannelAsync(PeerTarget channel, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        var target = await ResolveChannelTargetAsync(channel, cancellationToken).ConfigureAwait(false);
        var result = await Raw.InvokeFacadeAsync(new ChannelsJoinChannel { Channel = target },
            timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
        return WorkflowProjection.Join(result);
    }

    /// <summary>Invites users into a channel or megagroup.</summary>
    public async ValueTask<InvitationResult> InviteMembersAsync(PeerTarget channel,
        IReadOnlyList<PeerTarget> users, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(users);
        if (users.Count == 0)
            throw new ArgumentException("At least one invitee is required.", nameof(users));
        var target = await ResolveChannelTargetAsync(channel, cancellationToken).ConfigureAwait(false);
        var ids = new InputUserBase[users.Count];
        for (int i = 0; i < ids.Length; ++i)
            ids[i] = await ResolveUserTargetAsync(users[i], cancellationToken).ConfigureAwait(false);
        var result = await Raw.InvokeFacadeAsync(new ChannelsInviteToChannel
        {
            Channel = target,
            Users = ids,
        }, timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
        return new InvitationResult
        {
            Updates = result.Updates,
            MissingInvitees = result.MissingInvitees,
        };
    }

    /// <summary>Adds one user to a basic group; channels use <see cref="InviteMembersAsync"/>.</summary>
    public async ValueTask<InvitationResult> AddGroupMemberAsync(PeerTarget group, PeerTarget user,
        int forwardLimit = 0, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        if (forwardLimit < 0)
            throw new ArgumentOutOfRangeException(nameof(forwardLimit));
        var target = await ResolveTargetAsync(group, cancellationToken).ConfigureAwait(false);
        if (target is not InputPeerChat chat)
            throw new ArgumentException("Only a basic group accepts a direct member addition.", nameof(group));
        var userId = await ResolveUserTargetAsync(user, cancellationToken).ConfigureAwait(false);
        var result = await Raw.InvokeFacadeAsync(new MessagesAddChatUser
        {
            ChatId = chat.ChatId,
            UserId = userId,
            FwdLimit = forwardLimit,
        }, timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
        return new InvitationResult
        {
            Updates = result.Updates,
            MissingInvitees = result.MissingInvitees,
        };
    }

    /// <summary>Removes one user from a basic group, optionally revoking their history.</summary>
    public async ValueTask<UpdatesBase> RemoveGroupMemberAsync(PeerTarget group, PeerTarget user,
        bool revokeHistory = false, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        var target = await ResolveTargetAsync(group, cancellationToken).ConfigureAwait(false);
        if (target is not InputPeerChat chat)
            throw new ArgumentException("Only a basic group accepts a direct member removal.", nameof(group));
        var userId = await ResolveUserTargetAsync(user, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesDeleteChatUser
        {
            RevokeHistory = revokeHistory,
            ChatId = chat.ChatId,
            UserId = userId,
        }, timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Changes the title of a basic group or channel.</summary>
    public async ValueTask<UpdatesBase> EditChatTitleAsync(PeerTarget peer, string title,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(title);
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        return target switch
        {
            InputPeerChannel or InputPeerChannelFromMessage => await Raw.InvokeFacadeAsync(
                new ChannelsEditTitle { Channel = ToInputChannel(target), Title = title },
                timeout, WorkflowRetry.Idempotent, cancellationToken).ConfigureAwait(false),
            InputPeerChat chat => await Raw.InvokeFacadeAsync(
                new MessagesEditChatTitle { ChatId = chat.ChatId, Title = title },
                timeout, WorkflowRetry.Idempotent, cancellationToken).ConfigureAwait(false),
            _ => throw new ArgumentException("Only groups and channels have titles.", nameof(peer)),
        };
    }

    /// <summary>Changes the description of a basic group or channel.</summary>
    public async ValueTask<bool> EditChatAboutAsync(PeerTarget peer, string about,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(about);
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        if (target is not (InputPeerChat or InputPeerChannel or InputPeerChannelFromMessage))
            throw new ArgumentException("Only groups and channels have a description.", nameof(peer));
        return await Raw.InvokeFacadeAsync(new MessagesEditChatAbout { Peer = target, About = about },
            timeout, WorkflowRetry.Idempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Loads one page of channel participants with the given filter.</summary>
    public async ValueTask<ParticipantPage> GetParticipantsAsync(PeerTarget channel,
        ChannelParticipantsFilterBase? filter = null, int offset = 0, int limit = 100,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        if (offset < 0)
            throw new ArgumentOutOfRangeException(nameof(offset));
        if (limit is < 1 or > 200)
            throw new ArgumentOutOfRangeException(nameof(limit));
        var target = await ResolveChannelTargetAsync(channel, cancellationToken).ConfigureAwait(false);
        var result = await Raw.InvokeFacadeAsync(new ChannelsGetParticipants
        {
            Channel = target,
            Filter = filter ?? new ChannelParticipantsRecent(),
            Offset = offset,
            Limit = limit,
            Hash = 0,
        }, timeout, WorkflowRetry.Read, cancellationToken).ConfigureAwait(false);
        return WorkflowProjection.Participants(result, offset, limit);
    }

    /// <summary>Loads one participant of a channel, including rights and rank.</summary>
    public async ValueTask<ChannelsChannelParticipant> GetParticipantAsync(PeerTarget channel,
        PeerTarget participant, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        var target = await ResolveChannelTargetAsync(channel, cancellationToken).ConfigureAwait(false);
        var member = await ResolveTargetAsync(participant, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new ChannelsGetParticipant
        {
            Channel = target,
            Participant = member,
        }, timeout, WorkflowRetry.Read, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Promotes or demotes a channel administrator.</summary>
    public async ValueTask<UpdatesBase> EditAdminAsync(PeerTarget channel, PeerTarget user,
        ChatAdminRights rights, string? rank = null, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(rights);
        var target = await ResolveChannelTargetAsync(channel, cancellationToken).ConfigureAwait(false);
        var userId = await ResolveUserTargetAsync(user, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new ChannelsEditAdmin
        {
            Channel = target,
            UserId = userId,
            AdminRights = rights,
            Rank = rank,
        }, timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Restricts or restores a channel member with explicit banned rights.</summary>
    public async ValueTask<UpdatesBase> EditBannedAsync(PeerTarget channel, PeerTarget participant,
        ChatBannedRights rights, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(rights);
        var target = await ResolveChannelTargetAsync(channel, cancellationToken).ConfigureAwait(false);
        var member = await ResolveTargetAsync(participant, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new ChannelsEditBanned
        {
            Channel = target,
            Participant = member,
            BannedRights = rights,
        }, timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Sets the default banned rights of a group or channel.</summary>
    public async ValueTask<UpdatesBase> SetDefaultBannedRightsAsync(PeerTarget chat,
        ChatBannedRights rights, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(rights);
        var target = await ResolveTargetAsync(chat, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesEditChatDefaultBannedRights
        {
            Peer = target,
            BannedRights = rights,
        }, timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Loads channel admin-log events with optional query, event filter and admin filter.</summary>
    public async ValueTask<ChannelsAdminLogResults> GetAdminLogAsync(PeerTarget channel,
        AdminLogQuery? query = null, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        query ??= new AdminLogQuery();
        if (query.Limit is < 1 or > 100)
            throw new ArgumentOutOfRangeException(nameof(query), "The admin log limit must be between 1 and 100.");
        var target = await ResolveChannelTargetAsync(channel, cancellationToken).ConfigureAwait(false);
        InputUserBase[]? admins = null;
        if (query.Admins is { Count: > 0 } list)
        {
            admins = new InputUserBase[list.Count];
            for (int i = 0; i < admins.Length; ++i)
                admins[i] = await ResolveUserTargetAsync(list[i], cancellationToken).ConfigureAwait(false);
        }
        return await Raw.InvokeFacadeAsync(new ChannelsGetAdminLog
        {
            Channel = target,
            Q = query.Query,
            EventsFilter = query.Events,
            Admins = admins,
            MaxId = query.MaxId,
            MinId = query.MinId,
            Limit = query.Limit,
        }, timeout, WorkflowRetry.Read, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Deletes all messages of one participant in a channel.</summary>
    public async ValueTask<MessagesAffectedHistory> DeleteParticipantHistoryAsync(PeerTarget channel,
        PeerTarget participant, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        var target = await ResolveChannelTargetAsync(channel, cancellationToken).ConfigureAwait(false);
        var member = await ResolveTargetAsync(participant, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new ChannelsDeleteParticipantHistory
        {
            Channel = target,
            Participant = member,
        }, timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Reports specific channel messages from a participant as spam.</summary>
    public async ValueTask<bool> ReportChannelSpamAsync(PeerTarget channel, PeerTarget participant,
        IReadOnlyList<int> messageIds, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        var target = await ResolveChannelTargetAsync(channel, cancellationToken).ConfigureAwait(false);
        var member = await ResolveTargetAsync(participant, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new ChannelsReportSpam
        {
            Channel = target,
            Participant = member,
            Id = CopyIds(messageIds, nameof(messageIds)),
        }, timeout, WorkflowRetry.NonIdempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Sets the slow-mode interval of a megagroup; zero disables it.</summary>
    public async ValueTask<UpdatesBase> SetSlowModeAsync(PeerTarget channel, int seconds,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        if (seconds < 0)
            throw new ArgumentOutOfRangeException(nameof(seconds));
        var target = await ResolveChannelTargetAsync(channel, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new ChannelsToggleSlowMode { Channel = target, Seconds = seconds },
            timeout, WorkflowRetry.Idempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Requires administrator approval for new members.</summary>
    public async ValueTask<UpdatesBase> SetJoinRequestAsync(PeerTarget channel, bool enabled,
        bool applyToInvites = false, PeerTarget? guardBot = null, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        var target = await ResolveChannelTargetAsync(channel, cancellationToken).ConfigureAwait(false);
        InputUserBase? guard = null;
        if (guardBot is { } guardTarget)
            guard = await ResolveUserTargetAsync(guardTarget, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new ChannelsToggleJoinRequest
        {
            Channel = target,
            Enabled = enabled,
            ApplyToInvites = applyToInvites,
            GuardBot = guard,
        }, timeout, WorkflowRetry.Idempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Requires members to send a join request before posting.</summary>
    public async ValueTask<UpdatesBase> SetJoinToSendAsync(PeerTarget channel, bool enabled,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        var target = await ResolveChannelTargetAsync(channel, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new ChannelsToggleJoinToSend { Channel = target, Enabled = enabled },
            timeout, WorkflowRetry.Idempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Hides or shows the pre-join history of a megagroup.</summary>
    public async ValueTask<UpdatesBase> SetPreHistoryHiddenAsync(PeerTarget channel, bool enabled,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        var target = await ResolveChannelTargetAsync(channel, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new ChannelsTogglePreHistoryHidden
        {
            Channel = target,
            Enabled = enabled,
        }, timeout, WorkflowRetry.Idempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Enables or disables message signatures in a broadcast channel.</summary>
    public async ValueTask<UpdatesBase> SetSignaturesAsync(PeerTarget channel, bool signatures,
        bool profiles = false, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        var target = await ResolveChannelTargetAsync(channel, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new ChannelsToggleSignatures
        {
            Channel = target,
            SignaturesEnabled = signatures,
            ProfilesEnabled = profiles,
        }, timeout, WorkflowRetry.Idempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Enables or disables forum topics in a megagroup.</summary>
    public async ValueTask<UpdatesBase> SetForumAsync(PeerTarget channel, bool enabled,
        bool tabs = false, bool sidebar = false, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        var target = await ResolveChannelTargetAsync(channel, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new ChannelsToggleForum
        {
            Channel = target,
            Enabled = enabled,
            Tabs = tabs,
            Sidebar = sidebar,
        }, timeout, WorkflowRetry.Idempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Hides the participant list of a megagroup.</summary>
    public async ValueTask<UpdatesBase> SetParticipantsHiddenAsync(PeerTarget channel, bool enabled,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        var target = await ResolveChannelTargetAsync(channel, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new ChannelsToggleParticipantsHidden
        {
            Channel = target,
            Enabled = enabled,
        }, timeout, WorkflowRetry.Idempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Links a broadcast channel to a discussion megagroup.</summary>
    public async ValueTask<bool> SetDiscussionGroupAsync(PeerTarget broadcast, PeerTarget group,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        var broadcastChannel = await ResolveChannelTargetAsync(broadcast, cancellationToken).ConfigureAwait(false);
        var groupChannel = await ResolveChannelTargetAsync(group, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new ChannelsSetDiscussionGroup
        {
            Broadcast = broadcastChannel,
            Group = groupChannel,
        }, timeout, WorkflowRetry.Idempotent, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Loads the full description of a group or channel, including participants and settings.</summary>
    public async ValueTask<MessagesChatFull> GetFullChatAsync(PeerTarget peer, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        return target switch
        {
            InputPeerChannel or InputPeerChannelFromMessage => await Raw.InvokeFacadeAsync(
                new ChannelsGetFullChannel { Channel = ToInputChannel(target) },
                timeout, WorkflowRetry.Read, cancellationToken).ConfigureAwait(false),
            InputPeerChat chat => await Raw.InvokeFacadeAsync(
                new MessagesGetFullChat { ChatId = chat.ChatId },
                timeout, WorkflowRetry.Read, cancellationToken).ConfigureAwait(false),
            _ => throw new ArgumentException("Only groups and channels have full info.", nameof(peer)),
        };
    }

    /// <summary>Loads peer settings such as report and block availability.</summary>
    public async ValueTask<MessagesPeerSettings> GetPeerSettingsAsync(PeerTarget peer,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesGetPeerSettings { Peer = target },
            timeout, WorkflowRetry.Read, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Hides the peer settings bar shown for a peer.</summary>
    public async ValueTask<bool> HidePeerSettingsBarAsync(PeerTarget peer, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        var target = await ResolveTargetAsync(peer, cancellationToken).ConfigureAwait(false);
        return await Raw.InvokeFacadeAsync(new MessagesHidePeerSettingsBar { Peer = target },
            timeout, WorkflowRetry.Idempotent, cancellationToken).ConfigureAwait(false);
    }
}
