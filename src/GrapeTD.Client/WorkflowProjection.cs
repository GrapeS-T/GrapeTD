using GrapeTD.Api.Schema;
using GrapeTD.Updates;

namespace GrapeTD.Client;

/// <summary>Projects raw Telegram containers into the small workflow result types.</summary>
internal static class WorkflowProjection
{
    internal static DialogPage Dialogs(MessagesDialogsBase result, Func<PeerKey, InputPeerBase?>? resolve = null)
    {
        DialogBase[] dialogs;
        MessageBase[] messages;
        ChatBase[] chats;
        UserBase[] users;
        int? total = null;
        bool truncated;
        switch (result)
        {
            case MessagesDialogs full:
                dialogs = full.Dialogs;
                messages = full.Messages;
                chats = full.Chats;
                users = full.Users;
                truncated = false;
                break;
            case MessagesDialogsSlice slice:
                dialogs = slice.Dialogs;
                messages = slice.Messages;
                chats = slice.Chats;
                users = slice.Users;
                total = slice.Count;
                truncated = true;
                break;
            case MessagesDialogsNotModified:
                throw new InvalidDataException("Telegram returned dialogsNotModified for a full dialog request.");
            default:
                throw new InvalidDataException("Unknown dialog result container.");
        }

        var entries = new DialogEntry[dialogs.Length];
        for (int i = 0; i < entries.Length; ++i)
            entries[i] = Project(dialogs[i], messages, resolve);

        DialogOffset? next = null;
        if (truncated)
        {
            if (messages.Length > 0 && TryAnchor(messages[^1], out var anchor))
                next = anchor;
            else if (entries.Length > 0 && entries[^1] is { Peer: { } key, TopMessage: { } top } &&
                     MessageDate(top) is { } date)
                next = new DialogOffset(date, entries[^1].TopMessageId, key);
        }

        return new DialogPage
        {
            Entries = entries,
            Users = users,
            Chats = chats,
            TotalCount = total,
            Next = next,
        };
    }

    internal static DialogPage PeerDialogs(MessagesPeerDialogs result, Func<PeerKey, InputPeerBase?>? resolve = null)
    {
        var entries = new DialogEntry[result.Dialogs.Length];
        for (int i = 0; i < entries.Length; ++i)
            entries[i] = Project(result.Dialogs[i], result.Messages, resolve);
        return new DialogPage { Entries = entries, Users = result.Users, Chats = result.Chats };
    }

    internal static ParticipantPage Participants(ChannelsChannelParticipantsBase result, int offset, int limit)
    {
        if (result is ChannelsChannelParticipantsNotModified)
            throw new InvalidDataException("Telegram returned channelParticipantsNotModified for a full participant request.");
        if (result is not ChannelsChannelParticipants page)
            throw new InvalidDataException("Unknown channel participant result container.");
        int end = offset + page.Participants.Length;
        int? next = page.Participants.Length >= limit && end < page.Count ? end : null;
        return new ParticipantPage
        {
            Participants = page.Participants,
            Users = page.Users,
            Chats = page.Chats,
            TotalCount = page.Count,
            NextOffset = next,
        };
    }

    internal static ChannelJoinResult Join(MessagesChatInviteJoinResultBase result) => result switch
    {
        MessagesChatInviteJoinResultOk ok => new() { Updates = ok.Updates },
        MessagesChatInviteJoinResultWebView web => new()
        {
            RequiresWebView = true,
            BotId = web.BotId,
            QueryId = web.QueryId,
            Users = web.Users,
        },
        _ => throw new InvalidDataException("Unknown chat invite join result."),
    };

    internal static int? FindMessageId(UpdatesBase updates, long randomId)
    {
        if (updates is UpdateShortSentMessage sent)
            return sent.Id;
        foreach (var update in UpdatesOf(updates))
        {
            if (update is UpdateMessageID assigned && assigned.RandomId == randomId)
                return assigned.Id;
        }
        return null;
    }

    internal static PeerKey? FindCreatedPeer(UpdatesBase updates, PeerKind kind)
    {
        switch (updates)
        {
            case UpdateShortChatMessage shortChat when kind == PeerKind.Chat:
                return new PeerKey(PeerKind.Chat, shortChat.ChatId);
            case UpdateShortMessage shortUser when kind == PeerKind.User:
                return new PeerKey(PeerKind.User, shortUser.UserId);
        }

        foreach (var update in UpdatesOf(updates))
        {
            MessageBase? message = update switch
            {
                UpdateNewMessage value => value.Message,
                UpdateNewChannelMessage value => value.Message,
                UpdateEditMessage value => value.Message,
                UpdateEditChannelMessage value => value.Message,
                UpdateNewScheduledMessage value => value.Message,
                _ => null,
            };
            if (message is not null && MessagePeer(message) is { } key && key.Kind == kind)
                return key;
        }

        ChatBase[] chats = updates switch
        {
            GrapeTD.Api.Schema.Updates batch => batch.Chats,
            UpdatesCombined combined => combined.Chats,
            _ => [],
        };
        foreach (var chat in chats)
        {
            if (kind == PeerKind.Chat && chat is Chat basic)
                return new PeerKey(PeerKind.Chat, basic.Id);
            if (kind == PeerKind.Channel && chat is Channel channel)
                return new PeerKey(PeerKind.Channel, channel.Id);
        }
        return null;
    }

    internal static MessageBase[] MessagesOf(MessagesMessagesBase result) => result switch
    {
        MessagesMessages full => full.Messages,
        MessagesMessagesSlice slice => slice.Messages,
        MessagesChannelMessages channel => channel.Messages,
        MessagesMessagesNotModified => throw new InvalidDataException(
            "Telegram returned messagesNotModified for a full message request."),
        _ => throw new InvalidDataException("Unknown message result container."),
    };

    internal static MessageBase? FirstMessage(MessagesMessagesBase result)
    {
        var messages = MessagesOf(result);
        return messages.Length > 0 ? messages[0] : null;
    }

    internal static int? MessageId(MessageBase message) => message switch
    {
        Message value => value.Id,
        MessageService value => value.Id,
        MessageEmpty value => value.Id,
        _ => null,
    };

    internal static int? MessageDate(MessageBase message) => message switch
    {
        Message value => value.Date,
        MessageService value => value.Date,
        _ => null,
    };

    internal static PeerKey? MessagePeer(MessageBase message)
    {
        var peer = UpdateProjection.MessagePeer(message);
        return peer is null ? null : RawAccountClient.PeerIdentity(peer);
    }

    private static DialogEntry Project(DialogBase dialog, MessageBase[] messages,
        Func<PeerKey, InputPeerBase?>? resolve)
    {
        PeerKey? peer = dialog is Dialog typed ? RawAccountClient.PeerIdentity(typed.Peer) : null;
        int topMessageId = dialog switch
        {
            Dialog value => value.TopMessage,
            DialogFolder value => value.TopMessage,
            _ => 0,
        };
        MessageBase? top = peer is { } key ? FindTopMessage(messages, key, topMessageId) : null;
        InputPeerBase? target = peer is { } targetKey ? resolve?.Invoke(targetKey) : null;
        return new DialogEntry { Dialog = dialog, Peer = peer, Target = target, TopMessage = top };
    }

    private static MessageBase? FindTopMessage(MessageBase[] messages, PeerKey peer, int messageId)
    {
        if (messageId <= 0)
            return null;
        foreach (var message in messages)
        {
            if (MessageId(message) != messageId)
                continue;
            if (MessagePeer(message) == peer)
                return message;
        }
        return null;
    }

    private static bool TryAnchor(MessageBase message, out DialogOffset anchor)
    {
        if (MessagePeer(message) is { } peer && MessageId(message) is { } id && MessageDate(message) is { } date)
        {
            anchor = new DialogOffset(date, id, peer);
            return true;
        }
        anchor = default;
        return false;
    }

    private static UpdateBase[] UpdatesOf(UpdatesBase updates) => updates switch
    {
        GrapeTD.Api.Schema.Updates batch => batch.UpdatesValue,
        UpdatesCombined combined => combined.Updates,
        UpdateShort single => [single.Update],
        _ => [],
    };
}
