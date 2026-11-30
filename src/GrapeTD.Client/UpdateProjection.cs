using GrapeTD.Api.Schema;
using GrapeTD.Updates;

namespace GrapeTD.Client;

internal static class UpdateProjection
{
    internal static UpdatesEnvelope Envelope(UpdatesBase body) => body switch
    {
        GrapeTD.Api.Schema.Updates x => new() { Updates = Project(x.UpdatesValue), SeqStart = x.Seq, Seq = x.Seq, Date = x.Date },
        UpdatesCombined x => new() { Updates = Project(x.Updates), SeqStart = x.SeqStart, Seq = x.Seq, Date = x.Date },
        UpdateShort x => new() { Updates = [Project(x.Update)], Date = x.Date },
        UpdateShortMessage x => Short(x, x.Pts, x.PtsCount, x.Date),
        UpdateShortChatMessage x => Short(x, x.Pts, x.PtsCount, x.Date),
        UpdateShortSentMessage x => Short(x, x.Pts, x.PtsCount, x.Date),
        UpdatesTooLong => new() { Updates = [] },
    };

    private static UpdatesEnvelope Short(object payload, int pts, int count, int date) =>
        new() { Updates = [new() { Payload = payload, Cursor = UpdateCursor.GlobalPts(pts, count) }], Date = date };

    private static UpdateEvent[] Project(UpdateBase[] values)
    {
        var result = new UpdateEvent[values.Length];
        for (int i = 0; i < result.Length; ++i)
            result[i] = Project(values[i]);
        return result;
    }

    internal static UpdatesEnvelope Difference(MessageBase[] messages, UpdateBase[] updates,
        EncryptedMessageBase[]? encrypted = null, bool secretQueueManaged = false)
    {
        var result = new UpdateEvent[checked(messages.Length + updates.Length + (encrypted?.Length ?? 0))];
        int i = 0;
        foreach (var message in messages)
            result[i++] = new() { Payload = message };
        foreach (var update in updates)
        {
            // The difference carries the aggregate qts. The managed queue has already
            // committed it; keep the concrete DTO visible without reapplying its cursor.
            result[i++] = secretQueueManaged && update is UpdateNewEncryptedMessage
                ? new() { Payload = update }
                : Project(update);
        }
        if (encrypted is not null)
            foreach (var message in encrypted)
                result[i++] = new() { Payload = message };
        return new() { Updates = result };
    }

    private static UpdateEvent Project(UpdateBase update)
    {
        var cursor = update switch
        {
            UpdateNewMessage x => UpdateCursor.GlobalPts(x.Pts, x.PtsCount),
            UpdateEditMessage x => UpdateCursor.GlobalPts(x.Pts, x.PtsCount),
            UpdateDeleteMessages x => UpdateCursor.GlobalPts(x.Pts, x.PtsCount),
            UpdateReadHistoryInbox x => UpdateCursor.GlobalPts(x.Pts, x.PtsCount),
            UpdateReadHistoryOutbox x => UpdateCursor.GlobalPts(x.Pts, x.PtsCount),
            UpdateWebPage x => UpdateCursor.GlobalPts(x.Pts, x.PtsCount),
            UpdateReadMessagesContents x => UpdateCursor.GlobalPts(x.Pts, x.PtsCount),
            UpdateFolderPeers x => UpdateCursor.GlobalPts(x.Pts, x.PtsCount),
            UpdatePinnedMessages x => UpdateCursor.GlobalPts(x.Pts, x.PtsCount),
            UpdateMessageWidgetData x => UpdateCursor.GlobalPts(x.Pts, x.PtsCount),
            UpdateNewChannelMessage x => ProjectChannel(x.Message, x.Pts, x.PtsCount),
            UpdateEditChannelMessage x => ProjectChannel(x.Message, x.Pts, x.PtsCount),
            UpdateDeleteChannelMessages x => UpdateCursor.ChannelPts(x.ChannelId, x.Pts, x.PtsCount),
            UpdateChannelWebPage x => UpdateCursor.ChannelPts(x.ChannelId, x.Pts, x.PtsCount),
            UpdateReadChannelInbox x => UpdateCursor.ChannelPts(x.ChannelId, x.Pts, 0),
            UpdatePinnedChannelMessages x => UpdateCursor.ChannelPts(x.ChannelId, x.Pts, x.PtsCount),
            UpdateNewEncryptedMessage x => UpdateCursor.GlobalQts(x.Qts),
            UpdateMessagePollVote x => UpdateCursor.GlobalQts(x.Qts),
            UpdateChatParticipant x => UpdateCursor.GlobalQts(x.Qts),
            UpdateChannelParticipant x => UpdateCursor.GlobalQts(x.Qts),
            UpdateBotStopped x => UpdateCursor.GlobalQts(x.Qts),
            UpdateBotChatInviteRequester x => UpdateCursor.GlobalQts(x.Qts),
            UpdateBotChatBoost x => UpdateCursor.GlobalQts(x.Qts),
            UpdateBotMessageReaction x => UpdateCursor.GlobalQts(x.Qts),
            UpdateBotMessageReactions x => UpdateCursor.GlobalQts(x.Qts),
            UpdateBotBusinessConnect x => UpdateCursor.GlobalQts(x.Qts),
            UpdateBotNewBusinessMessage x => UpdateCursor.GlobalQts(x.Qts),
            UpdateBotEditBusinessMessage x => UpdateCursor.GlobalQts(x.Qts),
            UpdateBotDeleteBusinessMessage x => UpdateCursor.GlobalQts(x.Qts),
            UpdateBotPurchasedPaidMedia x => UpdateCursor.GlobalQts(x.Qts),
            UpdateManagedBot x => UpdateCursor.GlobalQts(x.Qts),
            UpdateBotGuestChatQuery x => UpdateCursor.GlobalQts(x.Qts),
            UpdateBotStarsSubscription x => UpdateCursor.GlobalQts(x.Qts),
            _ => UpdateCursor.None,
        };
        return update switch
        {
            UpdateUserStatus x => new() { Payload = x, Category = UpdateCategory.Live, CoalesceKey = x.UserId },
            UpdateUserTyping x => new() { Payload = x, Category = UpdateCategory.Live, CoalesceKey = ~x.UserId },
            UpdateChatUserTyping or UpdateChannelUserTyping => new() { Payload = update, Category = UpdateCategory.Live },
            UpdateChannelTooLong x => new() { Payload = x, ChannelGap = x.ChannelId },
            UpdatePhoneCall or UpdatePhoneCallSignalingData or UpdateGroupCall or UpdateGroupCallParticipants
                or UpdateGroupCallConnection or UpdateGroupCallChainBlocks or UpdateGroupCallEncryptedMessage
                => new() { Payload = update, Category = UpdateCategory.LatencyCritical },
            _ => new() { Payload = update, Cursor = cursor },
        };
    }

    private static UpdateCursor ProjectChannel(MessageBase message, int pts, int count) => MessagePeer(message) is PeerChannel channel
        ? UpdateCursor.ChannelPts(channel.ChannelId, pts, count)
        : throw new InvalidDataException("A channel update does not identify its channel.");

    internal static Peer? MessagePeer(MessageBase message) => message switch
    {
        Message x => x.PeerId,
        MessageService x => x.PeerId,
        MessageEmpty x => x.PeerId,
    };
}
