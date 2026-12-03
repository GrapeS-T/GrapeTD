using GrapeTD.Api.Schema;
using GrapeTD.MtProto;
using GrapeTD.Updates;

namespace GrapeTD.Client;

internal sealed class TelegramUpdateBackend(RawAccountClient client) : IUpdateBackend
{
    public async ValueTask<GlobalCursors> GetStateAsync(CancellationToken ct)
    {
        var state = ToCursors(await client.InvokeFacadeAsync(new UpdatesGetState(), null, 1, ct).ConfigureAwait(false));
        if (client.SecretChats is not { } manager)
            return state;
        if (manager.DurableQts == 0 && manager.Chats.Count == 0)
            await manager.CommitDifferenceQtsAsync(state.Qts, ct).ConfigureAwait(false);
        return state with { Qts = manager.DurableQts };
    }

    public async ValueTask<GlobalDifferenceResult> GetDifferenceAsync(GlobalCursors from, int limit, CancellationToken ct)
    {
        int qts = client.SecretChats?.DurableQts ?? from.Qts;
        UpdatesDifferenceBase difference;
        try
        {
            difference = await client.InvokeFacadeAsync(new UpdatesGetDifference
            {
                Pts = from.Pts, Qts = qts, Date = from.Date, PtsLimit = limit,
            }, null, 1, ct).ConfigureAwait(false);
        }
        catch (InvalidDataException error)
        {
            throw new UpdateDifferenceDecodeException("Telegram global difference could not be decoded.", error);
        }
        return difference switch
        {
            UpdatesDifferenceEmpty x => new() { Kind = GlobalDifferenceKind.Empty, NextCursors = new(from.Pts, qts, x.Seq, x.Date) },
            UpdatesDifferenceTooLong x => new() { Kind = GlobalDifferenceKind.TooLong, TooLongPts = x.Pts },
            UpdatesDifference x => await ProjectGlobalAsync(GlobalDifferenceKind.Final, x.State, x.NewMessages, x.OtherUpdates, x.NewEncryptedMessages, ct).ConfigureAwait(false),
            UpdatesDifferenceSlice x => await ProjectGlobalAsync(GlobalDifferenceKind.Slice, x.IntermediateState, x.NewMessages, x.OtherUpdates, x.NewEncryptedMessages, ct).ConfigureAwait(false),
        };
    }

    internal static UpdatesGetChannelDifference ChannelDifference(InputChannelBase channel, int pts, int limit) => new()
    {
        Channel = channel, Filter = new ChannelMessagesFilterEmpty(),
        // Zero denotes an unknown local checkpoint, not a valid wire timestamp.
        Pts = pts == 0 ? 1 : pts,
        Limit = pts == 0 ? 10 : limit,
    };

    public async ValueTask<ChannelDifferenceResult> GetChannelDifferenceAsync(long channelId, int pts, int limit, CancellationToken ct)
    {
        var budget = client.CreateBudget(null);
        var key = new PeerKey(PeerKind.Channel, channelId);
        UpdatesChannelDifferenceBase difference;
        for (int attempt = 0; ; ++attempt)
        {
            var (channel, _) = await ResolveChannelAsync(channelId, ct).ConfigureAwait(false);
            try
            {
                difference = await client.InvokeFacadeAsync(ChannelDifference(channel, pts, limit),
                    budget.Remaining(), 1, ct).ConfigureAwait(false);
                break;
            }
            catch (RpcErrorException error) when (error.ErrorType is "CHANNEL_INVALID" or "CHANNEL_PRIVATE" or
                "CHANNEL_PUBLIC_GROUP_NA" or "FROM_MESSAGE_BOT_DISABLED" or "MSG_ID_INVALID")
            {
                if (channel is InputChannel full)
                    client.InvalidatePeerAccessHash(key, full.AccessHash);
                if (attempt != 0 || channel is not InputChannel)
                    throw new GrapeTD.Updates.PeerResolutionRequiredException(channelId, "Telegram rejected channel access.", error);
            }
        }
        return difference switch
        {
            UpdatesChannelDifferenceEmpty x => new() { Kind = ChannelDifferenceKind.Empty, NewPts = x.Pts, Final = x.Final, TimeoutMs = ToMilliseconds(x.Timeout) },
            UpdatesChannelDifference x => new()
            {
                Kind = ChannelDifferenceKind.Full, NewPts = x.Pts, Final = x.Final,
                TimeoutMs = ToMilliseconds(x.Timeout), Envelope = UpdateProjection.Difference(x.NewMessages, x.OtherUpdates),
            },
            UpdatesChannelDifferenceTooLong x => new()
            {
                Kind = ChannelDifferenceKind.TooLong, Final = x.Final,
                TimeoutMs = ToMilliseconds(x.Timeout), DialogPts = x.Dialog is Dialog dialog ? dialog.Pts : null,
            },
        };
    }

    public async ValueTask<int?> GetChannelDialogPtsAsync(long channelId, CancellationToken ct)
    {
        var (_, peer) = await ResolveChannelAsync(channelId, ct).ConfigureAwait(false);
        var response = await client.InvokeFacadeAsync(new MessagesGetPeerDialogs
        {
            Peers = [new InputDialogPeer { Peer = peer }],
        }, null, 1, ct).ConfigureAwait(false);
        foreach (var entry in response.Dialogs)
            if (entry is Dialog { Peer: PeerChannel p } dialog && p.ChannelId == channelId)
                return dialog.Pts;
        return null;
    }

    public async ValueTask<ChannelHistoryWindow> GetChannelHistoryAsync(long channelId, int limit, CancellationToken ct)
    {
        var (_, peer) = await ResolveChannelAsync(channelId, ct).ConfigureAwait(false);
        var response = await client.InvokeFacadeAsync(new MessagesGetHistory { Peer = peer, Limit = Math.Clamp(limit, 1, 100) }, null, 1, ct)
            .ConfigureAwait(false);
        return new ChannelHistoryWindow
        {
            ChannelId = channelId,
            Messages = response switch
            {
                MessagesMessages x => x.Messages,
                MessagesMessagesSlice x => x.Messages,
                MessagesChannelMessages x => x.Messages,
                MessagesMessagesNotModified => throw new InvalidDataException("Telegram returned no requested history window."),
            },
        };
    }

    private async ValueTask<(InputChannelBase Channel, InputPeerBase Peer)> ResolveChannelAsync(long channelId, CancellationToken ct)
    {
        var key = new PeerKey(PeerKind.Channel, channelId);
        if (!client.TryResolvePeer(key, out var peer))
        {
            await client.RefreshDialogPeersAsync(ct).ConfigureAwait(false);
            if (!client.TryResolvePeer(key, out peer))
                client.TryResolveChannelContext(key, out peer);
        }
        return peer switch
        {
            InputPeerChannel full => (new InputChannel { ChannelId = channelId, AccessHash = full.AccessHash }, full),
            InputPeerChannelFromMessage contextual => (new InputChannelFromMessage
            {
                ChannelId = channelId, Peer = contextual.Peer, MsgId = contextual.MsgId,
            }, contextual),
            _ => throw new GrapeTD.Updates.PeerResolutionRequiredException(channelId, "Telegram channel access could not be resolved."),
        };
    }

    private async ValueTask<GlobalDifferenceResult> ProjectGlobalAsync(GlobalDifferenceKind kind, UpdatesState state,
        MessageBase[] messages, UpdateBase[] updates, EncryptedMessageBase[] encrypted, CancellationToken ct)
    {
        await client.ApplySecretDifferenceAsync(state.Qts, updates, encrypted, ct).ConfigureAwait(false);
        return new()
        {
            Kind = kind, NextCursors = ToCursors(state),
            Envelope = UpdateProjection.Difference(messages, updates, encrypted, client.SecretChats is not null),
        };
    }

    private static GlobalCursors ToCursors(UpdatesState x) => new(x.Pts, x.Qts, x.Seq, x.Date);
    private static int ToMilliseconds(int? seconds) => (int)Math.Clamp((long)seconds.GetValueOrDefault() * 1000, 0, int.MaxValue);
}
