using GrapeTD.Api.Schema;
using GrapeTD.Updates;

namespace GrapeTD.Client;

internal sealed class TelegramUpdateBackend(RawAccountClient client) : IUpdateBackend
{
    public async ValueTask<GlobalCursors> GetStateAsync(CancellationToken ct) =>
        ToCursors(await client.InvokeFacadeAsync(new UpdatesGetState(), null, 1, ct).ConfigureAwait(false));

    public async ValueTask<GlobalDifferenceResult> GetDifferenceAsync(GlobalCursors from, int limit, CancellationToken ct)
    {
        UpdatesDifferenceBase difference;
        try
        {
            difference = await client.InvokeFacadeAsync(new UpdatesGetDifference
            {
                Pts = from.Pts, Qts = from.Qts, Date = from.Date, PtsLimit = limit,
            }, null, 1, ct).ConfigureAwait(false);
        }
        catch (InvalidDataException error)
        {
            throw new UpdateDifferenceDecodeException("Telegram global difference could not be decoded.", error);
        }
        return difference switch
        {
            UpdatesDifferenceEmpty x => new() { Kind = GlobalDifferenceKind.Empty, NextCursors = new(from.Pts, from.Qts, x.Seq, x.Date) },
            UpdatesDifferenceTooLong x => new() { Kind = GlobalDifferenceKind.TooLong, TooLongPts = x.Pts },
            UpdatesDifference x => ProjectGlobal(GlobalDifferenceKind.Final, x.State, x.NewMessages, x.OtherUpdates, x.NewEncryptedMessages.Length),
            UpdatesDifferenceSlice x => ProjectGlobal(GlobalDifferenceKind.Slice, x.IntermediateState, x.NewMessages, x.OtherUpdates, x.NewEncryptedMessages.Length),
        };
    }

    public async ValueTask<ChannelDifferenceResult> GetChannelDifferenceAsync(long channelId, int pts, int limit, CancellationToken ct)
    {
        var (channel, _) = await ResolveChannelAsync(channelId, ct).ConfigureAwait(false);
        var difference = await client.InvokeFacadeAsync(new UpdatesGetChannelDifference
        {
            Channel = channel, Filter = new ChannelMessagesFilterEmpty(), Pts = pts, Limit = limit,
        }, null, 1, ct).ConfigureAwait(false);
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
            client.TryResolvePeer(key, out peer);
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

    private static GlobalDifferenceResult ProjectGlobal(GlobalDifferenceKind kind, UpdatesState state,
        MessageBase[] messages, UpdateBase[] updates, int encryptedCount)
    {
        if (encryptedCount != 0)
            throw new UpdateDifferenceDecodeException("The difference contains unsupported end-to-end encrypted messages.");
        return new() { Kind = kind, NextCursors = ToCursors(state), Envelope = UpdateProjection.Difference(messages, updates) };
    }

    private static GlobalCursors ToCursors(UpdatesState x) => new(x.Pts, x.Qts, x.Seq, x.Date);
    private static int ToMilliseconds(int? seconds) => (int)Math.Clamp((long)seconds.GetValueOrDefault() * 1000, 0, int.MaxValue);
}
