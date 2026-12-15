using GrapeTD.Api.Schema;
using GrapeTD.Updates;

namespace GrapeTD.Client;

public sealed class PeerResolutionRequiredException(PeerKey peer)
    : Exception($"Telegram {peer.Kind} {peer.Id} needs an authorization-specific access hash.")
{
    public PeerKey Peer { get; } = peer;
}

public sealed partial class RawAccountClient
{
    private void ObservePeers(object? result)
    {
        if (result is IApiResultPeers peers)
            MergePeers(peers.Users, peers.Chats);
        switch (result)
        {
            case AuthAuthorization value: MergeUser(value.User); break;
            case AuthSentCodeSuccess { Authorization: AuthAuthorization value }: MergeUser(value.User); break;
            case AuthLoginTokenSuccess { Authorization: AuthAuthorization value }: MergeUser(value.User); break;
            case AccountEmailVerifiedLogin { SentCode: AuthSentCodeSuccess { Authorization: AuthAuthorization value } }:
                MergeUser(value.User);
                break;
            case UserBase value: MergeUser(value); break;
            case UserBase[] users:
                foreach (var user in users)
                    MergeUser(user);
                break;
            case ChatBase value: MergeChat(value); break;
            case MessagesPeerDialogs value: SeedDialogChannels(value.Dialogs); MergeMessageContexts(value.Messages); break;
            case MessagesDialogs value: SeedDialogChannels(value.Dialogs); MergeMessageContexts(value.Messages); break;
            case MessagesDialogsSlice value: SeedDialogChannels(value.Dialogs); MergeMessageContexts(value.Messages); break;
            case MessagesMessages value: MergeMessageContexts(value.Messages); break;
            case MessagesMessagesSlice value: MergeMessageContexts(value.Messages); break;
            case MessagesChannelMessages value: SeedChannelMessages(value); MergeMessageContexts(value.Messages); break;
            case UpdatesDifference value: MergeMessageContexts(value.NewMessages); break;
            case UpdatesDifferenceSlice value: MergeMessageContexts(value.NewMessages); break;
            case UpdatesChannelDifference value: MergeMessageContexts(value.NewMessages); break;
            case UpdatesChannelDifferenceTooLong value: MergeMessageContexts(value.Messages); break;
        }
    }

    private void SeedDialogChannels(DialogBase[] dialogs)
    {
        foreach (var item in dialogs)
            if (item is Dialog { Peer: PeerChannel channel, Pts: int pts })
                _updates.SeedChannel(channel.ChannelId, pts);
    }

    private void SeedChannelMessages(MessagesChannelMessages page)
    {
        if (page.Pts <= 0)
            return;
        foreach (var msg in page.Messages)
        {
            var peer = msg switch
            {
                Message m => m.PeerId,
                MessageService s => s.PeerId,
                MessageEmpty e => e.PeerId,
                _ => null,
            };
            if (peer is PeerChannel channel)
            {
                _updates.SeedChannel(channel.ChannelId, page.Pts);
                return;
            }
        }
        long singleChannelId = 0;
        foreach (var chat in page.Chats)
        {
            if (chat is Channel channel)
            {
                if (singleChannelId != 0 && singleChannelId != channel.Id)
                    return;
                singleChannelId = channel.Id;
            }
        }
        if (singleChannelId > 0)
            _updates.SeedChannel(singleChannelId, page.Pts);
    }

    private void MergeMessageContexts(MessageBase[] messages)
    {
        foreach (var message in messages)
            ObserveMessageContext(message);
    }

    private void MergeUser(UserBase user)
    {
        switch (user)
        {
            case User { Deleted: true } deleted:
                _peers.Remove(new(PeerKind.User, deleted.Id));
                break;
            case User value:
                _peers.Put(new() { Kind = PeerKind.User, Id = value.Id, AccessHash = value.AccessHash.GetValueOrDefault(), Min = value.Min, Username = value.Username });
                break;
        }
    }

    private void MergePeers(ReadOnlySpan<UserBase> users, ReadOnlySpan<ChatBase> chats)
    {
        foreach (var user in users)
            MergeUser(user);
        foreach (var chat in chats)
            MergeChat(chat);
    }

    private void MergeChat(ChatBase chat)
    {
        switch (chat)
        {
            case Chat value:
                _peers.Put(new() { Kind = PeerKind.Chat, Id = value.Id });
                break;
            case ChatForbidden value:
                _peers.Remove(new(PeerKind.Chat, value.Id));
                break;
            case Channel value:
                _peers.Put(new() { Kind = PeerKind.Channel, Id = value.Id, AccessHash = value.AccessHash.GetValueOrDefault(), Min = value.Min, Username = value.Username });
                break;
            case ChannelForbidden value:
                _peers.Remove(new(PeerKind.Channel, value.Id));
                break;
        }
    }

    internal void InvalidatePeerAccessHash(PeerKey key, long accessHash)
    {
        _peers.InvalidateAccessHash(key, accessHash);
    }

    internal bool TryResolvePeer(PeerKey peer, out InputPeerBase result)
    {
        if (peer.Id <= 0)
            throw new ArgumentOutOfRangeException(nameof(peer));
        if (peer.Kind == PeerKind.Chat)
        {
            result = new InputPeerChat { ChatId = peer.Id };
            return true;
        }
        if (_peers.TryGetFull(peer, out long hash))
        {
            switch (peer.Kind)
            {
                case PeerKind.User:
                    result = new InputPeerUser { UserId = peer.Id, AccessHash = hash };
                    return true;
                case PeerKind.Channel:
                    result = new InputPeerChannel { ChannelId = peer.Id, AccessHash = hash };
                    return true;
            }
        }
        result = new InputPeerEmpty();
        return false;
    }

    internal static PeerKey PeerIdentity(Peer peer) => peer switch
    {
        PeerUser user => new PeerKey(PeerKind.User, user.UserId),
        PeerChat chat => new PeerKey(PeerKind.Chat, chat.ChatId),
        PeerChannel channel => new PeerKey(PeerKind.Channel, channel.ChannelId),
    };
}
