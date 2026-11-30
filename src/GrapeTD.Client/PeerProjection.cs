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
        switch (result)
        {
            case AuthAuthorization value: MergeUser(value.User); break;
            case AuthSentCodeSuccess { Authorization: AuthAuthorization value }: MergeUser(value.User); break;
            case GrapeTD.Api.Schema.Updates value: MergePeers(value.Users, value.Chats); break;
            case UpdatesCombined value: MergePeers(value.Users, value.Chats); break;
            case ContactsResolvedPeer value: MergePeers(value.Users, value.Chats); break;
            case MessagesPeerDialogs value: MergePeers(value.Users, value.Chats); break;
            case MessagesDialogs value: MergePeers(value.Users, value.Chats); break;
            case MessagesDialogsSlice value: MergePeers(value.Users, value.Chats); break;
            case MessagesMessages value: MergePeers(value.Users, value.Chats); MergeMessageContexts(value.Messages); break;
            case MessagesMessagesSlice value: MergePeers(value.Users, value.Chats); MergeMessageContexts(value.Messages); break;
            case MessagesChannelMessages value: MergePeers(value.Users, value.Chats); MergeMessageContexts(value.Messages); break;
            case UpdatesDifference value: MergePeers(value.Users, value.Chats); break;
            case UpdatesDifferenceSlice value: MergePeers(value.Users, value.Chats); break;
            case UpdatesChannelDifference value: MergePeers(value.Users, value.Chats); break;
            case UpdatesChannelDifferenceTooLong value: MergePeers(value.Users, value.Chats); break;
        }
    }

    private void MergeMessageContexts(MessageBase[] messages)
    {
        foreach (var message in messages)
            ObserveMessageContext(message);
    }

    private void MergeUser(UserBase user)
    {
        if (user is User value)
            _peers.Put(new() { Kind = PeerKind.User, Id = value.Id, AccessHash = value.AccessHash.GetValueOrDefault(), Min = value.Min, Username = value.Username });
    }

    private void MergePeers(UserBase[] users, ChatBase[] chats)
    {
        foreach (var user in users)
            MergeUser(user);
        foreach (var chat in chats)
        {
            switch (chat)
            {
                case Chat value:
                    _peers.Put(new() { Kind = PeerKind.Chat, Id = value.Id });
                    break;
                case Channel value:
                    _peers.Put(new() { Kind = PeerKind.Channel, Id = value.Id, AccessHash = value.AccessHash.GetValueOrDefault(), Min = value.Min, Username = value.Username });
                    break;
                case ChannelForbidden value:
                    _peers.Put(new() { Kind = PeerKind.Channel, Id = value.Id, AccessHash = value.AccessHash });
                    break;
            }
        }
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
