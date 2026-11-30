using GrapeTD.Api.Schema;
using GrapeTD.Updates;

namespace GrapeTD.Client;

public sealed partial class TelegramClient
{
    /// <summary>Resolves a username and caches the peer data under this authorization.</summary>
    public async ValueTask<InputPeerBase> ResolveUsernameAsync(string username, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(username);
        if (username.StartsWith('@'))
            username = username[1..];
        ArgumentException.ThrowIfNullOrWhiteSpace(username);
        var resolved = await Raw.InvokeFacadeAsync(new ContactsResolveUsername { Username = username },
            timeout, unknownRetries: 1, cancellationToken).ConfigureAwait(false);
        var key = RawAccountClient.PeerIdentity(resolved.Peer);
        return Raw.TryResolvePeer(key, out var peer) ? peer : throw new PeerResolutionRequiredException(key);
    }

    /// <summary>Resolves a cached peer; an ID alone cannot be used for a user or channel.</summary>
    public InputPeerBase ResolveKnownPeer(PeerKey peer) => Raw.TryResolvePeer(peer, out var result)
        ? result : throw new PeerResolutionRequiredException(peer);

    /// <summary>Resolves a minimal entity through a message observed by this account.</summary>
    public InputPeerBase ResolvePeerFromMessage(PeerKey containingPeer, int messageId, PeerKey target) =>
        Raw.ResolvePeerFromMessage(containingPeer, messageId, target);
}

public sealed partial class RawAccountClient
{
    internal InputPeerBase ResolvePeerFromMessage(PeerKey containingPeer, int messageId, PeerKey target)
    {
        if (TryResolvePeer(target, out var full))
            return full;
        if (!_peers.TryGetMessageContext(containingPeer, messageId, out var seen) || seen != target ||
            !TryResolvePeer(containingPeer, out var context))
            throw new PeerResolutionRequiredException(target);
        return target.Kind switch
        {
            PeerKind.User => new InputPeerUserFromMessage { Peer = context, MsgId = messageId, UserId = target.Id },
            PeerKind.Channel => new InputPeerChannelFromMessage { Peer = context, MsgId = messageId, ChannelId = target.Id },
            _ => throw new PeerResolutionRequiredException(target),
        };
    }

    internal bool TryResolveChannelContext(PeerKey target, out InputPeerBase result)
    {
        if (target.Kind == PeerKind.Channel && _peers.TryFindMessageContext(target, out var context) &&
            context.MessageId is > 0 and <= int.MaxValue && TryResolvePeer(context.ContainingPeer, out var containing))
        {
            result = new InputPeerChannelFromMessage { Peer = containing, MsgId = (int)context.MessageId, ChannelId = target.Id };
            return true;
        }
        result = new InputPeerEmpty();
        return false;
    }

    private void ObserveMessageContext(MessageBase message)
    {
        switch (message)
        {
            case Message { FromId: { } source } body:
                _peers.PutMessageContext(PeerIdentity(body.PeerId), body.Id, PeerIdentity(source));
                break;
            case MessageService { FromId: { } source } body:
                _peers.PutMessageContext(PeerIdentity(body.PeerId), body.Id, PeerIdentity(source));
                break;
        }
    }
}
