namespace GrapeTD.Storage;

/// <summary>Peer kind as used to resolve <c>InputPeer</c> values.</summary>
public enum PeerKind : byte
{
    /// <summary>A user peer.</summary>
    User = 1,

    /// <summary>A legacy chat peer.</summary>
    Chat = 2,

    /// <summary>A channel or supergroup peer.</summary>
    Channel = 3,
}
