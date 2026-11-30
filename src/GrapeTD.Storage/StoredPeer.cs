namespace GrapeTD.Storage;

/// <summary>
/// One bounded peer record. <see cref="AuthorizationId"/> is part of the identity: access hashes
/// observed under another authorization are never reused. A <see cref="IsMin"/> record must not
/// replace a full <see cref="AccessHash"/> when the engine composes the snapshot.
/// </summary>
public readonly record struct StoredPeer(
    long AuthorizationId,
    PeerKind Kind,
    long Id,
    long AccessHash,
    bool IsMin);
