namespace GrapeTD.Storage;

/// <summary>
/// Persists the account state that has to survive a process restart: the home DC, protected DC key
/// material (or a reference to an external protected store), salts and clock offset, confirmed
/// global and per-channel checkpoints with gap flags, and the bounded peer set. MTProto session
/// state (<c>session_id</c>, message counters, ACK bookkeeping, pending RPC) is never stored.
/// </summary>
public interface ISessionStore
{
    /// <summary>
    /// Loads the last committed snapshot, or <see langword="null"/> when no snapshot has been saved
    /// yet. An existing snapshot that cannot be authenticated or decoded is an error: implementations
    /// must throw <see cref="InvalidDataException"/> instead of returning an empty state.
    /// </summary>
    ValueTask<AccountSnapshot?> LoadAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Commits one complete snapshot. Implementations publish the new state only after every byte is
    /// written and flushed; a failed save leaves the previous snapshot readable.
    /// </summary>
    ValueTask SaveAsync(AccountSnapshot snapshot, CancellationToken cancellationToken = default);

    /// <summary>Removes the committed snapshot. Subsequent loads return no authorization.</summary>
    ValueTask ClearAsync(CancellationToken cancellationToken = default);
}
