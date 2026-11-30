namespace GrapeTD.Storage;

/// <summary>
/// Session store that keeps the latest committed snapshot in process memory. Nothing survives a
/// process restart; use <see cref="EncryptedFileSessionStore"/> for durable state. The stored
/// snapshot is immutable, so no copy is made.
/// </summary>
public sealed class InMemorySessionStore : ISessionStore
{
    private AccountSnapshot? _snapshot;

    /// <summary>Creates an empty store. The first <see cref="LoadAsync"/> returns <see langword="null"/>.</summary>
    public InMemorySessionStore()
    {
    }

    /// <summary>Creates a store that already holds <paramref name="snapshot"/>.</summary>
    public InMemorySessionStore(AccountSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        _snapshot = snapshot;
    }

    /// <inheritdoc />
    public ValueTask<AccountSnapshot?> LoadAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(Volatile.Read(ref _snapshot));
    }

    /// <inheritdoc />
    public ValueTask SaveAsync(AccountSnapshot snapshot, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        cancellationToken.ThrowIfCancellationRequested();
        Volatile.Write(ref _snapshot, snapshot);
        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask ClearAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Volatile.Write(ref _snapshot, null);
        return ValueTask.CompletedTask;
    }
}
