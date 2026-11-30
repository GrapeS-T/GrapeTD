namespace GrapeTD.Crypto;

/// <summary>
/// The result of a successful MTProto authorization-key handshake with one DC.
/// The caller owns <see cref="AuthKey"/> and should clear it when the session ends.
/// </summary>
public sealed class DcAuthContext
{
    internal DcAuthContext(byte[] authKey, long serverSalt, long clockOffsetSeconds)
    {
        AuthKey = authKey;
        ServerSalt = serverSalt;
        ClockOffsetSeconds = clockOffsetSeconds;
    }

    /// <summary>256-byte authorization key for this DC.</summary>
    public byte[] AuthKey { get; }

    /// <summary>
    /// Rebuilds a context from persisted state. The authorization key is copied, so the caller keeps
    /// ownership of <paramref name="authKey"/>.
    /// </summary>
    public static DcAuthContext Restore(ReadOnlySpan<byte> authKey, long salt, long clockOffsetSeconds)
    {
        if (authKey.Length != 256)
            throw new ArgumentException("MTProto authorization key must be 256 bytes.", nameof(authKey));
        return new DcAuthContext(authKey.ToArray(), salt, clockOffsetSeconds);
    }

    /// <summary>Coherent server salt and clock offset snapshot, for persisting and for a session actor.</summary>
    public (long ServerSalt, long ClockOffsetSeconds) SaltAndClock => (ServerSalt, ClockOffsetSeconds);

    /// <summary>Initial server salt derived from the handshake nonces.</summary>
    public long ServerSalt { get; }

    /// <summary>Server clock minus local clock, in seconds, measured during the handshake.</summary>
    public long ClockOffsetSeconds { get; }
}
