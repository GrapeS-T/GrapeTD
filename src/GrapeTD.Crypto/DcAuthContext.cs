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

    /// <summary>Initial server salt derived from the handshake nonces.</summary>
    public long ServerSalt { get; }

    /// <summary>Server clock minus local clock, in seconds, measured during the handshake.</summary>
    public long ClockOffsetSeconds { get; }
}
