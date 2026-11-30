using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;

namespace GrapeTD.Crypto;

/// <summary>
/// Diffie-Hellman parameters for a one-to-one Telegram call, obtained from
/// <c>messages.getDhConfig</c>.
/// </summary>
/// <remarks>
/// The prime is validated as the 2048-bit safe prime required by the MTProto security
/// guidelines. The parameters own a copy of the prime and are immutable; they can be reused
/// for several calls.
/// </remarks>
public sealed class CallDhParameters
{
    /// <summary>Exact size of the call prime and of every call public value.</summary>
    public const int PrimeBytes = 256;

    private readonly byte[] _prime;

    /// <summary>Creates and validates call DH parameters.</summary>
    /// <param name="generator">Generator <c>g</c>, 2..7, matching the prime.</param>
    /// <param name="prime">2048-bit safe prime, exactly 256 bytes, big-endian.</param>
    /// <exception cref="InvalidDataException">The generator or prime is not usable for MTProto DH.</exception>
    public CallDhParameters(int generator, ReadOnlySpan<byte> prime)
    {
        if (prime.Length != PrimeBytes)
            throw new InvalidDataException($"Call DH prime must be exactly {PrimeBytes} bytes.");
        DhMath.ValidateConfig(generator, prime);
        Generator = generator;
        _prime = prime.ToArray();
    }

    /// <summary>Generator <c>g</c>.</summary>
    public int Generator { get; }

    /// <summary>2048-bit safe prime <c>p</c>, 256 bytes big-endian.</summary>
    public ReadOnlyMemory<byte> Prime => _prime;

    /// <summary>
    /// Generates a fresh private exponent <c>a</c> or <c>b</c> and the corresponding public value
    /// <c>g^a mod p</c>. The private exponent is generated from the system cryptographic RNG and
    /// never leaves the returned <see cref="CallDhSecret"/>.
    /// </summary>
    /// <exception cref="CryptographicException">No safe exponent and public value could be generated.</exception>
    public CallDhSecret CreateSecret()
    {
        var p = DhMath.Parse(_prime);
        Span<byte> candidate = stackalloc byte[PrimeBytes];
        try
        {
            for (int attempt = 0; attempt < 64; ++attempt)
            {
                RandomNumberGenerator.Fill(candidate);
                var exponent = DhMath.Parse(candidate);
                if (exponent <= BigInteger.One || exponent >= p - BigInteger.One)
                    continue;

                byte[] publicValue = DhMath.ComputePublic(Generator, _prime, candidate);
                if (!IsSafePublic(_prime, publicValue))
                {
                    CryptographicOperations.ZeroMemory(publicValue);
                    continue;
                }

                return new CallDhSecret(_prime, candidate.ToArray(), publicValue);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(candidate);
        }
        throw new CryptographicException("Unable to generate a safe call Diffie-Hellman secret.");
    }

    internal static bool IsSafePublic(ReadOnlySpan<byte> prime, ReadOnlySpan<byte> value)
    {
        try
        {
            DhMath.ValidatePublic(prime, value);
            return true;
        }
        catch (InvalidDataException)
        {
            return false;
        }
    }
}

/// <summary>
/// One side's private call DH state: the exponent plus the public value and its commitment.
/// </summary>
/// <remarks>
/// <see cref="AgreeWith"/> consumes the private exponent and can be called once. The public value
/// and its SHA-256 commitment remain available until <see cref="Dispose"/> so that the caller can
/// send <c>g_a</c> in <c>phone.confirmCall</c> and the callee can compare the final value with the
/// commitment received in <c>phoneCallRequested</c>.
/// </remarks>
public sealed class CallDhSecret : IDisposable
{
    private readonly byte[] _prime;
    private byte[]? _exponent;
    private readonly byte[] _publicValue;
    private readonly byte[] _publicHash;
    private bool _disposed;

    internal CallDhSecret(byte[] prime, byte[] exponent, byte[] publicValue)
    {
        _prime = prime;
        _exponent = exponent;
        _publicValue = publicValue;
        _publicHash = SHA256.HashData(publicValue);
    }

    /// <summary>Public value <c>g^a mod p</c>, 256 bytes big-endian.</summary>
    public ReadOnlyMemory<byte> PublicValue
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _publicValue;
        }
    }

    /// <summary>Commitment <c>SHA256(g^a)</c>, 32 bytes.</summary>
    public ReadOnlyMemory<byte> PublicHash
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _publicHash;
        }
    }

    /// <summary>
    /// Validates the peer public value, computes the shared key and its fingerprint, and consumes
    /// the private exponent.
    /// </summary>
    /// <param name="peerPublic">Peer public value, <c>g_b</c> for the caller or <c>g_a</c> for the callee.</param>
    /// <exception cref="InvalidDataException">The peer public value is outside the safe interval.</exception>
    /// <exception cref="InvalidOperationException">The private exponent was already consumed or disposed.</exception>
    public CallDhAgreement AgreeWith(ReadOnlySpan<byte> peerPublic)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        byte[] exponent = Interlocked.Exchange(ref _exponent, null)
            ?? throw new InvalidOperationException("The call DH secret was already used.");

        try
        {
            byte[] key = DhMath.ComputeAuthKey(_prime, peerPublic, exponent);
            return new CallDhAgreement(key);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(exponent);
        }
    }

    public void Dispose()
    {
        if (_disposed)
            return;
        _disposed = true;
        byte[]? exponent = Interlocked.Exchange(ref _exponent, null);
        if (exponent is not null)
            CryptographicOperations.ZeroMemory(exponent);
        CryptographicOperations.ZeroMemory(_publicHash);
    }
}

/// <summary>The shared 256-byte call key and its Telegram key fingerprint.</summary>
public sealed class CallDhAgreement : IDisposable
{
    private byte[]? _key;

    internal CallDhAgreement(byte[] key)
    {
        _key = key;
        Fingerprint = CallKeyFingerprint.Compute(key);
    }

    /// <summary>Shared key <c>g^(ab) mod p</c>, 256 bytes big-endian.</summary>
    public ReadOnlyMemory<byte> Key =>
        _key ?? throw new ObjectDisposedException(nameof(CallDhAgreement));

    /// <summary>Lower 64 bits of <c>SHA1(key)</c>, encoded as the Telegram TL long.</summary>
    public long Fingerprint { get; }

    /// <summary>
    /// Computes the four-emoji verification fingerprint from <c>SHA256(key || g_a)</c>, where
    /// <c>g_a</c> is the caller's public value.
    /// </summary>
    /// <param name="callerPublic">Caller public value <c>g_a</c>, 256 bytes.</param>
    public CallKeyEmoji GetEmojiFingerprint(ReadOnlySpan<byte> callerPublic)
    {
        ObjectDisposedException.ThrowIf(_key is null, this);
        return CallKeyFingerprint.Emoji(_key, callerPublic);
    }

    public void Dispose()
    {
        byte[]? key = Interlocked.Exchange(ref _key, null);
        if (key is not null)
            CryptographicOperations.ZeroMemory(key);
    }
}

/// <summary>Telegram call key fingerprint and emoji verification values.</summary>
public static class CallKeyFingerprint
{
    /// <summary>Size of the one-to-one call shared key.</summary>
    public const int KeyBytes = 256;

    /// <summary>
    /// Computes the call <c>key_fingerprint</c>: the lower 64 bits of <c>SHA1(key)</c>. Telegram
    /// serializes those eight bytes as a little-endian TL long (bytes 12..19 of the digest).
    /// </summary>
    /// <exception cref="ArgumentException">The key is not 256 bytes.</exception>
    public static long Compute(ReadOnlySpan<byte> key)
    {
        if (key.Length != KeyBytes)
            throw new ArgumentException($"Call key must be exactly {KeyBytes} bytes.", nameof(key));
        Span<byte> digest = stackalloc byte[20];
        SHA1.HashData(key, digest);
        return BinaryPrimitives.ReadInt64LittleEndian(digest[12..]);
    }

    /// <summary>Compares two fingerprints without an early exit.</summary>
    public static bool Matches(long expected, long actual)
    {
        Span<byte> left = stackalloc byte[8];
        Span<byte> right = stackalloc byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(left, expected);
        BinaryPrimitives.WriteInt64LittleEndian(right, actual);
        return CryptographicOperations.FixedTimeEquals(left, right);
    }

    /// <summary>Computes the commitment <c>SHA256(publicValue)</c>.</summary>
    public static byte[] ComputeCommitment(ReadOnlySpan<byte> publicValue) =>
        SHA256.HashData(publicValue);

    /// <summary>Checks <c>SHA256(publicValue) == commitment</c> in constant time.</summary>
    public static bool CommitmentMatches(ReadOnlySpan<byte> publicValue, ReadOnlySpan<byte> commitment)
    {
        if (commitment.Length != 32)
            return false;
        Span<byte> digest = stackalloc byte[32];
        SHA256.HashData(publicValue, digest);
        return CryptographicOperations.FixedTimeEquals(digest, commitment);
    }

    /// <summary>
    /// Converts <c>SHA256(key || g_a)</c> into four ordered indexes into Telegram's 333-entry
    /// fingerprint emoji table.
    /// </summary>
    /// <param name="key">Call shared key, 256 bytes.</param>
    /// <param name="callerPublic">Caller public value <c>g_a</c>, 256 bytes.</param>
    public static CallKeyEmoji Emoji(ReadOnlySpan<byte> key, ReadOnlySpan<byte> callerPublic)
    {
        if (key.Length != KeyBytes)
            throw new ArgumentException($"Call key must be exactly {KeyBytes} bytes.", nameof(key));
        if (callerPublic.Length != CallDhParameters.PrimeBytes)
            throw new ArgumentException(
                $"Caller public value must be exactly {CallDhParameters.PrimeBytes} bytes.", nameof(callerPublic));

        Span<byte> input = stackalloc byte[KeyBytes + CallDhParameters.PrimeBytes];
        key.CopyTo(input);
        callerPublic.CopyTo(input[KeyBytes..]);
        Span<byte> digest = stackalloc byte[32];
        SHA256.HashData(input, digest);

        Span<int> indexes = stackalloc int[4];
        for (int i = 0; i < 4; ++i)
        {
            ulong value = BinaryPrimitives.ReadUInt64BigEndian(digest.Slice(i * 8, 8));
            value &= 0x7FFF_FFFF_FFFF_FFFFUL;
            indexes[i] = (int)(value % CallKeyEmoji.TableSize);
        }
        return new CallKeyEmoji(indexes[0], indexes[1], indexes[2], indexes[3]);
    }
}

/// <summary>
/// Four indexes into Telegram's fixed, ordered 333-emoji verification table. Rendering is the
/// application's responsibility; the table itself is a Telegram client asset and is not shipped
/// by this library.
/// </summary>
public readonly record struct CallKeyEmoji
{
    /// <summary>Number of entries in Telegram's fingerprint emoji table.</summary>
    public const int TableSize = 333;

    public CallKeyEmoji(int first, int second, int third, int fourth)
    {
        Validate(first);
        Validate(second);
        Validate(third);
        Validate(fourth);
        First = first;
        Second = second;
        Third = third;
        Fourth = fourth;
    }

    public int First { get; }

    public int Second { get; }

    public int Third { get; }

    public int Fourth { get; }

    /// <summary>Returns one of the four indexes in display order.</summary>
    public int this[int index] => index switch
    {
        0 => First,
        1 => Second,
        2 => Third,
        3 => Fourth,
        _ => throw new ArgumentOutOfRangeException(nameof(index)),
    };

    public override string ToString() => $"{First},{Second},{Third},{Fourth}";

    private static void Validate(int value)
    {
        if (value is < 0 or >= TableSize)
            throw new ArgumentOutOfRangeException(nameof(value), $"Emoji index must be in 0..{TableSize - 1}.");
    }
}
