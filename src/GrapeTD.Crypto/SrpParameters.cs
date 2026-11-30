using System.Numerics;

namespace GrapeTD.Crypto;

/// <summary>
/// Validated parameters of the Telegram SRP-6a password algorithm
/// <c>passwordKdfAlgoSHA256SHA256PBKDF2HMACSHA512iter100000SHA256ModPow</c>.
/// </summary>
/// <remarks>
/// The caller obtains the values from <c>account.getPassword</c>. A different
/// <c>passwordKdfAlgo</c> constructor is not supported and must be rejected explicitly.
/// Instances are immutable and own copies of every byte array.
/// </remarks>
public sealed class SrpParameters
{
    /// <summary>Size of the 2048-bit prime and of every zero-padded public value.</summary>
    public const int PrimeBytes = 256;

    /// <summary>Largest accepted KDF salt.</summary>
    public const int MaxSaltBytes = 256;

    /// <summary>Smallest accepted <c>srp_B</c> representation; leading zero bytes may be omitted.</summary>
    public const int MinServerBytes = 248;

    private readonly byte[] _prime;
    private readonly byte[] _salt1;
    private readonly byte[] _salt2;
    private readonly byte[] _serverB;

    /// <summary>Creates and validates the parameters of one SRP challenge.</summary>
    /// <param name="g">SRP generator, 2..7, matching the prime.</param>
    /// <param name="prime">2048-bit safe prime, exactly 256 bytes, big-endian.</param>
    /// <param name="salt1">First KDF salt from the server, at most 256 bytes.</param>
    /// <param name="salt2">Second KDF salt from the server, at most 256 bytes.</param>
    /// <param name="serverB"><c>srp_B</c> from the server, 248..256 bytes, <c>0 &lt; B &lt; p</c>.</param>
    /// <param name="srpId"><c>srp_id</c> from the server, echoed in the proof.</param>
    /// <exception cref="InvalidDataException">A value violates the documented bounds or is not usable.</exception>
    public SrpParameters(
        int g,
        ReadOnlySpan<byte> prime,
        ReadOnlySpan<byte> salt1,
        ReadOnlySpan<byte> salt2,
        ReadOnlySpan<byte> serverB,
        long srpId)
    {
        if (prime.Length != PrimeBytes)
            throw new InvalidDataException($"SRP prime must be exactly {PrimeBytes} bytes.");
        if (salt1.Length > MaxSaltBytes)
            throw new InvalidDataException($"SRP salt1 must not exceed {MaxSaltBytes} bytes.");
        if (salt2.Length > MaxSaltBytes)
            throw new InvalidDataException($"SRP salt2 must not exceed {MaxSaltBytes} bytes.");
        if (serverB.Length is < MinServerBytes or > PrimeBytes)
            throw new InvalidDataException($"srp_B must be {MinServerBytes}..{PrimeBytes} bytes.");

        DhMath.ValidateConfig(g, prime);
        var p = DhMath.Parse(prime);
        var b = DhMath.Parse(serverB);
        if (b <= BigInteger.Zero)
            throw new InvalidDataException("srp_B must be positive.");
        if (b >= p)
            throw new InvalidDataException("srp_B must be smaller than the prime.");

        G = g;
        SrpId = srpId;
        _prime = prime.ToArray();
        _salt1 = salt1.ToArray();
        _salt2 = salt2.ToArray();
        _serverB = DhMath.ToFixed(b, PrimeBytes);
    }

    /// <summary>SRP generator <c>g</c>.</summary>
    public int G { get; }

    /// <summary>2048-bit safe prime <c>p</c>, 256 bytes big-endian.</summary>
    public ReadOnlyMemory<byte> Prime => _prime;

    /// <summary>First KDF salt.</summary>
    public ReadOnlyMemory<byte> Salt1 => _salt1;

    /// <summary>Second KDF salt.</summary>
    public ReadOnlyMemory<byte> Salt2 => _salt2;

    /// <summary>Server public value <c>srp_B</c>, zero-padded to 256 bytes.</summary>
    public ReadOnlyMemory<byte> B => _serverB;

    /// <summary>Server challenge identifier <c>srp_id</c>.</summary>
    public long SrpId { get; }
}
