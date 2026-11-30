using System.Numerics;
using System.Security.Cryptography;

namespace GrapeTD.SecretChats;

/// <summary>Diffie-Hellman parameters returned by <c>messages.getDhConfig</c>.</summary>
public sealed record SecretChatDhParameters(int G, byte[] P)
{
    /// <summary>Validates the safe prime, the generator, and their subgroup relation.</summary>
    public void Validate() => SecretChatDh.Validate(G, P);
}

/// <summary>Key visualization material for the two-key user comparison.</summary>
public sealed record SecretChatKeyVisualization(byte[] Bytes, string Hex)
{
    /// <summary>Creates the visualization from the initial key and the key in use at the layer-46 upgrade.</summary>
    public static SecretChatKeyVisualization Create(ReadOnlySpan<byte> initialKey, ReadOnlySpan<byte> layer46Key)
    {
        if (initialKey.Length != SecretChatLimits.AuthKeySize || layer46Key.Length != SecretChatLimits.AuthKeySize)
            throw new ArgumentException("Key visualization requires two 256-byte keys.");
        Span<byte> bytes = stackalloc byte[36];
        Span<byte> sha1 = stackalloc byte[20];
        Span<byte> sha256 = stackalloc byte[32];
        SHA1.HashData(initialKey, sha1);
        SHA256.HashData(layer46Key, sha256);
        sha1[..16].CopyTo(bytes);
        sha256[..20].CopyTo(bytes[16..]);
        return new SecretChatKeyVisualization(bytes.ToArray(), Convert.ToHexString(bytes));
    }
}

/// <summary>Safe-prime and Diffie-Hellman validation from the published end-to-end specification.</summary>
public static class SecretChatDh
{
    private const int PrimeBits = 2048;
    private const int KeyBytes = 256;
    private const int PrivateBits = 2048;
    private const int MillerRabinRounds = 16;
    private static readonly Lock CacheGate = new();
    private static readonly Dictionary<(int G, string P), bool> ValidatedCache = new();

    /// <summary>
    /// Checks that <paramref name="p"/> is a 2048-bit safe prime and that <paramref name="g"/> generates the
    /// order-<c>(p-1)/2</c> subgroup. Results are cached per parameter set because the test is expensive.
    /// </summary>
    public static void Validate(int g, ReadOnlySpan<byte> p)
    {
        if (p.Length != KeyBytes)
            throw new ArgumentException("Diffie-Hellman prime must be 256 bytes.", nameof(p));
        if (g is < 2 or > 7)
            throw new ArgumentException("Diffie-Hellman generator must be 2 through 7.", nameof(g));

        string key = Convert.ToHexString(p);
        lock (CacheGate)
        {
            if (ValidatedCache.TryGetValue((g, key), out bool valid))
            {
                if (!valid)
                    throw new ArgumentException("Diffie-Hellman parameters were rejected earlier.", nameof(p));
                return;
            }
        }

        var prime = new BigInteger(p, isUnsigned: true, isBigEndian: true);
        try
        {
            CheckPrime(prime, g);
            lock (CacheGate)
                ValidatedCache[(g, key)] = true;
        }
        catch
        {
            lock (CacheGate)
                ValidatedCache[(g, key)] = false;
            throw;
        }
    }

    /// <summary>Checks that a peer public value lies in the recommended range.</summary>
    public static void ValidatePublicValue(BigInteger value, BigInteger prime)
    {
        if (prime.GetBitLength() != PrimeBits)
            throw new ArgumentException("Diffie-Hellman prime is not 2048 bits.", nameof(prime));
        if (value <= BigInteger.One || value >= prime - BigInteger.One)
            throw new SecretChatProtocolException("Diffie-Hellman public value is outside (1, p-1).");
        var bound = BigInteger.One << (PrimeBits - 64);
        if (value < bound || value > prime - bound)
            throw new SecretChatProtocolException(
                "Diffie-Hellman public value is outside the recommended 2^1984 .. p-2^1984 range.");
    }

    /// <summary>Computes the shared key as exactly 256 big-endian bytes and its 64-bit fingerprint.</summary>
    public static (byte[] Key, long Fingerprint) ComputeSharedKey(BigInteger remotePublic, BigInteger privateValue, BigInteger prime)
    {
        var shared = BigInteger.ModPow(remotePublic, privateValue, prime);
        byte[] key = shared.ToByteArray(isUnsigned: true, isBigEndian: true);
        if (key.Length > KeyBytes)
            throw new SecretChatProtocolException("Diffie-Hellman shared key is larger than 2048 bits.");
        if (key.Length < KeyBytes)
        {
            byte[] padded = new byte[KeyBytes];
            key.CopyTo(padded, KeyBytes - key.Length);
            CryptographicOperations.ZeroMemory(key);
            key = padded;
        }
        Span<byte> sha1 = stackalloc byte[20];
        SHA1.HashData(key, sha1);
        long fingerprint = System.Buffers.Binary.BinaryPrimitives.ReadInt64LittleEndian(sha1[12..]);
        return (key, fingerprint);
    }

    /// <summary>Computes <c>pow(g, value) mod p</c> as 256 big-endian bytes.</summary>
    public static byte[] ComputePublicValue(BigInteger g, BigInteger value, BigInteger prime)
    {
        byte[] raw = BigInteger.ModPow(g, value, prime).ToByteArray(isUnsigned: true, isBigEndian: true);
        if (raw.Length > KeyBytes)
            throw new SecretChatProtocolException("Diffie-Hellman public value is larger than 2048 bits.");
        if (raw.Length == KeyBytes)
            return raw;
        byte[] padded = new byte[KeyBytes];
        raw.CopyTo(padded, KeyBytes - raw.Length);
        return padded;
    }

    internal static BigInteger CreatePrivateValue()
    {
        byte[] bytes = new byte[PrivateBits / 8];
        while (true)
        {
            RandomNumberGenerator.Fill(bytes);
            bytes[0] |= 0x80;
            bytes[^1] &= 0xFE;
            var value = new BigInteger(bytes, isUnsigned: true, isBigEndian: true);
            if (value > BigInteger.One)
                return value;
        }
    }

    private static void CheckPrime(BigInteger prime, int g)
    {
        if (prime.GetBitLength() != PrimeBits)
            throw new ArgumentException("Diffie-Hellman prime is not 2048 bits.", nameof(prime));
        if (prime.IsEven)
            throw new ArgumentException("Diffie-Hellman prime is even.", nameof(prime));

        BigInteger mod5 = prime % 5;
        BigInteger mod7 = prime % 7;
        BigInteger mod24 = prime % 24;
        bool modOk = g switch
        {
            2 => prime % 8 == 7,
            3 => prime % 3 == 2,
            4 => true,
            5 => mod5 == 1 || mod5 == 4,
            6 => mod24 == 19 || mod24 == 23,
            7 => mod7 == 3 || mod7 == 5 || mod7 == 6,
            _ => false,
        };
        if (!modOk)
            throw new ArgumentException("Diffie-Hellman prime does not satisfy the p mod 4g condition.", nameof(prime));

        var half = (prime - 1) / 2;
        if (!IsProbablePrime(prime) || !IsProbablePrime(half))
            throw new ArgumentException("Diffie-Hellman prime is not a safe prime.", nameof(prime));
        if (BigInteger.ModPow(g, half, prime) != BigInteger.One)
            throw new ArgumentException("Diffie-Hellman generator is not a quadratic residue.", nameof(g));
    }

    private static bool IsProbablePrime(BigInteger value)
    {
        if (value < 2)
            return false;
        ReadOnlySpan<int> smallPrimes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47];
        foreach (int prime in smallPrimes)
        {
            if (value == prime)
                return true;
            if (value % prime == 0)
                return false;
        }

        BigInteger d = value - 1;
        int shifts = 0;
        while (d.IsEven)
        {
            d >>= 1;
            ++shifts;
        }

        Span<byte> random = stackalloc byte[PrimeBits / 8];
        for (int round = 0; round < MillerRabinRounds; ++round)
        {
            BigInteger a;
            do
            {
                RandomNumberGenerator.Fill(random);
                a = new BigInteger(random, isUnsigned: true, isBigEndian: true) % (value - 3) + 2;
            }
            while (a < 2);

            BigInteger x = BigInteger.ModPow(a, d, value);
            if (x == BigInteger.One || x == value - 1)
                continue;
            bool witness = true;
            for (int index = 1; index < shifts; ++index)
            {
                x = BigInteger.ModPow(x, 2, value);
                if (x == value - 1)
                {
                    witness = false;
                    break;
                }
            }
            if (witness)
                return false;
        }
        CryptographicOperations.ZeroMemory(random);
        return true;
    }
}

/// <summary>
/// One Diffie-Hellman exchange: the initial chat key agreement or one perfect-forward-secrecy re-key.
/// The instance owns a private exponent and never exposes it.
/// </summary>
public sealed class SecretChatKeyExchange : IDisposable
{
    private readonly BigInteger _prime;
    private readonly BigInteger _generator;
    private BigInteger _privateValue;
    private bool _completed;
    private bool _disposed;

    private SecretChatKeyExchange(int g, byte[] p)
    {
        SecretChatDh.Validate(g, p);
        _prime = new BigInteger(p, isUnsigned: true, isBigEndian: true);
        _generator = g;
        _privateValue = SecretChatDh.CreatePrivateValue();
        PublicValue = CreatePublicValue(_privateValue);
    }

    /// <summary>Starts the side that sends its public value first (chat creator or re-key initiator).</summary>
    public static SecretChatKeyExchange CreateInitiator(SecretChatDhParameters parameters)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        return new SecretChatKeyExchange(parameters.G, parameters.P);
    }

    /// <summary>Starts the side that answers with its public value (chat acceptor or re-key responder).</summary>
    public static SecretChatKeyExchange CreateResponder(SecretChatDhParameters parameters)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        return new SecretChatKeyExchange(parameters.G, parameters.P);
    }

    private SecretChatKeyExchange(int g, byte[] p, BigInteger privateValue)
    {
        SecretChatDh.Validate(g, p);
        _prime = new BigInteger(p, isUnsigned: true, isBigEndian: true);
        _generator = g;
        _privateValue = privateValue;
        PublicValue = CreatePublicValue(privateValue);
    }

    /// <summary>Restores an exchange from a persisted private exponent.</summary>
    internal static SecretChatKeyExchange Restore(SecretChatDhParameters parameters, ReadOnlySpan<byte> privateValue)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        if (privateValue.Length != 256)
            throw new InvalidDataException("Stored Diffie-Hellman private exponent must be 256 bytes.");
        var value = new BigInteger(privateValue, isUnsigned: true, isBigEndian: true);
        if (value <= BigInteger.One)
            throw new InvalidDataException("Stored Diffie-Hellman private exponent is invalid.");
        return new SecretChatKeyExchange(parameters.G, parameters.P, value);
    }

    /// <summary>Exports the private exponent for wrapped persistence.</summary>
    internal byte[] ExportPrivate()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        byte[] raw = _privateValue.ToByteArray(isUnsigned: true, isBigEndian: true);
        if (raw.Length > 256)
            throw new SecretChatProtocolException("Diffie-Hellman private exponent is larger than 2048 bits.");
        byte[] padded = new byte[256];
        raw.CopyTo(padded, 256 - raw.Length);
        CryptographicOperations.ZeroMemory(raw);
        return padded;
    }

    /// <summary>This side's <c>pow(g, private) mod p</c>, exactly 256 big-endian bytes.</summary>
    public byte[] PublicValue { get; private set; }

    /// <summary>The completed 256-byte shared key, or <see langword="null"/> before completion.</summary>
    public byte[]? SharedKey { get; private set; }

    /// <summary>The 64-bit fingerprint (last 8 bytes of SHA-1) after completion.</summary>
    public long Fingerprint { get; private set; }

    /// <summary>Completes the exchange with the peer's public value.</summary>
    public byte[] Complete(ReadOnlySpan<byte> remotePublic)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_completed)
            throw new InvalidOperationException("The Diffie-Hellman exchange is already complete.");
        if (remotePublic.Length != 256)
            throw new SecretChatProtocolException("Diffie-Hellman public value must be 256 bytes.");
        var value = new BigInteger(remotePublic, isUnsigned: true, isBigEndian: true);
        SecretChatDh.ValidatePublicValue(value, _prime);
        var (key, fingerprint) = SecretChatDh.ComputeSharedKey(value, _privateValue, _prime);
        SharedKey = key;
        Fingerprint = fingerprint;
        _completed = true;
        return (byte[])key.Clone();
    }

    /// <summary>Confirms that a fingerprint received from the peer matches the computed key.</summary>
    public void VerifyFingerprint(long expected)
    {
        if (!_completed)
            throw new InvalidOperationException("The Diffie-Hellman exchange is not complete.");
        if (expected != Fingerprint)
            throw new SecretChatProtocolException(
                $"Secret chat key fingerprint mismatch: expected 0x{expected:X16}, computed 0x{Fingerprint:X16}.");
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (_disposed)
            return;
        _disposed = true;
        _privateValue = BigInteger.Zero;
        if (SharedKey is not null)
            CryptographicOperations.ZeroMemory(SharedKey);
        PublicValue = [];
    }

    private byte[] CreatePublicValue(BigInteger privateValue)
    {
        for (int attempt = 0; attempt < 64; ++attempt)
        {
            byte[] candidate = SecretChatDh.ComputePublicValue(_generator, privateValue, _prime);
            var value = new BigInteger(candidate, isUnsigned: true, isBigEndian: true);
            var bound = BigInteger.One << (2048 - 64);
            if (value >= bound && value <= _prime - bound)
                return candidate;
            _privateValue = SecretChatDh.CreatePrivateValue();
            privateValue = _privateValue;
        }
        throw new SecretChatProtocolException("Could not generate a Diffie-Hellman public value in range.");
    }
}
