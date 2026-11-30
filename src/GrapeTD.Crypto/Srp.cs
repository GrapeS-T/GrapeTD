using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace GrapeTD.Crypto;

/// <summary>
/// Client side of the Telegram SRP-6a cloud-password proof
/// (<c>passwordKdfAlgoSHA256SHA256PBKDF2HMACSHA512iter100000SHA256ModPow</c>).
/// </summary>
/// <remarks>
/// The password is converted to UTF-8 in a temporary buffer which is zeroed before the method
/// returns; it is never stored, logged or sent. The produced <see cref="SrpProof"/> carries the
/// public values <c>A</c> and <c>M1</c> only.
/// </remarks>
public static class Srp
{
    /// <summary>Largest accepted password, in UTF-8 bytes; a local resource bound, not a protocol limit.</summary>
    public const int MaxPasswordBytes = 4096;

    private const int HashBytes = 32;
    private const int DerivedKeyBytes = 64;
    private const int KdfIterations = 100_000;
    private const int ExponentBytes = SrpParameters.PrimeBytes;
    private const int ExponentAttempts = 64;
    private const int SafePublicBits = 2048 - 64;

    /// <summary>
    /// Computes a fresh proof for one SRP challenge. The client exponent comes from the system
    /// cryptographic RNG; <c>A</c> and <c>srp_B</c>-derived values are checked against the
    /// Telegram safe interval before the proof is returned.
    /// </summary>
    /// <param name="password">Cloud password as entered by the user; UTF-8 encoded internally.</param>
    /// <param name="parameters">Validated server challenge.</param>
    /// <exception cref="ArgumentNullException"><paramref name="parameters"/> is null.</exception>
    /// <exception cref="ArgumentException">The password exceeds <see cref="MaxPasswordBytes"/>.</exception>
    /// <exception cref="InvalidDataException"><c>srp_B</c> is inconsistent with a safe shared secret.</exception>
    /// <exception cref="CryptographicException">No safe client public value could be generated.</exception>
    public static SrpProof ComputeProof(ReadOnlySpan<char> password, SrpParameters parameters)
    {
        ArgumentNullException.ThrowIfNull(parameters);

        byte[] passwordBytes = EncodePassword(password);
        byte[]? passwordHash = null;
        try
        {
            passwordHash = ComputePasswordHash(passwordBytes, parameters);
            var p = DhMath.Parse(parameters.Prime.Span);
            var g = new BigInteger(parameters.G);

            for (int attempt = 0; attempt < ExponentAttempts; ++attempt)
            {
                byte[] candidate = RandomNumberGenerator.GetBytes(ExponentBytes);
                try
                {
                    var exponent = DhMath.Parse(candidate);
                    if (exponent <= BigInteger.One || exponent >= p - BigInteger.One)
                        continue;

                    var publicValue = BigInteger.ModPow(g, exponent, p);
                    if (!IsSafePublic(publicValue, p))
                        continue;

                    byte[] a = DhMath.ToFixed(publicValue, SrpParameters.PrimeBytes);
                    var u = ComputeU(a, parameters.B.Span);
                    if (u.IsZero)
                        continue;

                    return Finish(parameters, passwordHash, exponent, a, u);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(candidate);
                }
            }

            throw new CryptographicException("Unable to generate a safe SRP client public value.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
            Clear(passwordHash);
        }
    }

    /// <summary>
    /// Deterministic proof with an explicit client exponent, used by vectors with published
    /// fixed-exponent outputs. Production callers must use <see cref="ComputeProof(ReadOnlySpan{char}, SrpParameters)"/>,
    /// which generates an exponent and enforces the safe-interval rule for <c>A</c>.
    /// </summary>
    internal static SrpProof ComputeProofWithExponent(
        ReadOnlySpan<char> password,
        SrpParameters parameters,
        ReadOnlySpan<byte> clientExponent)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        if (clientExponent.Length is 0 or > ExponentBytes)
            throw new ArgumentException("SRP client exponent has an invalid size.", nameof(clientExponent));

        var p = DhMath.Parse(parameters.Prime.Span);
        var exponent = DhMath.Parse(clientExponent);
        if (exponent <= BigInteger.Zero || exponent >= p)
            throw new ArgumentException("SRP client exponent is out of range.", nameof(clientExponent));

        byte[] passwordBytes = EncodePassword(password);
        byte[]? passwordHash = null;
        try
        {
            passwordHash = ComputePasswordHash(passwordBytes, parameters);
            var publicValue = BigInteger.ModPow(new BigInteger(parameters.G), exponent, p);
            byte[] a = DhMath.ToFixed(publicValue, SrpParameters.PrimeBytes);
            var u = ComputeU(a, parameters.B.Span);
            if (u.IsZero)
                throw new CryptographicException("SRP multiplier u is zero.");

            return Finish(parameters, passwordHash, exponent, a, u);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
            Clear(passwordHash);
        }
    }

    private static SrpProof Finish(
        SrpParameters parameters,
        byte[] passwordHash,
        BigInteger exponent,
        byte[] a,
        BigInteger u)
    {
        var p = DhMath.Parse(parameters.Prime.Span);
        var g = new BigInteger(parameters.G);
        var x = DhMath.Parse(passwordHash);

        var verifier = BigInteger.ModPow(g, x, p);
        var k = ComputeMultiplier(parameters);
        var serverB = DhMath.Parse(parameters.B.Span);
        var t = serverB - k * verifier % p;
        if (t.Sign < 0)
            t += p;
        if (!IsSafePublic(t, p))
            throw new InvalidDataException("srp_B does not produce a safe shared secret.");

        var sharedSecret = BigInteger.ModPow(t, exponent + u * x, p);
        byte[] sharedSecretBytes = DhMath.ToFixed(sharedSecret, SrpParameters.PrimeBytes);
        Span<byte> sessionKey = stackalloc byte[HashBytes];
        try
        {
            SHA256.HashData(sharedSecretBytes, sessionKey);
            byte[] m1 = ComputeClientProof(parameters, a, sessionKey);
            return new SrpProof(parameters.SrpId, a, m1);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sharedSecretBytes);
            CryptographicOperations.ZeroMemory(sessionKey);
        }
    }

    /// <summary>
    /// <c>x = SHA256(salt2 | PBKDF2(SHA256(salt2 | SHA256(salt1 | password | salt1) | salt2), salt1) | salt2)</c>.
    /// </summary>
    private static byte[] ComputePasswordHash(ReadOnlySpan<byte> password, SrpParameters parameters) =>
        ComputePasswordHash(password, parameters.Salt1.Span, parameters.Salt2.Span);

    /// <summary>
    /// Derives the SRP password hash <c>x</c> for explicit salts. Exposed to the vector tests so
    /// the KDF can be checked against a published verifier independently of the proof path.
    /// The caller owns the returned buffer and should clear it.
    /// </summary>
    internal static byte[] ComputePasswordHash(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt1, ReadOnlySpan<byte> salt2)
    {
        if (salt1.Length > SrpParameters.MaxSaltBytes)
            throw new ArgumentException($"SRP salt1 must not exceed {SrpParameters.MaxSaltBytes} bytes.", nameof(salt1));
        if (salt2.Length > SrpParameters.MaxSaltBytes)
            throw new ArgumentException($"SRP salt2 must not exceed {SrpParameters.MaxSaltBytes} bytes.", nameof(salt2));

        byte[] h1 = SaltedHash(password, salt1);
        byte[]? h2 = null;
        byte[]? derived = null;
        try
        {
            h2 = SaltedHash(h1, salt2);
            derived = Rfc2898DeriveBytes.Pbkdf2(
                h2,
                salt1,
                KdfIterations,
                HashAlgorithmName.SHA512,
                DerivedKeyBytes);
            return SaltedHash(derived, salt2);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(h1);
            Clear(h2);
            Clear(derived);
        }
    }

    private static byte[] SaltedHash(ReadOnlySpan<byte> data, ReadOnlySpan<byte> salt)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(salt);
        hash.AppendData(data);
        hash.AppendData(salt);
        return hash.GetHashAndReset();
    }

    /// <summary><c>k = SHA256(p | g)</c>, with both values zero-padded to 256 bytes.</summary>
    private static BigInteger ComputeMultiplier(SrpParameters parameters)
    {
        Span<byte> generator = stackalloc byte[SrpParameters.PrimeBytes];
        WritePaddedGenerator(parameters.G, generator);
        Span<byte> hash = stackalloc byte[HashBytes];
        using (var incremental = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
        {
            incremental.AppendData(parameters.Prime.Span);
            incremental.AppendData(generator);
            incremental.GetHashAndReset(hash);
        }

        return DhMath.Parse(hash);
    }

    /// <summary><c>u = SHA256(A | srp_B)</c>, with both values zero-padded to 256 bytes.</summary>
    private static BigInteger ComputeU(ReadOnlySpan<byte> a, ReadOnlySpan<byte> serverB)
    {
        Span<byte> hash = stackalloc byte[HashBytes];
        using (var incremental = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
        {
            incremental.AppendData(a);
            incremental.AppendData(serverB);
            incremental.GetHashAndReset(hash);
        }

        return DhMath.Parse(hash);
    }

    /// <summary><c>M1 = SHA256(SHA256(p) xor SHA256(g) | SHA256(salt1) | SHA256(salt2) | A | B | K)</c>.</summary>
    private static byte[] ComputeClientProof(
        SrpParameters parameters,
        ReadOnlySpan<byte> a,
        ReadOnlySpan<byte> sessionKey)
    {
        Span<byte> primeHash = stackalloc byte[HashBytes];
        Span<byte> generatorHash = stackalloc byte[HashBytes];
        Span<byte> generator = stackalloc byte[SrpParameters.PrimeBytes];
        Span<byte> salt1Hash = stackalloc byte[HashBytes];
        Span<byte> salt2Hash = stackalloc byte[HashBytes];
        Span<byte> mixed = stackalloc byte[HashBytes];

        SHA256.HashData(parameters.Prime.Span, primeHash);
        WritePaddedGenerator(parameters.G, generator);
        SHA256.HashData(generator, generatorHash);
        for (int i = 0; i < HashBytes; ++i)
            mixed[i] = (byte)(primeHash[i] ^ generatorHash[i]);
        SHA256.HashData(parameters.Salt1.Span, salt1Hash);
        SHA256.HashData(parameters.Salt2.Span, salt2Hash);

        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(mixed);
        hash.AppendData(salt1Hash);
        hash.AppendData(salt2Hash);
        hash.AppendData(a);
        hash.AppendData(parameters.B.Span);
        hash.AppendData(sessionKey);
        return hash.GetHashAndReset();
    }

    /// <summary>Telegram safe interval: <c>2^1984 &lt; value &lt; p - 2^1984</c>.</summary>
    private static bool IsSafePublic(BigInteger value, BigInteger p)
    {
        var bound = BigInteger.One << SafePublicBits;
        return value > bound && p - value > bound;
    }

    private static void WritePaddedGenerator(int g, Span<byte> destination)
    {
        destination.Clear();
        destination[^1] = (byte)g;
    }

    private static byte[] EncodePassword(ReadOnlySpan<char> password)
    {
        int length = Encoding.UTF8.GetByteCount(password);
        if (length > MaxPasswordBytes)
            throw new ArgumentException(
                $"SRP password must not exceed {MaxPasswordBytes} UTF-8 bytes.", nameof(password));

        byte[] bytes = new byte[length];
        Encoding.UTF8.GetBytes(password, bytes);
        return bytes;
    }

    private static void Clear(byte[]? buffer)
    {
        if (buffer is not null)
            CryptographicOperations.ZeroMemory(buffer);
    }
}
