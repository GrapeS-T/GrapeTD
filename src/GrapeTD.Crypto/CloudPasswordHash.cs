using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace GrapeTD.Crypto;

/// <summary>The new salt and verifier for a Telegram cloud password change.</summary>
/// <remarks>
/// Telegram derives the stored verifier from the password and the <c>new_algo</c> of
/// <c>account.password</c>. The caller sends <see cref="Salt1"/> back as
/// <c>new_algo.salt1</c>, keeps the original <c>new_algo.salt2</c> and sends
/// <see cref="Hash"/> as <c>new_password_hash</c>.
/// </remarks>
public sealed class CloudPasswordVerifier
{
    /// <summary>Random bytes appended to the server-provided <c>new_algo.salt1</c>.</summary>
    public const int AddedSaltBytes = 32;

    /// <summary>Size of the verifier <c>v = g^x mod p</c>, in bytes.</summary>
    public const int VerifierBytes = SrpParameters.PrimeBytes;

    private readonly byte[] _salt1;
    private readonly byte[] _hash;

    internal CloudPasswordVerifier(byte[] salt1, byte[] hash)
    {
        _salt1 = salt1;
        _hash = hash;
    }

    /// <summary>Extended first salt: <c>new_algo.salt1</c> followed by <see cref="AddedSaltBytes"/> random bytes.</summary>
    public ReadOnlyMemory<byte> Salt1 => _salt1;

    /// <summary>Verifier <c>v = g^x mod p</c>, 256 bytes big-endian.</summary>
    public ReadOnlyMemory<byte> Hash => _hash;
}

/// <summary>Derives the verifier for a new Telegram cloud password.</summary>
/// <remarks>
/// The password is UTF-8 encoded in a temporary buffer which is zeroed before the method
/// returns; it is never stored or logged. The KDF is the same
/// <c>passwordKdfAlgoSHA256SHA256PBKDF2HMACSHA512iter100000SHA256ModPow</c> used for the SRP proof.
/// </remarks>
public static class CloudPasswordHash
{
    /// <summary>
    /// Computes the salt and verifier for a new password with fresh random salt bytes.
    /// </summary>
    /// <param name="password">New cloud password; UTF-8 encoded internally.</param>
    /// <param name="g">SRP generator from <c>new_algo.g</c>, 2..7.</param>
    /// <param name="prime">2048-bit safe prime from <c>new_algo.p</c>, exactly 256 bytes.</param>
    /// <param name="salt1Prefix">Server <c>new_algo.salt1</c>, at most 224 bytes.</param>
    /// <param name="salt2">Server <c>new_algo.salt2</c>, at most 256 bytes.</param>
    /// <exception cref="ArgumentException">A parameter is outside the supported bounds or the password is too long.</exception>
    /// <exception cref="InvalidDataException">The generator does not match the prime.</exception>
    public static CloudPasswordVerifier Create(ReadOnlySpan<char> password, int g, ReadOnlySpan<byte> prime,
        ReadOnlySpan<byte> salt1Prefix, ReadOnlySpan<byte> salt2)
    {
        byte[] added = RandomNumberGenerator.GetBytes(CloudPasswordVerifier.AddedSaltBytes);
        try
        {
            return Create(password, g, prime, salt1Prefix, salt2, added);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(added);
        }
    }

    /// <summary>
    /// Deterministic verifier derivation with explicit appended salt bytes, used by vectors with
    /// published fixed verifier outputs. Production callers must use
    /// <see cref="Create(ReadOnlySpan{char}, int, ReadOnlySpan{byte}, ReadOnlySpan{byte}, ReadOnlySpan{byte})"/>.
    /// </summary>
    internal static CloudPasswordVerifier Create(ReadOnlySpan<char> password, int g, ReadOnlySpan<byte> prime,
        ReadOnlySpan<byte> salt1Prefix, ReadOnlySpan<byte> salt2, ReadOnlySpan<byte> addedSalt)
    {
        if (addedSalt.Length != CloudPasswordVerifier.AddedSaltBytes)
            throw new ArgumentException(
                $"The appended salt must be exactly {CloudPasswordVerifier.AddedSaltBytes} bytes.", nameof(addedSalt));
        if (prime.Length != SrpParameters.PrimeBytes)
            throw new ArgumentException($"The SRP prime must be exactly {SrpParameters.PrimeBytes} bytes.", nameof(prime));
        if (salt1Prefix.Length > SrpParameters.MaxSaltBytes - CloudPasswordVerifier.AddedSaltBytes)
            throw new ArgumentException(
                $"new_algo.salt1 must not exceed {SrpParameters.MaxSaltBytes - CloudPasswordVerifier.AddedSaltBytes} bytes.",
                nameof(salt1Prefix));
        if (salt2.Length > SrpParameters.MaxSaltBytes)
            throw new ArgumentException($"new_algo.salt2 must not exceed {SrpParameters.MaxSaltBytes} bytes.", nameof(salt2));

        DhMath.ValidateConfig(g, prime);

        byte[] salt1 = new byte[salt1Prefix.Length + CloudPasswordVerifier.AddedSaltBytes];
        salt1Prefix.CopyTo(salt1);
        addedSalt.CopyTo(salt1.AsSpan(salt1Prefix.Length));

        byte[] passwordBytes = EncodePassword(password);
        byte[]? passwordHash = null;
        try
        {
            passwordHash = Srp.ComputePasswordHash(passwordBytes, salt1, salt2);
            var p = DhMath.Parse(prime);
            var verifier = BigInteger.ModPow(new BigInteger(g),
                new BigInteger(passwordHash, isUnsigned: true, isBigEndian: true), p);
            return new CloudPasswordVerifier(salt1, DhMath.ToFixed(verifier, CloudPasswordVerifier.VerifierBytes));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
            if (passwordHash is not null)
                CryptographicOperations.ZeroMemory(passwordHash);
        }
    }

    private static byte[] EncodePassword(ReadOnlySpan<char> password)
    {
        int length = Encoding.UTF8.GetByteCount(password);
        if (length > Srp.MaxPasswordBytes)
            throw new ArgumentException(
                $"Cloud password must not exceed {Srp.MaxPasswordBytes} UTF-8 bytes.", nameof(password));

        byte[] bytes = new byte[length];
        Encoding.UTF8.GetBytes(password, bytes);
        return bytes;
    }
}
