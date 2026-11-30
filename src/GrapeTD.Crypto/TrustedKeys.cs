using System.Buffers.Binary;
using System.Security.Cryptography;
using GrapeTD.Tl;

namespace GrapeTD.Crypto;

/// <summary>Production RSA public keys accepted for MTProto authorization.</summary>
internal static class TrustedKeys
{
    // Current main production key, from Telegram's official MTProto documentation and TDLib's
    // PublicRsaKeySharedMain. The fingerprint is checked while this type initializes.
    private const string ProductionModulus =
        "E8BB3305C0B52C6CF2AFDF7637313489E63E05268E5BADB601AF417786472E5F93B85438968E20E67" +
        "29A301C0AFC121BF7151F834436F7FDA680847A66BF64ACCEC78EE21C0B316F0EDAFE2F41908DA7BD" +
        "1F4A5107638EEB67040ACE472A14F90D9F7C2B7DEF99688BA3073ADB5750BB02964902A359FE745D8" +
        "170E36876D4FD8A5D41B2A76CBFF9A13267EB9580B2D06D10357448D20D9DA2191CB5D8C93982961C" +
        "DFDEDA629E37F1FB09A0722027696032FE61ED663DB7A37F6F263D370F69DB53A0DC0A1748BDAAFF6" +
        "209D5645485E6E001D1953255757E4B8E42813347B11DA6AB500FD0ACE7E6DFA3736199CCAF9397ED" +
        "0745A427DCFA6CD67BCB1ACFF3";

    private static readonly RsaKey s_production = CreateProductionKey();

    internal static RsaKey ProductionKey => s_production;

    /// <summary>Selects the first server-offered fingerprint that matches a trusted key.</summary>
    internal static RsaKey? Select(ReadOnlySpan<long> fingerprints)
    {
        foreach (long fingerprint in fingerprints)
        {
            if (fingerprint == s_production.Fingerprint)
                return s_production;
        }
        return null;
    }

    internal static long ComputeFingerprint(ReadOnlySpan<byte> modulus, ReadOnlySpan<byte> exponent)
    {
        int size = TlWriter.SizeOfBytes(modulus.Length) + TlWriter.SizeOfBytes(exponent.Length);
        var serialized = new byte[size];
        var writer = new TlWriter(serialized);
        writer.WriteBytes(modulus);
        writer.WriteBytes(exponent);

        Span<byte> hash = stackalloc byte[20];
        SHA1.HashData(serialized, hash);
        return BinaryPrimitives.ReadInt64LittleEndian(hash[12..]);
    }

    private static RsaKey CreateProductionKey()
    {
        byte[] modulus = Convert.FromHexString(ProductionModulus);
        byte[] exponent = [0x01, 0x00, 0x01];
        if (modulus.Length != 256)
            throw new InvalidOperationException("The embedded production RSA modulus is not 2048 bits.");

        long fingerprint = ComputeFingerprint(modulus, exponent);
        long expected = BinaryPrimitives.ReadInt64LittleEndian(Convert.FromHexString("85FD64DE851D9DD0"));
        if (fingerprint != expected)
            throw new InvalidOperationException("The embedded production RSA key has an unexpected fingerprint.");

        return new RsaKey(new RSAParameters { Modulus = modulus, Exponent = exponent }, fingerprint);
    }

    internal readonly record struct RsaKey(RSAParameters PublicKey, long Fingerprint);
}

/// <summary>
/// One RSA public key accepted for a single MTProto authorization-key handshake. Keys for CDN data
/// centers come from <c>help.getCdnConfig</c>; the handshake still requires the server to offer the
/// fingerprint of this exact key.
/// </summary>
public sealed class RsaPublicKey
{
    private const int MaxPemLength = 16 * 1024;

    private RsaPublicKey(TrustedKeys.RsaKey key) => Key = key;

    internal TrustedKeys.RsaKey Key { get; }

    /// <summary>The 64 lower-order bits of SHA1 over the TL-serialized modulus and exponent.</summary>
    public long Fingerprint => Key.Fingerprint;

    /// <summary>
    /// Parses a PEM-encoded RSA public key. Only 2048-bit public keys with an odd exponent are
    /// accepted, matching the 256-byte MTProto RSA block.
    /// </summary>
    /// <exception cref="ArgumentException">The input is not a usable 2048-bit RSA public key.</exception>
    public static RsaPublicKey FromPem(string pem)
    {
        ArgumentNullException.ThrowIfNull(pem);
        if (pem.Length is 0 or > MaxPemLength || !pem.Contains("PUBLIC KEY", StringComparison.Ordinal) ||
            pem.Contains("PRIVATE KEY", StringComparison.Ordinal))
            throw new ArgumentException("A PEM-encoded RSA public key is required.", nameof(pem));

        RSAParameters parameters;
        using (var rsa = RSA.Create())
        {
            try
            {
                rsa.ImportFromPem(pem);
            }
            catch (Exception error) when (error is ArgumentException or CryptographicException)
            {
                throw new ArgumentException("The PEM input is not a valid RSA public key.", nameof(pem), error);
            }
            parameters = rsa.ExportParameters(includePrivateParameters: false);
        }

        byte[]? modulus = parameters.Modulus;
        byte[]? exponent = parameters.Exponent;
        if (modulus is not { Length: 256 } || (modulus[0] & 0x80) == 0 || exponent is not { Length: > 0 and <= 8 } ||
            (exponent[^1] & 1) == 0 || (exponent.Length == 1 && exponent[0] < 3))
            throw new ArgumentException("The RSA public key is not a 2048-bit key with an odd exponent.", nameof(pem));

        return new RsaPublicKey(new TrustedKeys.RsaKey(parameters, TrustedKeys.ComputeFingerprint(modulus, exponent)));
    }
}
