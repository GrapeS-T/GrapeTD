using System.Numerics;
using System.Security.Cryptography;

namespace GrapeTD.Crypto;

/// <summary>MTProto RSA_PAD encoding and raw RSA encryption.</summary>
internal static class RsaPad
{
    private const int BlockSize = 256;
    private const int MaxDataLength = 144;
    private const int PaddedDataLength = 192;
    private const int HashLength = 32;

    /// <summary>Encodes and encrypts one MTProto RSA block with the supplied public key.</summary>
    internal static byte[] Encrypt(ReadOnlySpan<byte> data, RSAParameters publicKey)
    {
        if (data.Length > MaxDataLength)
            throw new ArgumentException("RSA_PAD data exceeds 144 bytes.", nameof(data));
        byte[] modulus = publicKey.Modulus
            ?? throw new ArgumentException("RSA public key has no modulus.", nameof(publicKey));
        byte[] exponent = publicKey.Exponent
            ?? throw new ArgumentException("RSA public key has no exponent.", nameof(publicKey));
        if (modulus.Length != BlockSize)
            throw new ArgumentException("RSA public key must be 2048 bits.", nameof(publicKey));

        var n = DhMath.Parse(modulus);
        var e = DhMath.Parse(exponent);
        if (n <= BigInteger.One || e <= BigInteger.Zero)
            throw new ArgumentException("RSA public key parameters are invalid.", nameof(publicKey));

        using var aes = Aes.Create();
        Span<byte> zeroIv = stackalloc byte[32];
        zeroIv.Clear();
        Span<byte> padded = stackalloc byte[PaddedDataLength];
        Span<byte> block = stackalloc byte[PaddedDataLength + HashLength];
        Span<byte> hashInput = stackalloc byte[HashLength + PaddedDataLength];
        Span<byte> hash = stackalloc byte[HashLength];
        Span<byte> encryptedHash = stackalloc byte[HashLength];
        try
        {
            for (int attempt = 0; attempt < 8; ++attempt)
            {
                byte[] tempKey = RandomNumberGenerator.GetBytes(32);
                try
                {
                    data.CopyTo(padded);
                    RandomNumberGenerator.Fill(padded[data.Length..]);

                    tempKey.CopyTo(hashInput);
                    padded.CopyTo(hashInput[HashLength..]);
                    SHA256.HashData(hashInput, hash);

                    for (int i = 0; i < padded.Length; ++i)
                        block[i] = padded[padded.Length - 1 - i];
                    hash.CopyTo(block[PaddedDataLength..]);

                    var result = new byte[BlockSize];
                    try
                    {
                        aes.Key = tempKey;
                        AesIge.Encrypt(aes, block, result.AsSpan(32), zeroIv);
                        SHA256.HashData(result.AsSpan(32), encryptedHash);
                        for (int i = 0; i < 32; ++i)
                            result[i] = (byte)(tempKey[i] ^ encryptedHash[i]);

                        var value = DhMath.Parse(result);
                        if (value >= n)
                        {
                            CryptographicOperations.ZeroMemory(result);
                            continue;
                        }

                        byte[] encrypted = DhMath.ToFixed(BigInteger.ModPow(value, e, n), BlockSize);
                        CryptographicOperations.ZeroMemory(result);
                        return encrypted;
                    }
                    catch
                    {
                        CryptographicOperations.ZeroMemory(result);
                        throw;
                    }
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(tempKey);
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(padded);
            CryptographicOperations.ZeroMemory(block);
            CryptographicOperations.ZeroMemory(hashInput);
            CryptographicOperations.ZeroMemory(hash);
            CryptographicOperations.ZeroMemory(encryptedHash);
        }

        throw new CryptographicException("Could not encode the MTProto RSA block.");
    }
}
