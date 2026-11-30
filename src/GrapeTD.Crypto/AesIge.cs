using System.Security.Cryptography;

namespace GrapeTD.Crypto;

/// <summary>
/// AES-256 in infinite garble extension mode over complete 16-byte blocks.
/// The caller owns the <see cref="Aes"/> instance and its key; this type only performs the
/// block chaining. Output may be the same buffer as input (in-place operation).
/// </summary>
public static class AesIge
{
    /// <summary>Encrypts complete blocks from <paramref name="plaintext"/> into <paramref name="ciphertext"/>.</summary>
    /// <param name="aes">An AES instance with a 256-bit key.</param>
    /// <param name="plaintext">A non-empty whole number of 16-byte blocks.</param>
    /// <param name="ciphertext">At least as long as <paramref name="plaintext"/>; may be the same buffer.</param>
    /// <param name="iv">Two 16-byte chaining values, the first used for ciphertext and the second for plaintext.</param>
    public static void Encrypt(Aes aes, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, ReadOnlySpan<byte> iv)
    {
        Validate(aes, plaintext.Length, ciphertext.Length, iv);

        Span<byte> previousCipher = stackalloc byte[16];
        Span<byte> previousPlain = stackalloc byte[16];
        Span<byte> currentPlain = stackalloc byte[16];
        Span<byte> block = stackalloc byte[16];
        iv[..16].CopyTo(previousCipher);
        iv[16..].CopyTo(previousPlain);
        try
        {
            for (int offset = 0; offset < plaintext.Length; offset += 16)
            {
                var source = plaintext.Slice(offset, 16);
                source.CopyTo(currentPlain);
                for (int i = 0; i < 16; ++i)
                    block[i] = (byte)(currentPlain[i] ^ previousCipher[i]);

                var output = ciphertext.Slice(offset, 16);
                aes.EncryptEcb(block, output, PaddingMode.None);
                for (int i = 0; i < 16; ++i)
                    output[i] ^= previousPlain[i];

                currentPlain.CopyTo(previousPlain);
                output.CopyTo(previousCipher);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(previousCipher);
            CryptographicOperations.ZeroMemory(previousPlain);
            CryptographicOperations.ZeroMemory(currentPlain);
            CryptographicOperations.ZeroMemory(block);
        }
    }

    /// <summary>Decrypts complete blocks from <paramref name="ciphertext"/> into <paramref name="plaintext"/>.</summary>
    /// <param name="aes">An AES instance with a 256-bit key.</param>
    /// <param name="ciphertext">A non-empty whole number of 16-byte blocks.</param>
    /// <param name="plaintext">At least as long as <paramref name="ciphertext"/>; may be the same buffer.</param>
    /// <param name="iv">Two 16-byte chaining values, the first used for ciphertext and the second for plaintext.</param>
    public static void Decrypt(Aes aes, ReadOnlySpan<byte> ciphertext, Span<byte> plaintext, ReadOnlySpan<byte> iv)
    {
        Validate(aes, ciphertext.Length, plaintext.Length, iv);

        Span<byte> previousCipher = stackalloc byte[16];
        Span<byte> previousPlain = stackalloc byte[16];
        Span<byte> currentCipher = stackalloc byte[16];
        Span<byte> block = stackalloc byte[16];
        iv[..16].CopyTo(previousCipher);
        iv[16..].CopyTo(previousPlain);
        try
        {
            for (int offset = 0; offset < ciphertext.Length; offset += 16)
            {
                var source = ciphertext.Slice(offset, 16);
                source.CopyTo(currentCipher);
                for (int i = 0; i < 16; ++i)
                    block[i] = (byte)(currentCipher[i] ^ previousPlain[i]);

                var output = plaintext.Slice(offset, 16);
                aes.DecryptEcb(block, output, PaddingMode.None);
                for (int i = 0; i < 16; ++i)
                    output[i] ^= previousCipher[i];

                currentCipher.CopyTo(previousCipher);
                output.CopyTo(previousPlain);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(previousCipher);
            CryptographicOperations.ZeroMemory(previousPlain);
            CryptographicOperations.ZeroMemory(currentCipher);
            CryptographicOperations.ZeroMemory(block);
        }
    }

    private static void Validate(Aes aes, int inputLength, int outputLength, ReadOnlySpan<byte> iv)
    {
        ArgumentNullException.ThrowIfNull(aes);
        if (aes.BlockSize != 128)
            throw new ArgumentException("AES-IGE requires a 128-bit block size.", nameof(aes));
        if (aes.Key.Length != 32)
            throw new ArgumentException("AES-IGE requires a 256-bit key.", nameof(aes));
        if (iv.Length != 32)
            throw new ArgumentException("AES-IGE requires a 32-byte initialization vector.", nameof(iv));
        if (inputLength == 0 || (inputLength & 15) != 0)
            throw new ArgumentException("AES-IGE input must be a non-empty whole number of 16-byte blocks.");
        if (outputLength < inputLength)
            throw new ArgumentException("AES-IGE output is shorter than its input.");
    }
}
