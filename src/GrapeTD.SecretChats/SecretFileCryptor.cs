using System.Buffers.Binary;
using System.Security.Cryptography;
using GrapeTD.Crypto;

namespace GrapeTD.SecretChats;

/// <summary>One-time AES key and IV used for an encrypted secret chat file.</summary>
public sealed record SecretFileKey(byte[] Key, byte[] Iv)
{
    /// <summary>Generates a fresh random key and IV.</summary>
    public static SecretFileKey Create()
    {
        byte[] key = new byte[32];
        byte[] iv = new byte[32];
        RandomNumberGenerator.Fill(key);
        RandomNumberGenerator.Fill(iv);
        return new SecretFileKey(key, iv);
    }

    /// <summary>32-bit fingerprint: the first two little-endian words of MD5(key || iv) XORed together.</summary>
    public int Fingerprint => SecretFileCryptor.ComputeFingerprint(Key, Iv);
}

/// <summary>
/// AES-256-IGE file encryption for secret chat media, including continuation across upload/download parts.
/// IGE is not seekable; a reader must decrypt from the start of the file and trim the final padding.
/// </summary>
public static class SecretFileCryptor
{
    /// <summary>Computes the file key fingerprint defined by the end-to-end specification.</summary>
    public static int ComputeFingerprint(ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv)
    {
        ValidateKey(key, iv);
        Span<byte> input = stackalloc byte[64];
        key.CopyTo(input);
        iv.CopyTo(input[32..]);
        Span<byte> digest = stackalloc byte[16];
        MD5.HashData(input, digest);
        int fingerprint = BinaryPrimitives.ReadInt32LittleEndian(digest)
            ^ BinaryPrimitives.ReadInt32LittleEndian(digest[4..]);
        CryptographicOperations.ZeroMemory(input);
        CryptographicOperations.ZeroMemory(digest);
        return fingerprint;
    }

    /// <summary>Encrypts a complete file, padding a partial last block with random bytes.</summary>
    public static byte[] Encrypt(SecretFileKey fileKey, ReadOnlySpan<byte> plaintext)
    {
        ArgumentNullException.ThrowIfNull(fileKey);
        ValidateKey(fileKey.Key, fileKey.Iv);
        int fullLength = plaintext.Length & ~15;
        int tailLength = plaintext.Length - fullLength;
        byte[] ciphertext = new byte[fullLength + (tailLength == 0 ? 0 : 16)];
        using var encryptor = new SecretFileEncryptor(fileKey);
        if (fullLength != 0)
            encryptor.Transform(plaintext[..fullLength], ciphertext);
        if (tailLength != 0)
            encryptor.Finish(plaintext[fullLength..]).CopyTo(ciphertext, fullLength);
        return ciphertext;
    }

    /// <summary>Decrypts a complete file and trims it to <paramref name="plaintextSize"/> bytes.</summary>
    public static byte[] Decrypt(SecretFileKey fileKey, ReadOnlySpan<byte> ciphertext, int plaintextSize)
    {
        ArgumentNullException.ThrowIfNull(fileKey);
        ValidateKey(fileKey.Key, fileKey.Iv);
        if (ciphertext.Length == 0 || (ciphertext.Length & 15) != 0)
            throw new InvalidDataException("Encrypted file length must be a non-zero multiple of 16.");
        if (plaintextSize < 0 || plaintextSize > ciphertext.Length || ciphertext.Length - plaintextSize >= 16)
            throw new InvalidDataException("Encrypted file does not match the declared plaintext size.");
        byte[] plaintext = new byte[ciphertext.Length];
        using var decryptor = new SecretFileDecryptor(fileKey);
        decryptor.Transform(ciphertext, plaintext);
        Array.Resize(ref plaintext, plaintextSize);
        return plaintext;
    }

    /// <summary>Starts a streaming encryptor for sequential upload parts.</summary>
    public static SecretFileEncryptor CreateEncryptor(SecretFileKey fileKey) => new(fileKey);

    /// <summary>Starts a streaming decryptor for sequential download parts.</summary>
    public static SecretFileDecryptor CreateDecryptor(SecretFileKey fileKey) => new(fileKey);

    private static void ValidateKey(ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv)
    {
        if (key.Length != 32 || iv.Length != 32)
            throw new ArgumentException("Encrypted file key and IV must each be 32 bytes.");
    }
}

/// <summary>Sequential AES-IGE encryptor preserving chaining state across parts.</summary>
public sealed class SecretFileEncryptor : IDisposable
{
    private readonly Aes _aes;
    private readonly byte[] _iv = new byte[32];
    private readonly byte[] _previousCipher = new byte[16];
    private readonly byte[] _previousPlain = new byte[16];
    private bool _finished;

    internal SecretFileEncryptor(SecretFileKey fileKey)
    {
        ArgumentNullException.ThrowIfNull(fileKey);
        if (fileKey.Key.Length != 32 || fileKey.Iv.Length != 32)
            throw new ArgumentException("Encrypted file key and IV must each be 32 bytes.");
        fileKey.Iv.CopyTo(_iv, 0);
        _previousCipher = _iv[..16];
        _previousPlain = _iv[16..];
        _aes = Aes.Create();
        _aes.Key = fileKey.Key;
    }

    /// <summary>Encrypts whole 16-byte blocks, continuing the IGE chain.</summary>
    public void Transform(ReadOnlySpan<byte> plaintext, Span<byte> ciphertext)
    {
        ObjectDisposedException.ThrowIf(_finished, this);
        if (plaintext.Length == 0)
            return;
        if ((plaintext.Length & 15) != 0)
            throw new ArgumentException("Only whole 16-byte blocks can be transformed.", nameof(plaintext));
        if (ciphertext.Length < plaintext.Length)
            throw new ArgumentException("Output is too small.", nameof(ciphertext));
        Span<byte> iv = stackalloc byte[32];
        Span<byte> lastPlain = stackalloc byte[16];
        _previousCipher.CopyTo(iv);
        _previousPlain.CopyTo(iv[16..]);
        plaintext[^16..].CopyTo(lastPlain);
        AesIge.Encrypt(_aes, plaintext, ciphertext[..plaintext.Length], iv);
        lastPlain.CopyTo(_previousPlain);
        ciphertext.Slice(plaintext.Length - 16, 16).CopyTo(_previousCipher);
    }

    /// <summary>Pads and encrypts the final partial block, completing the file.</summary>
    public byte[] Finish(ReadOnlySpan<byte> tail)
    {
        ObjectDisposedException.ThrowIf(_finished, this);
        if (tail.Length >= 16)
            throw new ArgumentException("Finish accepts fewer than 16 bytes; use Transform for full blocks.", nameof(tail));
        byte[] last = new byte[16];
        tail.CopyTo(last);
        RandomNumberGenerator.Fill(last.AsSpan(tail.Length));
        byte[] output = new byte[16];
        Transform(last, output);
        _finished = true;
        return output;
    }

    /// <inheritdoc />
    public void Dispose()
    {
        _aes.Dispose();
        CryptographicOperations.ZeroMemory(_iv);
        CryptographicOperations.ZeroMemory(_previousCipher);
        CryptographicOperations.ZeroMemory(_previousPlain);
    }
}

/// <summary>Sequential AES-IGE decryptor preserving chaining state across parts.</summary>
public sealed class SecretFileDecryptor : IDisposable
{
    private readonly Aes _aes;
    private readonly byte[] _previousCipher = new byte[16];
    private readonly byte[] _previousPlain = new byte[16];

    internal SecretFileDecryptor(SecretFileKey fileKey)
    {
        ArgumentNullException.ThrowIfNull(fileKey);
        if (fileKey.Key.Length != 32 || fileKey.Iv.Length != 32)
            throw new ArgumentException("Encrypted file key and IV must each be 32 bytes.");
        _previousCipher = fileKey.Iv[..16];
        _previousPlain = fileKey.Iv[16..];
        _aes = Aes.Create();
        _aes.Key = fileKey.Key;
    }

    /// <summary>Decrypts whole 16-byte blocks, continuing the IGE chain.</summary>
    public void Transform(ReadOnlySpan<byte> ciphertext, Span<byte> plaintext)
    {
        if (ciphertext.Length == 0)
            return;
        if ((ciphertext.Length & 15) != 0)
            throw new ArgumentException("Only whole 16-byte blocks can be transformed.", nameof(ciphertext));
        if (plaintext.Length < ciphertext.Length)
            throw new ArgumentException("Output is too small.", nameof(plaintext));
        Span<byte> iv = stackalloc byte[32];
        _previousCipher.CopyTo(iv);
        _previousPlain.CopyTo(iv[16..]);
        AesIge.Decrypt(_aes, ciphertext, plaintext[..ciphertext.Length], iv);
        ciphertext[^16..].CopyTo(_previousCipher);
        plaintext.Slice(ciphertext.Length - 16, 16).CopyTo(_previousPlain);
    }

    /// <inheritdoc />
    public void Dispose()
    {
        _aes.Dispose();
        CryptographicOperations.ZeroMemory(_previousCipher);
        CryptographicOperations.ZeroMemory(_previousPlain);
    }
}
