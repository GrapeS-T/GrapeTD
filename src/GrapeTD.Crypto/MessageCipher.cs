using System.Security.Cryptography;

namespace GrapeTD.Crypto;

/// <summary>
/// Authenticated MTProto 2.0 message encryption with one authorization key.
/// Instances are not thread-safe; one executor may own a cipher and reuse it.
/// </summary>
public sealed class MessageCipher : IDisposable
{
    private const int AuthKeyLength = 256;
    private const int ExternalHeaderLength = 24;
    private const int MsgKeyLength = 16;

    private readonly byte[] _authKey;
    private readonly byte[] _authKeyId;
    private readonly byte[] _key = new byte[32];
    private readonly byte[] _iv = new byte[32];
    private readonly Aes _aes;
    private readonly IncrementalHash _hash;
    private bool _disposed;

    /// <summary>Creates a cipher over a 256-byte authorization key. The key is copied.</summary>
    public MessageCipher(byte[] authKey)
    {
        ArgumentNullException.ThrowIfNull(authKey);
        if (authKey.Length != AuthKeyLength)
            throw new ArgumentException("MTProto authorization key must be 256 bytes.", nameof(authKey));

        _authKey = (byte[])authKey.Clone();
        Span<byte> authKeyHash = stackalloc byte[20];
        SHA1.HashData(_authKey, authKeyHash);
        _authKeyId = authKeyHash[12..].ToArray();
        _aes = Aes.Create();
        _hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
    }

    /// <summary>Returns the exact byte length of the encrypted output for <paramref name="cleartextLength"/> bytes of cleartext.</summary>
    public static int GetEncryptedLength(int cleartextLength)
    {
        if (cleartextLength < 32)
            throw new ArgumentException("MTProto cleartext must contain the 32-byte message header.", nameof(cleartextLength));
        int padding = 16 - (cleartextLength & 15);
        if (padding < 12)
            padding += 16;
        return checked(ExternalHeaderLength + cleartextLength + padding);
    }

    /// <summary>Returns the exact byte length of the decrypted plaintext for <paramref name="payloadLength"/> bytes of payload.</summary>
    public static int GetDecryptedLength(int payloadLength)
    {
        if (payloadLength < ExternalHeaderLength + 48 || ((payloadLength - ExternalHeaderLength) & 15) != 0)
            throw new InvalidDataException("MTProto payload has an invalid length.");
        return payloadLength - ExternalHeaderLength;
    }

    /// <summary>
    /// Encrypts a caller-supplied message header and body, adding MTProto 2.0 padding, and
    /// returns the complete external header, message key, and ciphertext.
    /// </summary>
    public byte[] Encrypt(ReadOnlySpan<byte> cleartext)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        int totalLength = GetEncryptedLength(cleartext.Length);
        byte[] payload = new byte[totalLength];
        Encrypt(cleartext, payload);
        return payload;
    }

    /// <summary>
    /// Encrypts <paramref name="cleartext"/> into <paramref name="destination"/> without allocating,
    /// returning the number of bytes written.
    /// </summary>
    public int Encrypt(ReadOnlySpan<byte> cleartext, Span<byte> destination)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        int totalLength = GetEncryptedLength(cleartext.Length);
        if (destination.Length < totalLength)
            throw new ArgumentException("Destination buffer is too small for the encrypted MTProto payload.", nameof(destination));

        Span<byte> output = destination[..totalLength];
        try
        {
            _authKeyId.CopyTo(output);
            var plaintext = output[ExternalHeaderLength..];
            cleartext.CopyTo(plaintext);
            RandomNumberGenerator.Fill(plaintext[cleartext.Length..]);

            Span<byte> msgKey = stackalloc byte[MsgKeyLength];
            ComputeMsgKey(_authKey.AsSpan(88, 32), plaintext, msgKey);
            msgKey.CopyTo(output.Slice(8, MsgKeyLength));

            DeriveKeyAndIv(msgKey, 0, _key, _iv);
            AesIge.Encrypt(_key, plaintext, plaintext, _iv);
            return totalLength;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(output);
            throw;
        }
    }

    /// <summary>
    /// Authenticates the message key and decrypts one external header and ciphertext.
    /// The returned plaintext includes MTProto padding; the caller validates the session,
    /// header, message length, and padding.
    /// </summary>
    public byte[] Decrypt(ReadOnlySpan<byte> payload)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        int plaintextLength = GetDecryptedLength(payload.Length);
        byte[] plaintext = new byte[plaintextLength];
        Decrypt(payload, plaintext);
        return plaintext;
    }

    /// <summary>
    /// Authenticates the message key and decrypts <paramref name="payload"/> into <paramref name="destination"/>
    /// without allocating, returning the number of plaintext bytes written.
    /// </summary>
    public int Decrypt(ReadOnlySpan<byte> payload, Span<byte> destination)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        int plaintextLength = GetDecryptedLength(payload.Length);
        if (destination.Length < plaintextLength)
            throw new ArgumentException("Destination buffer is too small for the decrypted MTProto plaintext.", nameof(destination));
        if (!CryptographicOperations.FixedTimeEquals(payload[..8], _authKeyId))
            throw new CryptographicException("MTProto payload uses a different authorization key.");

        var msgKey = payload.Slice(8, MsgKeyLength);
        Span<byte> plaintext = destination[..plaintextLength];
        try
        {
            DeriveKeyAndIv(msgKey, 8, _key, _iv);
            AesIge.Decrypt(_key, payload[ExternalHeaderLength..], plaintext, _iv);

            Span<byte> expected = stackalloc byte[MsgKeyLength];
            ComputeMsgKey(_authKey.AsSpan(96, 32), plaintext, expected);
            if (!CryptographicOperations.FixedTimeEquals(expected, msgKey))
                throw new CryptographicException("MTProto message key does not authenticate the payload.");
            return plaintextLength;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw;
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (_disposed)
            return;
        _disposed = true;
        _aes.Dispose();
        _hash.Dispose();
        CryptographicOperations.ZeroMemory(_authKey);
        CryptographicOperations.ZeroMemory(_key);
        CryptographicOperations.ZeroMemory(_iv);
    }

    private void ComputeMsgKey(ReadOnlySpan<byte> keyFragment, ReadOnlySpan<byte> plaintext, Span<byte> destination)
    {
        _hash.AppendData(keyFragment);
        _hash.AppendData(plaintext);
        Span<byte> full = stackalloc byte[32];
        _hash.GetHashAndReset(full);
        full.Slice(8, MsgKeyLength).CopyTo(destination);
        CryptographicOperations.ZeroMemory(full);
    }

    private void DeriveKeyAndIv(ReadOnlySpan<byte> msgKey, int offset, Span<byte> key, Span<byte> iv)
    {
        Span<byte> a = stackalloc byte[32];
        Span<byte> b = stackalloc byte[32];
        try
        {
            _hash.AppendData(msgKey);
            _hash.AppendData(_authKey.AsSpan(offset, 36));
            _hash.GetHashAndReset(a);

            _hash.AppendData(_authKey.AsSpan(40 + offset, 36));
            _hash.AppendData(msgKey);
            _hash.GetHashAndReset(b);

            a[..8].CopyTo(key);
            b.Slice(8, 16).CopyTo(key[8..]);
            a.Slice(24, 8).CopyTo(key[24..]);

            b[..8].CopyTo(iv);
            a.Slice(8, 16).CopyTo(iv[8..]);
            b.Slice(24, 8).CopyTo(iv[24..]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(a);
            CryptographicOperations.ZeroMemory(b);
        }
    }
}
