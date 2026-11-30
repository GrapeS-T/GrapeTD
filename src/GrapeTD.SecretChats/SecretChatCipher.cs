using System.Buffers.Binary;
using System.Security.Cryptography;
using GrapeTD.Crypto;

namespace GrapeTD.SecretChats;

/// <summary>Result of decrypting one end-to-end packet.</summary>
public sealed record SecretChatDecryptedPacket(SecretChatEncryption Encryption, byte[] Payload);

/// <summary>
/// MTProto end-to-end packet encryption for secret chats. MTProto 2.0 uses the <c>x = 0</c> (creator) or
/// <c>x = 8</c> (acceptor) offsets from the published end-to-end specification; MTProto 1.0 is available only
/// for peers below layer 73. The 4-byte TL length prefix is part of the encrypted plaintext.
/// </summary>
public sealed class SecretChatCipher : IDisposable
{
    private const int AuthKeyLength = 256;
    private const int ExternalHeaderLength = 24;
    private const int MsgKeyLength = 16;
    private readonly byte[] _authKey;
    private readonly byte[] _authKeyId;
    private readonly byte[] _key = new byte[32];
    private readonly byte[] _iv = new byte[32];
    private readonly Aes _aes;
    private bool _disposed;

    /// <summary>Creates a cipher over a 256-byte secret chat authorization key. The key is copied.</summary>
    public SecretChatCipher(ReadOnlySpan<byte> authKey)
    {
        if (authKey.Length != AuthKeyLength)
            throw new ArgumentException("Secret chat authorization key must be 256 bytes.", nameof(authKey));
        _authKey = authKey.ToArray();
        Span<byte> hash = stackalloc byte[20];
        SHA1.HashData(_authKey, hash);
        _authKeyId = hash[12..].ToArray();
        _aes = Aes.Create();
    }

    /// <summary>Authorization key identifier prepended to every packet (last 8 bytes of SHA-1).</summary>
    public ReadOnlySpan<byte> AuthKeyId => _authKeyId;

    /// <summary>Encrypts one TL payload with the given generation and random padding.</summary>
    public byte[] Encrypt(ReadOnlySpan<byte> payload, SecretChatRole role, SecretChatEncryption encryption)
    {
        if (encryption == SecretChatEncryption.Mtproto1)
            throw new ArgumentException("MTProto 1.0 encryption is never used for outgoing secret chat packets.", nameof(encryption));
        int paddingLength = 16 - ((4 + payload.Length) & 15);
        if (paddingLength < SecretChatLimits.MinPadding)
            paddingLength += 16;
        byte[] padding = new byte[paddingLength];
        RandomNumberGenerator.Fill(padding);
        return Encrypt(payload, role, encryption, padding);
    }

    /// <summary>Encrypts with caller-supplied padding, for byte-exact interoperability vectors.</summary>
    internal byte[] Encrypt(
        ReadOnlySpan<byte> payload,
        SecretChatRole role,
        SecretChatEncryption encryption,
        ReadOnlySpan<byte> padding)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        int x = role == SecretChatRole.Creator ? 0 : 8;
        int baseLength = checked(4 + payload.Length);
        if (encryption == SecretChatEncryption.Mtproto2)
        {
            if (padding.Length is < SecretChatLimits.MinPadding or > SecretChatLimits.MaxPadding)
                throw new ArgumentException("MTProto 2.0 padding must be 12 to 1024 bytes.", nameof(padding));
            if (((baseLength + padding.Length) & 15) != 0)
                throw new ArgumentException("MTProto 2.0 padding must align the plaintext to 16 bytes.", nameof(padding));
        }
        else
        {
            if (padding.Length > 15 || ((baseLength + padding.Length) & 15) != 0)
                throw new ArgumentException("MTProto 1.0 padding must be 0 to 15 bytes and align to 16 bytes.", nameof(padding));
        }

        int plaintextLength = checked(baseLength + padding.Length);
        byte[] plaintext = new byte[plaintextLength];
        byte[] result = new byte[ExternalHeaderLength + plaintextLength];
        try
        {
            BinaryPrimitives.WriteInt32LittleEndian(plaintext, payload.Length);
            payload.CopyTo(plaintext.AsSpan(4));
            padding.CopyTo(plaintext.AsSpan(baseLength));

            _authKeyId.CopyTo(result, 0);
            Span<byte> msgKey = result.AsSpan(8, MsgKeyLength);
            if (encryption == SecretChatEncryption.Mtproto2)
            {
                ComputeMsgKey2(x, plaintext, msgKey);
                DeriveKeyAndIv2(msgKey, x, _key, _iv);
            }
            else
            {
                ComputeMsgKey1(plaintext.AsSpan(0, baseLength), msgKey);
                DeriveKeyAndIv1(msgKey, x, _key, _iv);
            }

            _aes.Key = _key;
            AesIge.Encrypt(_aes, plaintext, result.AsSpan(ExternalHeaderLength), _iv);
            return result;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(result);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
            CryptographicOperations.ZeroMemory(_key);
            CryptographicOperations.ZeroMemory(_iv);
        }
    }

    /// <summary>
    /// Decrypts one packet. When <paramref name="allowMtproto1"/> is true (peer layer below 73), MTProto 2.0 is
    /// tried first and MTProto 1.0 second, matching the upgrade rule in the specification.
    /// </summary>
    public SecretChatDecryptedPacket Decrypt(ReadOnlySpan<byte> packet, SecretChatRole role, bool allowMtproto1)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (packet.Length < ExternalHeaderLength + 16 || ((packet.Length - ExternalHeaderLength) & 15) != 0)
            throw new InvalidDataException("Secret chat packet has an invalid length.");
        if (!CryptographicOperations.FixedTimeEquals(packet[..8], _authKeyId))
            throw new CryptographicException("Secret chat packet uses a different authorization key.");

        int x = role == SecretChatRole.Creator ? 8 : 0;
        var msgKey = packet.Slice(8, MsgKeyLength);
        var ciphertext = packet[ExternalHeaderLength..];
        byte[] plaintext = new byte[ciphertext.Length];
        try
        {
            try
            {
                DecryptWithVersion(plaintext, ciphertext, msgKey, x, SecretChatEncryption.Mtproto2);
                byte[] payload = ExtractPayload(plaintext, msgKey, x, SecretChatEncryption.Mtproto2);
                return new SecretChatDecryptedPacket(SecretChatEncryption.Mtproto2, payload);
            }
            catch (CryptographicException) when (allowMtproto1)
            {
                CryptographicOperations.ZeroMemory(plaintext);
                plaintext = new byte[ciphertext.Length];
                DecryptWithVersion(plaintext, ciphertext, msgKey, x, SecretChatEncryption.Mtproto1);
                byte[] payload = ExtractPayload(plaintext, msgKey, x, SecretChatEncryption.Mtproto1);
                return new SecretChatDecryptedPacket(SecretChatEncryption.Mtproto1, payload);
            }
        }
        catch
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw;
        }
    }

    private byte[] ExtractPayload(
        byte[] plaintext,
        ReadOnlySpan<byte> msgKey,
        int x,
        SecretChatEncryption encryption)
    {
        Span<byte> expected = stackalloc byte[MsgKeyLength];
        if (encryption == SecretChatEncryption.Mtproto2)
        {
            ComputeMsgKey2(x, plaintext, expected);
            if (!CryptographicOperations.FixedTimeEquals(expected, msgKey))
                throw new CryptographicException("Secret chat message key does not authenticate the plaintext.");
        }

        if (plaintext.Length < 4)
            throw new InvalidDataException("Secret chat plaintext has no length prefix.");
        int length = BinaryPrimitives.ReadInt32LittleEndian(plaintext);
        if (length < 0 || (length & 3) != 0 || length > plaintext.Length - 4)
            throw new InvalidDataException("Secret chat plaintext length is invalid.");
        int baseLength = 4 + length;
        int padding = plaintext.Length - baseLength;

        if (encryption == SecretChatEncryption.Mtproto2)
        {
            if (padding is < SecretChatLimits.MinPadding or > SecretChatLimits.MaxPadding)
                throw new InvalidDataException("Secret chat MTProto 2.0 padding length is invalid.");
        }
        else
        {
            if (padding > 15 || (plaintext.Length & 15) != 0)
                throw new InvalidDataException("Secret chat MTProto 1.0 padding length is invalid.");
            ComputeMsgKey1(plaintext.AsSpan(0, baseLength), expected);
            if (!CryptographicOperations.FixedTimeEquals(expected, msgKey))
                throw new CryptographicException("Secret chat message key does not authenticate the plaintext.");
        }

        return plaintext.AsSpan(4, length).ToArray();
    }

    private void DecryptWithVersion(
        byte[] plaintext,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> msgKey,
        int x,
        SecretChatEncryption encryption)
    {
        try
        {
            if (encryption == SecretChatEncryption.Mtproto2)
                DeriveKeyAndIv2(msgKey, x, _key, _iv);
            else
                DeriveKeyAndIv1(msgKey, x, _key, _iv);
            _aes.Key = _key;
            AesIge.Decrypt(_aes, ciphertext, plaintext, _iv);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(_key);
            CryptographicOperations.ZeroMemory(_iv);
        }
    }

    private void ComputeMsgKey2(int x, ReadOnlySpan<byte> plaintext, Span<byte> destination)
    {
        Span<byte> buffer = stackalloc byte[32];
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(_authKey.AsSpan(88 + x, 32));
        hash.AppendData(plaintext);
        hash.GetHashAndReset(buffer);
        buffer.Slice(8, MsgKeyLength).CopyTo(destination);
        CryptographicOperations.ZeroMemory(buffer);
    }

    private void ComputeMsgKey1(ReadOnlySpan<byte> authenticatedPart, Span<byte> destination)
    {
        Span<byte> hash = stackalloc byte[20];
        SHA1.HashData(authenticatedPart, hash);
        hash.Slice(4, MsgKeyLength).CopyTo(destination);
        CryptographicOperations.ZeroMemory(hash);
    }

    private void DeriveKeyAndIv2(ReadOnlySpan<byte> msgKey, int x, Span<byte> key, Span<byte> iv)
    {
        Span<byte> a = stackalloc byte[32];
        Span<byte> b = stackalloc byte[32];
        try
        {
            using (var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
            {
                hash.AppendData(msgKey);
                hash.AppendData(_authKey.AsSpan(x, 36));
                hash.GetHashAndReset(a);
            }
            using (var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
            {
                hash.AppendData(_authKey.AsSpan(40 + x, 36));
                hash.AppendData(msgKey);
                hash.GetHashAndReset(b);
            }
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

    private void DeriveKeyAndIv1(ReadOnlySpan<byte> msgKey, int x, Span<byte> key, Span<byte> iv)
    {
        Span<byte> buffer = stackalloc byte[48];
        Span<byte> sha1A = stackalloc byte[20];
        Span<byte> sha1B = stackalloc byte[20];
        Span<byte> sha1C = stackalloc byte[20];
        Span<byte> sha1D = stackalloc byte[20];
        try
        {
            msgKey.CopyTo(buffer);
            _authKey.AsSpan(x, 32).CopyTo(buffer[16..]);
            SHA1.HashData(buffer, sha1A);

            _authKey.AsSpan(32 + x, 16).CopyTo(buffer);
            msgKey.CopyTo(buffer[16..]);
            _authKey.AsSpan(48 + x, 16).CopyTo(buffer[32..]);
            SHA1.HashData(buffer, sha1B);

            _authKey.AsSpan(64 + x, 32).CopyTo(buffer);
            msgKey.CopyTo(buffer[32..]);
            SHA1.HashData(buffer, sha1C);

            msgKey.CopyTo(buffer);
            _authKey.AsSpan(96 + x, 32).CopyTo(buffer[16..]);
            SHA1.HashData(buffer, sha1D);

            sha1A[..8].CopyTo(key);
            sha1B.Slice(8, 12).CopyTo(key[8..]);
            sha1C.Slice(4, 12).CopyTo(key[20..]);

            sha1A.Slice(8, 12).CopyTo(iv);
            sha1B[..8].CopyTo(iv[12..]);
            sha1C.Slice(16, 4).CopyTo(iv[20..]);
            sha1D[..8].CopyTo(iv[24..]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
            CryptographicOperations.ZeroMemory(sha1A);
            CryptographicOperations.ZeroMemory(sha1B);
            CryptographicOperations.ZeroMemory(sha1C);
            CryptographicOperations.ZeroMemory(sha1D);
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (_disposed)
            return;
        _disposed = true;
        _aes.Dispose();
        CryptographicOperations.ZeroMemory(_authKey);
        CryptographicOperations.ZeroMemory(_key);
        CryptographicOperations.ZeroMemory(_iv);
    }
}
