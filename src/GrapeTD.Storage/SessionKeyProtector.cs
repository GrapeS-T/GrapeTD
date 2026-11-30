using System.Buffers.Binary;
using System.Security.Cryptography;

namespace GrapeTD.Storage;

/// <summary>Wraps MTProto authorization keys before they enter an account snapshot.</summary>
public interface ISessionKeyProtector
{
    DcKeyData Protect(int dcId, ReadOnlySpan<byte> authorizationKey);
    byte[] Unprotect(int dcId, DcKeyData data);
}

/// <summary>Protects a DC key using an application-owned 256-bit key held outside the snapshot.</summary>
public sealed class AesSessionKeyProtector : ISessionKeyProtector, IDisposable
{
    private const int KeySize = 256;
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private readonly Lock _gate = new();
    private readonly byte[] _key;
    private bool _disposed;

    public AesSessionKeyProtector(ReadOnlySpan<byte> key)
    {
        if (key.Length != 32)
            throw new ArgumentException("The snapshot protection key must be 32 bytes.", nameof(key));
        _key = key.ToArray();
    }

    public DcKeyData Protect(int dcId, ReadOnlySpan<byte> authorizationKey)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(dcId);
        if (authorizationKey.Length != KeySize)
            throw new ArgumentException("The authorization key must be 256 bytes.", nameof(authorizationKey));
        Span<byte> nonce = stackalloc byte[NonceSize];
        RandomNumberGenerator.Fill(nonce);
        Span<byte> wrapped = stackalloc byte[KeySize + TagSize];
        Span<byte> context = stackalloc byte[8];
        WriteContext(dcId, context);
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            using var aes = new AesGcm(_key, TagSize);
            aes.Encrypt(nonce, authorizationKey, wrapped[..KeySize], wrapped[KeySize..], context);
        }
        return DcKeyData.Protected(wrapped, nonce);
    }

    public byte[] Unprotect(int dcId, DcKeyData data)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(dcId);
        ArgumentNullException.ThrowIfNull(data);
        if (!data.IsProtected || data.KeySalt.Length != NonceSize || data.ProtectedKey.Length != KeySize + TagSize)
            throw new InvalidDataException("The snapshot does not contain a supported wrapped DC key.");
        Span<byte> context = stackalloc byte[8];
        WriteContext(dcId, context);
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            using var aes = new AesGcm(_key, TagSize);
            var plaintext = new byte[KeySize];
            try
            {
                aes.Decrypt(data.KeySalt, data.ProtectedKey[..KeySize], data.ProtectedKey[KeySize..], plaintext, context);
                return plaintext;
            }
            catch (CryptographicException error)
            {
                CryptographicOperations.ZeroMemory(plaintext);
                throw new InvalidDataException("The wrapped DC key did not authenticate.", error);
            }
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
                return;
            CryptographicOperations.ZeroMemory(_key);
            _disposed = true;
        }
    }

    private static void WriteContext(int dcId, Span<byte> context)
    {
        "TDK1"u8.CopyTo(context);
        BinaryPrimitives.WriteInt32LittleEndian(context[4..], dcId);
    }
}
