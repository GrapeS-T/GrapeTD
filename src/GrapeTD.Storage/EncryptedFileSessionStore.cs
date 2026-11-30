using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace GrapeTD.Storage;

/// <summary>
/// Durable session store: one snapshot per file, encrypted with an application-supplied 256-bit
/// protection key, replaced atomically after the new contents are flushed. A missing file means no
/// snapshot; a file that exists but cannot be authenticated or decoded makes the load fail with
/// <see cref="InvalidDataException"/> instead of silently starting from empty state.
/// </summary>
/// <remarks>
/// The file format is not application-facing. Every file uses a fresh random HKDF salt and AES-GCM
/// nonce, and the header (magic, version, salt, nonce) is authenticated as associated data. The
/// protection key is never written; a lost key makes existing snapshots unreadable by design.
/// </remarks>
public sealed class EncryptedFileSessionStore : ISessionStore
{
    /// <summary>Required protection-key size, in bytes.</summary>
    public const int ProtectionKeyBytes = 32;

    private const uint Magic = 0x31534454; // "TDS1" little-endian
    private const byte FormatVersion = 1;
    private const int SaltBytes = 32;
    private const int NonceBytes = 12;
    private const int TagBytes = 16;
    private const int HeaderBytes = 4 + 1 + SaltBytes + NonceBytes;
    private static readonly byte[] KeyInfo = "GrapeTD.AccountSnapshot.v1"u8.ToArray();

    private readonly string _path;
    private readonly byte[] _protectionKey;
    private readonly SemaphoreSlim _writeGate = new(1, 1);

    private EncryptedFileSessionStore(string path, byte[] protectionKey)
    {
        _path = path;
        _protectionKey = protectionKey;
    }

    /// <summary>The snapshot file path.</summary>
    public string Path => _path;

    /// <summary>
    /// Creates a store over <paramref name="path"/>, requiring an explicit 256-bit protection key.
    /// The parent directory is created when missing. This does not touch or key-check an existing
    /// snapshot; the first <see cref="LoadAsync"/> does.
    /// </summary>
    /// <exception cref="ArgumentException">The key does not have exactly 256 bits.</exception>
    public static EncryptedFileSessionStore Create(string path, ReadOnlySpan<byte> protectionKey)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        if (protectionKey.Length != ProtectionKeyBytes)
            throw new ArgumentException("The snapshot protection key must be exactly 256 bits.", nameof(protectionKey));

        string fullPath = System.IO.Path.GetFullPath(path);
        string? directory = System.IO.Path.GetDirectoryName(fullPath);
        if (directory is not null)
            Directory.CreateDirectory(directory);

        return new EncryptedFileSessionStore(fullPath, protectionKey.ToArray());
    }

    /// <inheritdoc />
    /// <exception cref="InvalidDataException">
    /// The file exists but is truncated, was written with another key, or does not decode.
    /// </exception>
    /// <exception cref="IOException">The file could not be read.</exception>
    public async ValueTask<AccountSnapshot?> LoadAsync(CancellationToken cancellationToken = default)
    {
        byte[] file;
        try
        {
            var options = new FileStreamOptions
            {
                Mode = FileMode.Open,
                Access = FileAccess.Read,
                Share = FileShare.ReadWrite | FileShare.Delete,
                Options = FileOptions.Asynchronous,
            };
            await using var stream = new FileStream(_path, options);
            long length = stream.Length;
            if (length < HeaderBytes + TagBytes + 1)
                throw new InvalidDataException("The snapshot file is truncated.");
            if (length > HeaderBytes + TagBytes + AccountSnapshot.MaxEncodedPayloadBytes)
                throw new InvalidDataException("The snapshot file exceeds the size limit.");

            file = new byte[length];
            await stream.ReadExactlyAsync(file, cancellationToken).ConfigureAwait(false);
        }
        catch (FileNotFoundException)
        {
            return null;
        }
        catch (DirectoryNotFoundException)
        {
            return null;
        }

        byte[] key = new byte[ProtectionKeyBytes];
        byte[] plaintext = new byte[file.Length - HeaderBytes - TagBytes];
        try
        {
            var header = file.AsSpan(0, HeaderBytes);
            if (BinaryPrimitives.ReadUInt32LittleEndian(header) != Magic)
                throw new InvalidDataException("The file is not a GrapeTD snapshot.");
            if (header[4] != FormatVersion)
                throw new InvalidDataException($"Unsupported snapshot format version {header[4]}.");

            HKDF.DeriveKey(HashAlgorithmName.SHA256, _protectionKey, key, header.Slice(5, SaltBytes), KeyInfo);

            try
            {
                using var aes = new AesGcm(key, TagBytes);
                aes.Decrypt(
                    header.Slice(5 + SaltBytes, NonceBytes),
                    file.AsSpan(HeaderBytes, plaintext.Length),
                    file.AsSpan(HeaderBytes + plaintext.Length, TagBytes),
                    plaintext,
                    header);
            }
            catch (CryptographicException error)
            {
                throw new InvalidDataException("The snapshot cannot be authenticated with the configured protection key.", error);
            }

            return AccountSnapshot.Decode(plaintext);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plaintext);
            CryptographicOperations.ZeroMemory(file);
        }
    }

    /// <inheritdoc />
    /// <exception cref="IOException">The snapshot could not be written; the previous file is unchanged.</exception>
    public async ValueTask SaveAsync(AccountSnapshot snapshot, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(snapshot);

        await _writeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            byte[] payload = snapshot.Encode();
            byte[] key = new byte[ProtectionKeyBytes];
            byte[] salt = RandomNumberGenerator.GetBytes(SaltBytes);
            byte[] nonce = RandomNumberGenerator.GetBytes(NonceBytes);
            byte[] file = new byte[HeaderBytes + TagBytes + payload.Length];
            string temporaryPath = _path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                HKDF.DeriveKey(HashAlgorithmName.SHA256, _protectionKey, key, salt, KeyInfo);

                var header = file.AsSpan(0, HeaderBytes);
                BinaryPrimitives.WriteUInt32LittleEndian(header, Magic);
                header[4] = FormatVersion;
                salt.CopyTo(header[5..]);
                nonce.CopyTo(header[(5 + SaltBytes)..]);

                using (var aes = new AesGcm(key, TagBytes))
                {
                    aes.Encrypt(
                        nonce,
                        payload,
                        file.AsSpan(HeaderBytes, payload.Length),
                        file.AsSpan(HeaderBytes + payload.Length, TagBytes),
                        header);
                }

                await WriteTemporaryAsync(temporaryPath, file, cancellationToken).ConfigureAwait(false);
                File.Move(temporaryPath, _path, overwrite: true);
                FlushDirectory(System.IO.Path.GetDirectoryName(_path));
            }
            finally
            {
                TryDelete(temporaryPath);
                CryptographicOperations.ZeroMemory(key);
                CryptographicOperations.ZeroMemory(payload);
                CryptographicOperations.ZeroMemory(file);
            }
        }
        finally
        {
            _writeGate.Release();
        }
    }

    /// <inheritdoc />
    public async ValueTask ClearAsync(CancellationToken cancellationToken = default)
    {
        await _writeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            File.Delete(_path);
            FlushDirectory(System.IO.Path.GetDirectoryName(_path));
        }
        finally
        {
            _writeGate.Release();
        }
    }

    private static async Task WriteTemporaryAsync(string path, byte[] contents, CancellationToken cancellationToken)
    {
        var options = new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            Share = FileShare.None,
            Options = FileOptions.Asynchronous,
            PreallocationSize = contents.Length,
        };

        await using var stream = new FileStream(path, options);
        await stream.WriteAsync(contents, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        stream.Flush(flushToDisk: true);
    }

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    /// <summary>
    /// Best-effort directory flush so the rename survives a crash on file systems that require it.
    /// Platforms and file systems without directory fsync are left as supported.
    /// </summary>
    private static void FlushDirectory(string? directory)
    {
        if (string.IsNullOrEmpty(directory) ||
            (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS() && !OperatingSystem.IsFreeBSD()))
        {
            return;
        }

        int descriptor = -1;
        try
        {
            descriptor = NativeMethods.Open(directory, 0, 0);
            if (descriptor >= 0)
                _ = NativeMethods.Fsync(descriptor);
        }
        catch (Exception error) when (error is DllNotFoundException or EntryPointNotFoundException)
        {
        }
        finally
        {
            if (descriptor >= 0)
                _ = NativeMethods.Close(descriptor);
        }
    }

    private static class NativeMethods
    {
        [DllImport("libc", EntryPoint = "open", SetLastError = true)]
        internal static extern int Open([MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags, int mode);

        [DllImport("libc", EntryPoint = "fsync", SetLastError = true)]
        internal static extern int Fsync(int descriptor);

        [DllImport("libc", EntryPoint = "close", SetLastError = true)]
        internal static extern int Close(int descriptor);
    }
}
