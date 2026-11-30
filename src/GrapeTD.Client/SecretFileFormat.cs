using GrapeTD.Api.Schema;
using GrapeTD.SecretChats;

namespace GrapeTD.Client;

/// <summary>
/// Size, registration and metadata rules for end-to-end encrypted secret chat files.
/// </summary>
/// <remarks>
/// A secret chat file is the AES-256-IGE ciphertext of the media bytes. Only the final partial block is
/// padded (to a whole 16-byte block), so the stored size is <c>(plaintext + 15) &amp; ~15</c> and can exceed
/// the plaintext size by at most 15 bytes. Upload registration uses <c>inputEncryptedFileUploaded</c> for
/// small files and <c>inputEncryptedFileBigUploaded</c> for files above the ordinary big-file threshold.
/// </remarks>
internal static class SecretFileFormat
{
    /// <summary>Name recorded in the temporary <c>inputFile</c>; secret chat media has no server-side name.</summary>
    internal const string UploadName = "secret";

    /// <summary>Returns the ciphertext size of a plaintext file, padding a partial final block.</summary>
    internal static long EncryptedLength(long plaintextLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(plaintextLength);
        return checked((plaintextLength + 15) & ~15L);
    }

    /// <summary>
    /// Validates that an advertised encrypted file matches the plaintext size and the media key, and
    /// returns the ciphertext length to request.
    /// </summary>
    internal static long ValidateEncryptedFile(SecretChatFileInfo file, SecretFileKey fileKey,
        long plaintextLength)
    {
        ArgumentNullException.ThrowIfNull(file);
        ArgumentNullException.ThrowIfNull(fileKey);
        if (file.Id == 0 || file.DcId <= 0)
            throw new InvalidDataException("The encrypted file descriptor is incomplete.");
        long expected = EncryptedLength(plaintextLength);
        if (file.Size != expected)
            throw new InvalidDataException(
                $"The encrypted file is {file.Size} bytes, but {plaintextLength} plaintext bytes pad to {expected}.");
        if (file.KeyFingerprint != fileKey.Fingerprint)
            throw new InvalidDataException("The encrypted file fingerprint does not match the media key.");
        return expected;
    }

    /// <summary>Maps an upload result to the matching encrypted input-file constructor.</summary>
    /// <remarks>
    /// The small-file checksum is the MD5 of the uploaded ciphertext, which
    /// <see cref="MediaTransferClient"/> already computed for the temporary <c>inputFile</c>. The server
    /// may use it to verify the assembled file; big uploads carry no checksum field.
    /// </remarks>
    internal static InputEncryptedFileBase CreateUploadHandle(MediaUploadResult upload, int keyFingerprint)
    {
        ArgumentNullException.ThrowIfNull(upload);
        if (upload.Big)
        {
            return new InputEncryptedFileBigUploaded
            {
                Id = upload.FileId,
                Parts = upload.PartCount,
                KeyFingerprint = keyFingerprint,
            };
        }
        string checksum = upload.File is InputFile input ? input.Md5Checksum : "";
        return new InputEncryptedFileUploaded
        {
            Id = upload.FileId,
            Parts = upload.PartCount,
            Md5Checksum = checksum,
            KeyFingerprint = keyFingerprint,
        };
    }

    /// <summary>Validates the registered file and converts it to the secret chat file descriptor.</summary>
    internal static SecretChatFileInfo CreateFileInfo(EncryptedFile file, long encryptedSize, int keyFingerprint)
    {
        ArgumentNullException.ThrowIfNull(file);
        if (file.Size != encryptedSize)
            throw new InvalidDataException(
                $"Telegram registered an encrypted file of {file.Size} bytes, but {encryptedSize} were uploaded.");
        if (file.KeyFingerprint != keyFingerprint)
            throw new InvalidDataException("Telegram registered a different encrypted file key fingerprint.");
        if (file.Id == 0 || file.DcId <= 0)
            throw new InvalidDataException("Telegram registered an incomplete encrypted file.");
        return new SecretChatFileInfo(file.Id, file.AccessHash, file.Size, file.DcId, file.KeyFingerprint);
    }

    /// <summary>Applies an explicit per-RPC timeout without mutating the caller's options.</summary>
    internal static MediaTransferOptions WithTimeout(MediaTransferOptions? options, TimeSpan? timeout)
    {
        if (timeout is null)
            return options ?? MediaTransferOptions.Default;
        if (timeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(timeout), timeout, "The media RPC timeout must be positive.");
        options ??= MediaTransferOptions.Default;
        return new MediaTransferOptions
        {
            UploadPartSize = options.UploadPartSize,
            DownloadChunkSize = options.DownloadChunkSize,
            MaxInFlight = options.MaxInFlight,
            MaxParts = options.MaxParts,
            MaxRetries = options.MaxRetries,
            VerifyHashes = options.VerifyHashes,
            Timeout = timeout,
            Progress = options.Progress,
        };
    }
}
