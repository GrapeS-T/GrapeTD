using GrapeTD.Api.Schema;
using GrapeTD.SecretChats;

namespace GrapeTD.Client;

/// <summary>An uploaded secret chat file: the registered server file plus the one-time media key.</summary>
/// <param name="File">Registered encrypted file; pass it as <c>SecretChatSendOptions.File</c>.</param>
/// <param name="Key">AES-256-IGE key and IV to place in the secret media record.</param>
/// <param name="PlaintextLength">Length of the original content, before padding.</param>
public sealed record SecretFileUploadResult(SecretChatFileInfo File, SecretFileKey Key, long PlaintextLength)
{
    /// <summary>Stored ciphertext length, equal to the padded plaintext length.</summary>
    public long EncryptedLength => File.Size;
}

public sealed partial class TelegramClient
{
    /// <summary>
    /// Encrypts and uploads one file for a secret chat without writing plaintext to disk.
    /// </summary>
    /// <remarks>
    /// The content is AES-256-IGE encrypted while <see cref="MediaTransferClient"/> streams it to
    /// <c>upload.saveFilePart</c>/<c>upload.saveBigFilePart</c>, then registered with
    /// <c>messages.uploadEncryptedFile</c>. The returned key and file descriptor fit
    /// <see cref="SecretChatSendOptions.Media"/> and <see cref="SecretChatSendOptions.File"/>.
    /// An interrupted upload cannot resume because IGE is not seekable; upload the file again.
    /// </remarks>
    public Task<SecretFileUploadResult> UploadSecretFileAsync(
        SecretChatInfo chat,
        Stream content,
        long? length = null,
        SecretFileKey? key = null,
        MediaTransferOptions? options = null,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(chat);
        return UploadSecretFileAsync(chat.ChatId, chat.AccessHash, content, length, key, options, timeout,
            cancellationToken);
    }

    /// <inheritdoc cref="UploadSecretFileAsync(SecretChatInfo, Stream, long?, SecretFileKey?, MediaTransferOptions?, TimeSpan?, CancellationToken)"/>
    public async Task<SecretFileUploadResult> UploadSecretFileAsync(
        long chatId,
        long accessHash,
        Stream content,
        long? length = null,
        SecretFileKey? key = null,
        MediaTransferOptions? options = null,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(content);
        if (chatId is <= 0 or > int.MaxValue)
            throw new ArgumentOutOfRangeException(nameof(chatId), chatId, "A secret chat ID must be a positive 32-bit value.");
        int chat = (int)chatId;
        long plaintextLength = ResolveSecretFileLength(content, length);
        SecretFileKey fileKey = key ?? SecretFileKey.Create();
        int fingerprint = fileKey.Fingerprint;
        long encryptedLength = SecretFileFormat.EncryptedLength(plaintextLength);
        MediaTransferOptions transfer = SecretFileFormat.WithTimeout(options, timeout);

        using var encrypting = new SecretFileEncryptingStream(content, plaintextLength, fileKey);
        MediaUploadResult upload = await Media.UploadAsync(encrypting, encryptedLength, SecretFileFormat.UploadName,
            transfer, cancellationToken).ConfigureAwait(false);
        encrypting.Complete();

        InputEncryptedFileBase handle = SecretFileFormat.CreateUploadHandle(upload, fingerprint);
        EncryptedFileBase registered = await Raw.InvokeFacadeAsync(new MessagesUploadEncryptedFile
        {
            Peer = new InputEncryptedChat { ChatId = chat, AccessHash = accessHash },
            File = handle,
        }, timeout, unknownRetries: 1, cancellationToken).ConfigureAwait(false);
        if (registered is not EncryptedFile file)
            throw new InvalidDataException("Telegram did not return the registered encrypted file.");
        SecretChatFileInfo info = SecretFileFormat.CreateFileInfo(file, encryptedLength, fingerprint);
        return new SecretFileUploadResult(info, fileKey, plaintextLength);
    }

    /// <summary>
    /// Downloads and decrypts one secret chat file from its serving DC, validating its fingerprint and
    /// padded length, and writing only plaintext to <paramref name="destination"/>.
    /// </summary>
    /// <remarks>
    /// IGE is not seekable, so the whole ciphertext is fetched from offset zero. The destination receives
    /// the plaintext without the final random padding block. If the transfer fails, the destination holds
    /// an unverified prefix and must be discarded.
    /// </remarks>
    public async Task<long> DownloadSecretFileAsync(
        SecretChatFileInfo file,
        SecretFileKey key,
        long plaintextLength,
        Stream destination,
        MediaTransferOptions? options = null,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(file);
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(destination);
        if (!destination.CanWrite)
            throw new ArgumentException("The destination stream must be writable.", nameof(destination));
        long encryptedLength = SecretFileFormat.ValidateEncryptedFile(file, key, plaintextLength);
        var reference = new MediaFileReference(
            new InputEncryptedFileLocation { Id = file.Id, AccessHash = file.AccessHash },
            file.DcId,
            encryptedLength);
        MediaTransferOptions transfer = SecretFileFormat.WithTimeout(options, timeout);
        using var decrypting = new SecretFileDecryptingStream(destination, encryptedLength, plaintextLength, key);
        await Media.DownloadAsync(reference, decrypting, encryptedLength, 0, transfer, cancellationToken)
            .ConfigureAwait(false);
        return decrypting.Complete();
    }

    private static long ResolveSecretFileLength(Stream content, long? length)
    {
        if (length is { } explicitLength)
        {
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(explicitLength);
            return explicitLength;
        }
        if (content.CanSeek)
        {
            long remaining = content.Length - content.Position;
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(remaining, nameof(content));
            return remaining;
        }
        throw new ArgumentException("Pass the content length for a non-seekable stream.", nameof(length));
    }
}
