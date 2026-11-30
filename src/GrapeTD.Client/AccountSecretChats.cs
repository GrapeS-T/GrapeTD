using GrapeTD.Api.Schema;
using GrapeTD.SecretChats;

namespace GrapeTD.Client;

/// <summary>Device-local state and a durable, idempotent consumer for decrypted events.</summary>
public sealed class SecretChatOptions
{
    public required ISecretChatStore Store { get; init; }
    public required ISecretChatKeyProtector KeyProtector { get; init; }

    /// <summary>Commit these events before returning. Be idempotent and do not call the Secret Chat manager from this callback.</summary>
    public required Func<SecretChatInboundResult, CancellationToken, ValueTask> ApplyInboundAsync { get; init; }
}

public sealed partial class RawAccountClient
{
    private readonly SecretChatManager? _secretChats;

    /// <summary>The device manager when Secret Chats were enabled for this account.</summary>
    public SecretChatManager? SecretChats => _secretChats;

    internal async ValueTask ApplySecretDifferenceAsync(int qts, UpdateBase[] updates,
        EncryptedMessageBase[] messages, CancellationToken cancellationToken)
    {
        if (_secretChats is not { } manager)
            return;
        foreach (var update in updates)
            if (update is UpdateEncryption { Chat: not EncryptedChatDiscarded } encryption)
                await manager.ApplyChatUpdateAsync(TelegramSecretChatRpc.Project(encryption.Chat), cancellationToken)
                    .ConfigureAwait(false);

        // A difference provides an aggregate qts, not a qts per encrypted message. A slice is
        // acknowledged only after every encrypted message in it has been applied.
        foreach (var message in messages)
            await ApplySecretMessageAsync(manager, message, cancellationToken).ConfigureAwait(false);
        foreach (var update in updates)
            if (update is UpdateNewEncryptedMessage encrypted)
                await ApplySecretMessageAsync(manager, encrypted.Message, cancellationToken).ConfigureAwait(false);

        // A difference can contain a chat's last messages and its discard in one response.
        foreach (var update in updates)
            if (update is UpdateEncryption { Chat: EncryptedChatDiscarded } discarded)
                await manager.ApplyChatUpdateAsync(TelegramSecretChatRpc.Project(discarded.Chat), cancellationToken)
                    .ConfigureAwait(false);

        await manager.CommitDifferenceQtsAsync(qts, cancellationToken).ConfigureAwait(false);
    }

    private ValueTask ApplySecretMessageAsync(SecretChatManager manager,
        EncryptedMessageBase message, CancellationToken cancellationToken)
    {
        (int chatId, byte[] packet, int date, long randomId, SecretChatFileInfo? file) = message switch
        {
            EncryptedMessage x => (x.ChatId, x.Bytes, x.Date, x.RandomId, ProjectFile(x.File)),
            EncryptedMessageService x => (x.ChatId, x.Bytes, x.Date, x.RandomId, null),
        };
        return manager.ApplyInboundAsync(chatId, packet, date, randomId, file,
            _options.SecretChats!.ApplyInboundAsync, cancellationToken);
    }

    private static SecretChatFileInfo? ProjectFile(EncryptedFileBase file) => file is EncryptedFile x
        ? new(x.Id, x.AccessHash, x.Size, x.DcId, x.KeyFingerprint) : null;
}

public sealed partial class TelegramClient
{
    /// <inheritdoc cref="RawAccountClient.SecretChats"/>
    public SecretChatManager? SecretChats => Raw.SecretChats;
}
