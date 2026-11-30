using GrapeTD.Api.Schema;
using GrapeTD.SecretChats;

namespace GrapeTD.Client;

internal sealed class TelegramSecretChatRpc(RawAccountClient raw) : ISecretChatRpc
{
    private SecretChatDhConfig? _dh;

    public async ValueTask<SecretChatDhConfig> GetDhConfigAsync(int version, CancellationToken cancellationToken)
    {
        int requested = _dh?.Version == version ? version : 0;
        var result = await raw.InvokeFacadeAsync(new MessagesGetDhConfig { Version = requested }, null, 1, cancellationToken)
            .ConfigureAwait(false);
        return result switch
        {
            MessagesDhConfig changed => _dh = new(changed.G, changed.P, changed.Version),
            MessagesDhConfigNotModified when _dh is { } cached && cached.Version == requested => cached,
            _ => throw new InvalidDataException("Telegram did not provide the requested secret chat DH configuration."),
        };
    }

    public async ValueTask<SecretChatChatInfo> RequestEncryptionAsync(long userId, long userAccessHash, int randomId,
        byte[] gA, CancellationToken cancellationToken)
    {
        var chat = await raw.InvokeFacadeAsync(new MessagesRequestEncryption
        {
            UserId = new InputUser { UserId = userId, AccessHash = userAccessHash }, RandomId = randomId, GA = gA,
        }, null, 0, cancellationToken).ConfigureAwait(false);
        return chat switch
        {
            EncryptedChatWaiting waiting => new(waiting.Id, waiting.AccessHash, waiting.Date),
            _ => throw new InvalidDataException("Telegram did not return a waiting secret chat."),
        };
    }

    public async ValueTask<SecretChatChatInfo> AcceptEncryptionAsync(long chatId, long accessHash, byte[] gB,
        long keyFingerprint, CancellationToken cancellationToken)
    {
        var chat = await raw.InvokeFacadeAsync(new MessagesAcceptEncryption
        {
            Peer = Peer(chatId, accessHash), GB = gB, KeyFingerprint = keyFingerprint,
        }, null, 0, cancellationToken).ConfigureAwait(false);
        if (chat is not EncryptedChat confirmed || confirmed.Id != chatId || confirmed.KeyFingerprint != keyFingerprint)
            throw new InvalidDataException("Telegram did not confirm the expected secret chat key.");
        return new(confirmed.Id, confirmed.AccessHash, confirmed.Date);
    }

    public async ValueTask DiscardEncryptionAsync(long chatId, bool deleteHistory, CancellationToken cancellationToken)
    {
        if (!await raw.InvokeFacadeAsync(new MessagesDiscardEncryption
        {
            ChatId = checked((int)chatId), DeleteHistory = deleteHistory,
        }, null, 0, cancellationToken).ConfigureAwait(false))
            throw new InvalidDataException("Telegram did not discard the secret chat.");
    }

    public async ValueTask<int> SendEncryptedAsync(long chatId, long accessHash, long randomId, byte[] data, bool silent,
        CancellationToken cancellationToken) => Date(await raw.InvokeFacadeAsync(new MessagesSendEncrypted
        {
            Peer = Peer(chatId, accessHash), RandomId = randomId, Data = data, Silent = silent,
        }, null, 0, cancellationToken).ConfigureAwait(false));

    public async ValueTask<int> SendEncryptedServiceAsync(long chatId, long accessHash, long randomId, byte[] data,
        CancellationToken cancellationToken) => Date(await raw.InvokeFacadeAsync(new MessagesSendEncryptedService
        {
            Peer = Peer(chatId, accessHash), RandomId = randomId, Data = data,
        }, null, 0, cancellationToken).ConfigureAwait(false));

    public async ValueTask<int> SendEncryptedFileAsync(long chatId, long accessHash, long randomId, byte[] data,
        SecretChatFileInfo file, bool silent, CancellationToken cancellationToken) =>
        Date(await raw.InvokeFacadeAsync(new MessagesSendEncryptedFile
        {
            Peer = Peer(chatId, accessHash), RandomId = randomId, Data = data, Silent = silent,
            File = new InputEncryptedFile { Id = file.Id, AccessHash = file.AccessHash },
        }, null, 0, cancellationToken).ConfigureAwait(false));

    public async ValueTask SetTypingAsync(long chatId, long accessHash, bool typing, CancellationToken cancellationToken)
    {
        if (!await raw.InvokeFacadeAsync(new MessagesSetEncryptedTyping
        {
            Peer = Peer(chatId, accessHash), Typing = typing,
        }, null, 0, cancellationToken).ConfigureAwait(false))
            throw new InvalidDataException("Telegram did not accept secret chat typing state.");
    }

    public async ValueTask<IReadOnlyList<long>> ReceivedQueueAsync(int maxQts, CancellationToken cancellationToken) =>
        await raw.InvokeFacadeAsync(new MessagesReceivedQueue { MaxQts = maxQts }, null, 1, cancellationToken)
            .ConfigureAwait(false);

    internal static SecretChatUpdate Project(EncryptedChatBase chat) => chat switch
    {
        EncryptedChatRequested x => new SecretChatRequestedUpdate(x.Id, x.AccessHash, x.Date, x.AdminId, x.ParticipantId, x.GA, x.FolderId),
        EncryptedChatWaiting x => new SecretChatWaitingUpdate(x.Id, x.AccessHash, x.Date, x.AdminId, x.ParticipantId),
        EncryptedChat x => new SecretChatAcceptedUpdate(x.Id, x.AccessHash, x.Date, x.AdminId, x.ParticipantId, x.GAOrB, x.KeyFingerprint),
        EncryptedChatDiscarded x => new SecretChatDiscardedUpdate(x.Id, x.HistoryDeleted),
        EncryptedChatEmpty x => new SecretChatEmptyUpdate(x.Id),
    };

    private static InputEncryptedChat Peer(long id, long accessHash) => new() { ChatId = checked((int)id), AccessHash = accessHash };

    private static int Date(MessagesSentEncryptedMessageBase sent) => sent switch
    {
        MessagesSentEncryptedMessage simple => simple.Date,
        MessagesSentEncryptedFile file => file.Date,
    };
}
