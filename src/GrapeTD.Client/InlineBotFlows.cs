using GrapeTD.Api.Schema;

namespace GrapeTD.Client;

public sealed partial class TelegramClient
{
    /// <summary>Queries an inline bot. A retry re-reads the same query results.</summary>
    public ValueTask<MessagesBotResults> QueryInlineBotAsync(InputUserBase bot, InputPeerBase peer, string query,
        string offset = "", InputGeoPointBase? geoPoint = null, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(bot);
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(offset);
        return Raw.InvokeFacadeAsync(new MessagesGetInlineBotResults
        {
            Bot = bot,
            Peer = peer,
            Query = query,
            Offset = offset,
            GeoPoint = geoPoint,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>
    /// Sends a chosen inline result. Pass the original random ID again only to resume the same message;
    /// the request is retried once on an unknown outcome with that stable ID, like <c>SendMessageAsync</c>.
    /// </summary>
    public ValueTask<UpdatesBase> SendInlineBotResultAsync(InputPeerBase peer, long queryId, string resultId,
        long? randomId = null, InputReplyToBase? replyTo = null, bool silent = false, bool background = false,
        bool clearDraft = false, bool hideVia = false, int? scheduleDate = null, InputPeerBase? sendAs = null,
        InputQuickReplyShortcutBase? quickReplyShortcut = null, long? allowPaidStars = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentException.ThrowIfNullOrWhiteSpace(resultId);
        if (randomId == 0)
            throw new ArgumentOutOfRangeException(nameof(randomId));
        return Raw.InvokeFacadeAsync(new MessagesSendInlineBotResult
        {
            Peer = peer,
            QueryId = queryId,
            Id = resultId,
            RandomId = randomId ?? CreateRandomId(),
            ReplyTo = replyTo,
            Silent = silent,
            Background = background,
            ClearDraft = clearDraft,
            HideVia = hideVia,
            ScheduleDate = scheduleDate,
            SendAs = sendAs,
            QuickReplyShortcut = quickReplyShortcut,
            AllowPaidStars = allowPaidStars,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Saves an inline result for later use. An unknown outcome is not replayed.</summary>
    public ValueTask<MessagesBotPreparedInlineMessage> SavePreparedInlineResultAsync(
        InputBotInlineResultBase result, InputUserBase userId, InlineQueryPeerTypeBase[]? peerTypes = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(result);
        ArgumentNullException.ThrowIfNull(userId);
        return Raw.InvokeFacadeAsync(new MessagesSavePreparedInlineMessage
        {
            Result = result,
            UserId = userId,
            PeerTypes = peerTypes,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Reads a prepared inline result. A retry re-reads the snapshot.</summary>
    public ValueTask<MessagesPreparedInlineMessage> GetPreparedInlineResultAsync(InputUserBase bot, string id,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(bot);
        ArgumentException.ThrowIfNullOrWhiteSpace(id);
        return Raw.InvokeFacadeAsync(new MessagesGetPreparedInlineMessage { Bot = bot, Id = id },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>
    /// Presses a bot callback button. The bot may perform side effects, so an unknown outcome is not replayed;
    /// use the original data again only when the user repeats the action.
    /// </summary>
    public ValueTask<MessagesBotCallbackAnswer> PressBotCallbackAsync(InputPeerBase peer, int messageId,
        byte[]? data = null, bool game = false, InputCheckPasswordSRPBase? password = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(messageId);
        return Raw.InvokeFacadeAsync(new MessagesGetBotCallbackAnswer
        {
            Peer = peer,
            MsgId = messageId,
            Data = data,
            Game = game,
            Password = password,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Bot-side: answers a callback query. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> AnswerBotCallbackAsync(long queryId, string? message = null, string? url = null,
        bool alert = false, int cacheTime = 0, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        if (cacheTime < 0)
            throw new ArgumentOutOfRangeException(nameof(cacheTime));
        return Raw.InvokeFacadeAsync(new MessagesSetBotCallbackAnswer
        {
            QueryId = queryId,
            Message = message,
            Url = url,
            Alert = alert,
            CacheTime = cacheTime,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>
    /// Requests URL authorization data for a login button or link. A retry re-reads the same challenge.
    /// </summary>
    public ValueTask<UrlAuthResultBase> RequestUrlAuthAsync(InputPeerBase? peer = null, int? messageId = null,
        int? buttonId = null, string? url = null, string? inAppOrigin = null, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ValidateUrlAuthTarget(peer, messageId, buttonId, url);
        return Raw.InvokeFacadeAsync(new MessagesRequestUrlAuth
        {
            Peer = peer,
            MsgId = messageId,
            ButtonId = buttonId,
            Url = url,
            InAppOrigin = inAppOrigin,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>
    /// Accepts a URL authorization request. The external site receives the login; an unknown outcome is not replayed.
    /// </summary>
    public ValueTask<UrlAuthResultBase> AcceptUrlAuthAsync(bool writeAllowed = false,
        bool sharePhoneNumber = false, InputPeerBase? peer = null, int? messageId = null, int? buttonId = null,
        string? url = null, string? matchCode = null, InputTonConnectOauthSession? tonConnectSession = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ValidateUrlAuthTarget(peer, messageId, buttonId, url);
        return Raw.InvokeFacadeAsync(new MessagesAcceptUrlAuth
        {
            WriteAllowed = writeAllowed,
            SharePhoneNumber = sharePhoneNumber,
            Peer = peer,
            MsgId = messageId,
            ButtonId = buttonId,
            Url = url,
            MatchCode = matchCode,
            TonconnectSession = tonConnectSession,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    private static void ValidateUrlAuthTarget(InputPeerBase? peer, int? messageId, int? buttonId, string? url)
    {
        bool button = peer is not null || messageId.HasValue || buttonId.HasValue;
        if (button && (url is not null || peer is null || messageId is not > 0 || buttonId is not >= 0))
            throw new ArgumentException("A login button requires peer, message ID and button ID without a URL.");
        if (!button)
            ArgumentException.ThrowIfNullOrWhiteSpace(url);
    }

    /// <summary>Declines a URL authorization request. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> DeclineUrlAuthAsync(string url, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(url);
        return Raw.InvokeFacadeAsync(new MessagesDeclineUrlAuth { Url = url },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Checks a URL authorization match code. A retry re-reads the answer.</summary>
    public ValueTask<bool> CheckUrlAuthMatchCodeAsync(string url, string matchCode, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(url);
        ArgumentException.ThrowIfNullOrWhiteSpace(matchCode);
        return Raw.InvokeFacadeAsync(new MessagesCheckUrlAuthMatchCode { Url = url, MatchCode = matchCode },
            timeout, unknownRetries: 1, cancellationToken);
    }
}
