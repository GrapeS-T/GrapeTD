using GrapeTD.Api.Schema;

namespace GrapeTD.Client;

public sealed partial class TelegramClient
{
    /// <summary>Reads a mini-app descriptor. A retry re-reads the snapshot.</summary>
    public ValueTask<MessagesBotApp> GetBotAppAsync(InputBotAppBase app, long hash = 0, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(app);
        return Raw.InvokeFacadeAsync(new MessagesGetBotApp { App = app, Hash = hash },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>
    /// Requests a bot web view for a chat. The request creates a server-side web-view session, so an unknown
    /// outcome is not replayed. The URL is opened by the platform browser component.
    /// </summary>
    public ValueTask<WebViewResult> RequestWebViewAsync(InputPeerBase peer, InputUserBase bot, string platform,
        string? url = null, string? startParam = null, DataJSON? themeParams = null, bool fromBotMenu = false,
        bool silent = false, bool compact = false, bool fullscreen = false, InputReplyToBase? replyTo = null,
        InputPeerBase? sendAs = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(bot);
        ArgumentException.ThrowIfNullOrWhiteSpace(platform);
        return Raw.InvokeFacadeAsync(new MessagesRequestWebView
        {
            Peer = peer,
            Bot = bot,
            Platform = platform,
            Url = url,
            StartParam = startParam,
            ThemeParams = themeParams,
            FromBotMenu = fromBotMenu,
            Silent = silent,
            Compact = compact,
            Fullscreen = fullscreen,
            ReplyTo = replyTo,
            SendAs = sendAs,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>
    /// Requests the bot's main web view for a chat. An unknown outcome is not replayed.
    /// </summary>
    public ValueTask<WebViewResult> RequestMainWebViewAsync(InputPeerBase peer, InputUserBase bot, string platform,
        string? startParam = null, DataJSON? themeParams = null, bool compact = false, bool fullscreen = false,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(bot);
        ArgumentException.ThrowIfNullOrWhiteSpace(platform);
        return Raw.InvokeFacadeAsync(new MessagesRequestMainWebView
        {
            Peer = peer,
            Bot = bot,
            Platform = platform,
            StartParam = startParam,
            ThemeParams = themeParams,
            Compact = compact,
            Fullscreen = fullscreen,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>
    /// Requests a web view for a mini app. An unknown outcome is not replayed.
    /// </summary>
    public ValueTask<WebViewResult> RequestAppWebViewAsync(InputPeerBase peer, InputBotAppBase app, string platform,
        bool writeAllowed = false, bool compact = false, bool fullscreen = false, string? startParam = null,
        DataJSON? themeParams = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(app);
        ArgumentException.ThrowIfNullOrWhiteSpace(platform);
        return Raw.InvokeFacadeAsync(new MessagesRequestAppWebView
        {
            Peer = peer,
            App = app,
            Platform = platform,
            WriteAllowed = writeAllowed,
            Compact = compact,
            Fullscreen = fullscreen,
            StartParam = startParam,
            ThemeParams = themeParams,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>
    /// Requests a simple (no chat context) web view. An unknown outcome is not replayed.
    /// </summary>
    public ValueTask<WebViewResult> RequestSimpleWebViewAsync(InputUserBase bot, string platform, string? url = null,
        string? startParam = null, DataJSON? themeParams = null, bool compact = false, bool fullscreen = false,
        bool fromSwitchWebview = false, bool fromSideMenu = false, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(bot);
        ArgumentException.ThrowIfNullOrWhiteSpace(platform);
        return Raw.InvokeFacadeAsync(new MessagesRequestSimpleWebView
        {
            Bot = bot,
            Platform = platform,
            Url = url,
            StartParam = startParam,
            ThemeParams = themeParams,
            Compact = compact,
            Fullscreen = fullscreen,
            FromSwitchWebview = fromSwitchWebview,
            FromSideMenu = fromSideMenu,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Extends a web-view session. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> ProlongWebViewAsync(InputPeerBase peer, InputUserBase bot, long queryId,
        bool silent = false, InputReplyToBase? replyTo = null, InputPeerBase? sendAs = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(bot);
        return Raw.InvokeFacadeAsync(new MessagesProlongWebView
        {
            Peer = peer,
            Bot = bot,
            QueryId = queryId,
            Silent = silent,
            ReplyTo = replyTo,
            SendAs = sendAs,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>
    /// Sends web-view data to a bot. Pass the original random ID again only to resume the same submission;
    /// the request is retried once on an unknown outcome with that stable ID.
    /// </summary>
    public ValueTask<UpdatesBase> SendWebViewDataAsync(InputUserBase bot, string buttonText, string data,
        long? randomId = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(bot);
        ArgumentNullException.ThrowIfNull(buttonText);
        ArgumentNullException.ThrowIfNull(data);
        if (randomId == 0)
            throw new ArgumentOutOfRangeException(nameof(randomId));
        return Raw.InvokeFacadeAsync(new MessagesSendWebViewData
        {
            Bot = bot,
            ButtonText = buttonText,
            Data = data,
            RandomId = randomId ?? CreateRandomId(),
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Bot-side: returns a web-view result message. An unknown outcome is not replayed.</summary>
    public ValueTask<WebViewMessageSent> SendWebViewResultMessageAsync(string botQueryId,
        InputBotInlineResultBase result, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(botQueryId);
        ArgumentNullException.ThrowIfNull(result);
        return Raw.InvokeFacadeAsync(new MessagesSendWebViewResultMessage
        {
            BotQueryId = botQueryId,
            Result = result,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Reads installed attach-menu bots. A retry re-reads the snapshot.</summary>
    public ValueTask<AttachMenuBotsBase> GetAttachMenuBotsAsync(long hash = 0, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new MessagesGetAttachMenuBots { Hash = hash },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads one attach-menu bot. A retry re-reads the snapshot.</summary>
    public ValueTask<AttachMenuBotsBot> GetAttachMenuBotAsync(InputUserBase bot, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(bot);
        return Raw.InvokeFacadeAsync(new MessagesGetAttachMenuBot { Bot = bot },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Adds or removes a bot from the attach menu. Repeating the same value is safe.</summary>
    public ValueTask<bool> ToggleBotInAttachMenuAsync(InputUserBase bot, bool enabled, bool writeAllowed = false,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(bot);
        return Raw.InvokeFacadeAsync(new MessagesToggleBotInAttachMenu
        {
            Bot = bot,
            Enabled = enabled,
            WriteAllowed = writeAllowed,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads in-app browser settings. A retry re-reads the snapshot.</summary>
    public ValueTask<AccountWebBrowserSettingsBase> GetWebBrowserSettingsAsync(long hash = 0,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountGetWebBrowserSettings { Hash = hash },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Replaces in-app browser settings. Repeating the same values is safe.</summary>
    public ValueTask<AccountWebBrowserSettingsBase> UpdateWebBrowserSettingsAsync(bool openExternalBrowser,
        bool displayCloseButton, TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountUpdateWebBrowserSettings
        {
            OpenExternalBrowser = openExternalBrowser,
            DisplayCloseButton = displayCloseButton,
        }, timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Adds, edits or deletes a per-domain browser exception. An unknown outcome is not replayed.</summary>
    public ValueTask<UpdatesBase> ToggleWebBrowserSettingsExceptionAsync(string url, bool delete = false,
        bool? openExternalBrowser = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(url);
        return Raw.InvokeFacadeAsync(new AccountToggleWebBrowserSettingsException
        {
            Url = url,
            Delete = delete,
            OpenExternalBrowser = openExternalBrowser,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Deletes all per-domain browser exceptions. Repeating the deletion is safe.</summary>
    public ValueTask<AccountWebBrowserSettingsBase> DeleteWebBrowserSettingsExceptionsAsync(
        TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountDeleteWebBrowserSettingsExceptions(),
            timeout, unknownRetries: 1, cancellationToken);
}
