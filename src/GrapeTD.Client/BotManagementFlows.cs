using GrapeTD.Api.Schema;

namespace GrapeTD.Client;

public sealed partial class TelegramClient
{
    /// <summary>Reads bot metadata. A retry re-reads the snapshot.</summary>
    public ValueTask<BotsBotInfo> GetBotInfoAsync(InputUserBase? bot = null, string languageCode = "",
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(languageCode);
        return Raw.InvokeFacadeAsync(new BotsGetBotInfo { Bot = bot, LangCode = languageCode },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Bot-owner: updates bot metadata for a language. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> SetBotInfoAsync(InputUserBase? bot = null, string? name = null, string? about = null,
        string? description = null, string languageCode = "", TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(languageCode);
        return Raw.InvokeFacadeAsync(new BotsSetBotInfo
        {
            Bot = bot,
            NameValue = name,
            About = about,
            Description = description,
            LangCode = languageCode,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Reads bot commands for a scope. A retry re-reads the snapshot.</summary>
    public ValueTask<BotCommand[]> GetBotCommandsAsync(BotCommandScopeBase scope, string languageCode = "",
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scope);
        ArgumentNullException.ThrowIfNull(languageCode);
        return Raw.InvokeFacadeAsync(new BotsGetBotCommands { Scope = scope, LangCode = languageCode },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Replaces bot commands for a scope. Repeating the same list is safe.</summary>
    public ValueTask<bool> SetBotCommandsAsync(BotCommandScopeBase scope, BotCommand[] commands,
        string languageCode = "", TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scope);
        ArgumentNullException.ThrowIfNull(commands);
        ArgumentNullException.ThrowIfNull(languageCode);
        return Raw.InvokeFacadeAsync(new BotsSetBotCommands
        {
            Scope = scope,
            Commands = commands,
            LangCode = languageCode,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Clears bot commands for a scope. Repeating the reset is safe.</summary>
    public ValueTask<bool> ResetBotCommandsAsync(BotCommandScopeBase scope, string languageCode = "",
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scope);
        ArgumentNullException.ThrowIfNull(languageCode);
        return Raw.InvokeFacadeAsync(new BotsResetBotCommands { Scope = scope, LangCode = languageCode },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads a bot menu button. A retry re-reads the snapshot.</summary>
    public ValueTask<BotMenuButtonBase> GetBotMenuButtonAsync(InputUserBase userId, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(userId);
        return Raw.InvokeFacadeAsync(new BotsGetBotMenuButton { UserId = userId },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Sets a bot menu button. Repeating the same button is safe.</summary>
    public ValueTask<bool> SetBotMenuButtonAsync(InputUserBase userId, BotMenuButtonBase button,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(userId);
        ArgumentNullException.ThrowIfNull(button);
        return Raw.InvokeFacadeAsync(new BotsSetBotMenuButton { UserId = userId, Button = button },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Bot-owner: sets default admin rights in channels. Repeating the same rights is safe.</summary>
    public ValueTask<bool> SetBotBroadcastDefaultAdminRightsAsync(ChatAdminRights rights, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(rights);
        return Raw.InvokeFacadeAsync(new BotsSetBotBroadcastDefaultAdminRights { AdminRights = rights },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Bot-owner: sets default admin rights in groups. Repeating the same rights is safe.</summary>
    public ValueTask<bool> SetBotGroupDefaultAdminRightsAsync(ChatAdminRights rights, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(rights);
        return Raw.InvokeFacadeAsync(new BotsSetBotGroupDefaultAdminRights { AdminRights = rights },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Checks whether a bot may message the current account. A retry re-reads the answer.</summary>
    public ValueTask<bool> CanBotSendMessageAsync(InputUserBase bot, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(bot);
        return Raw.InvokeFacadeAsync(new BotsCanSendMessage { Bot = bot },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Allows a bot to message the current account. An unknown outcome is not replayed.</summary>
    public ValueTask<UpdatesBase> AllowBotSendMessageAsync(InputUserBase bot, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(bot);
        return Raw.InvokeFacadeAsync(new BotsAllowSendMessage { Bot = bot },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Reads bots managed by the current account. A retry re-reads the snapshot.</summary>
    public ValueTask<UserBase[]> GetAdminedBotsAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new BotsGetAdminedBots(), timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Creates a bot owned by the current account. An unknown outcome is not replayed.</summary>
    public ValueTask<UserBase> CreateBotAsync(string name, string username, InputUserBase manager,
        bool viaDeeplink = false, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentException.ThrowIfNullOrWhiteSpace(username);
        ArgumentNullException.ThrowIfNull(manager);
        return Raw.InvokeFacadeAsync(new BotsCreateBot
        {
            NameValue = name,
            Username = username,
            ManagerId = manager,
            ViaDeeplink = viaDeeplink,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>
    /// Reads or revokes a bot token. Revocation is a mutation and is never replayed; a read-only export may be retried.
    /// </summary>
    public ValueTask<BotsExportedBotToken> ExportBotTokenAsync(InputUserBase bot, bool revoke = false,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(bot);
        return Raw.InvokeFacadeAsync(new BotsExportBotToken { Bot = bot, Revoke = revoke },
            timeout, unknownRetries: revoke ? 0 : 1, cancellationToken);
    }

    /// <summary>Adds a username to a managed bot. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> AddBotUsernameAsync(InputUserBase bot, string username, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(bot);
        ArgumentException.ThrowIfNullOrWhiteSpace(username);
        return Raw.InvokeFacadeAsync(new BotsAddUsername { Bot = bot, Username = username },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Removes a username from a managed bot. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> RemoveBotUsernameAsync(InputUserBase bot, string username, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(bot);
        ArgumentException.ThrowIfNullOrWhiteSpace(username);
        return Raw.InvokeFacadeAsync(new BotsRemoveUsername { Bot = bot, Username = username },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Enables or disables a bot username. Repeating the same value is safe.</summary>
    public ValueTask<bool> ToggleBotUsernameAsync(InputUserBase bot, string username, bool active,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(bot);
        ArgumentException.ThrowIfNullOrWhiteSpace(username);
        return Raw.InvokeFacadeAsync(new BotsToggleUsername
        {
            Bot = bot,
            Username = username,
            Active = active,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reorders bot usernames. Repeating the same order is safe.</summary>
    public ValueTask<bool> ReorderBotUsernamesAsync(InputUserBase bot, string[] order, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(bot);
        ArgumentNullException.ThrowIfNull(order);
        return Raw.InvokeFacadeAsync(new BotsReorderUsernames { Bot = bot, Order = order },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Checks a bot username. A retry re-reads the answer.</summary>
    public ValueTask<bool> CheckBotUsernameAsync(string username, bool additional = false, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(username);
        return Raw.InvokeFacadeAsync(new BotsCheckUsername { Username = username, Additional = additional },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads a bot's access settings. A retry re-reads the snapshot.</summary>
    public ValueTask<BotsAccessSettings> GetBotAccessSettingsAsync(InputUserBase bot, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(bot);
        return Raw.InvokeFacadeAsync(new BotsGetAccessSettings { Bot = bot },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Edits a bot's access settings. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> EditBotAccessSettingsAsync(InputUserBase bot, bool restricted,
        InputUserBase[]? addUsers = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(bot);
        return Raw.InvokeFacadeAsync(new BotsEditAccessSettings
        {
            Bot = bot,
            Restricted = restricted,
            AddUsers = addUsers,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Updates a bot's star-referral program. An unknown outcome is not replayed.</summary>
    public ValueTask<StarRefProgram> UpdateBotStarRefProgramAsync(InputUserBase bot, int commissionPermille,
        int? durationMonths = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(bot);
        if (commissionPermille is < 0 or > 1000)
            throw new ArgumentOutOfRangeException(nameof(commissionPermille));
        return Raw.InvokeFacadeAsync(new BotsUpdateStarRefProgram
        {
            Bot = bot,
            CommissionPermille = commissionPermille,
            DurationMonths = durationMonths,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Sets or removes custom verification of a peer. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> SetCustomVerificationAsync(InputPeerBase peer, bool enabled,
        InputUserBase? bot = null, TextWithEntities? description = null, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        return Raw.InvokeFacadeAsync(new BotsSetCustomVerification
        {
            Peer = peer,
            Enabled = enabled,
            Bot = bot,
            CustomDescription = description,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Reads bot preview metadata. A retry re-reads the snapshot.</summary>
    public ValueTask<BotsPreviewInfo> GetBotPreviewInfoAsync(InputUserBase bot, string languageCode = "",
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(bot);
        ArgumentNullException.ThrowIfNull(languageCode);
        return Raw.InvokeFacadeAsync(new BotsGetPreviewInfo { Bot = bot, LangCode = languageCode },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads bot preview media. A retry re-reads the snapshot.</summary>
    public ValueTask<BotPreviewMedia[]> GetBotPreviewMediasAsync(InputUserBase bot, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(bot);
        return Raw.InvokeFacadeAsync(new BotsGetPreviewMedias { Bot = bot },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Adds bot preview media. An unknown outcome is not replayed.</summary>
    public ValueTask<BotPreviewMedia> AddBotPreviewMediaAsync(InputUserBase bot, InputMediaBase media,
        string languageCode = "", TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(bot);
        ArgumentNullException.ThrowIfNull(media);
        ArgumentNullException.ThrowIfNull(languageCode);
        return Raw.InvokeFacadeAsync(new BotsAddPreviewMedia
        {
            Bot = bot,
            Media = media,
            LangCode = languageCode,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Replaces bot preview media. An unknown outcome is not replayed.</summary>
    public ValueTask<BotPreviewMedia> EditBotPreviewMediaAsync(InputUserBase bot, InputMediaBase media,
        InputMediaBase newMedia, string languageCode = "", TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(bot);
        ArgumentNullException.ThrowIfNull(media);
        ArgumentNullException.ThrowIfNull(newMedia);
        ArgumentNullException.ThrowIfNull(languageCode);
        return Raw.InvokeFacadeAsync(new BotsEditPreviewMedia
        {
            Bot = bot,
            Media = media,
            NewMedia = newMedia,
            LangCode = languageCode,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Deletes bot preview media. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> DeleteBotPreviewMediaAsync(InputUserBase bot, InputMediaBase[] media,
        string languageCode = "", TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(bot);
        ArgumentNullException.ThrowIfNull(media);
        ArgumentNullException.ThrowIfNull(languageCode);
        return Raw.InvokeFacadeAsync(new BotsDeletePreviewMedia
        {
            Bot = bot,
            Media = media,
            LangCode = languageCode,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Reorders bot preview media. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> ReorderBotPreviewMediaAsync(InputUserBase bot, InputMediaBase[] order,
        string languageCode = "", TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(bot);
        ArgumentNullException.ThrowIfNull(order);
        ArgumentNullException.ThrowIfNull(languageCode);
        return Raw.InvokeFacadeAsync(new BotsReorderPreviewMedias
        {
            Bot = bot,
            Order = order,
            LangCode = languageCode,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Reads popular mini apps. A retry reads a new page snapshot.</summary>
    public ValueTask<BotsPopularAppBots> GetPopularAppBotsAsync(string offset = "", int limit = 100,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(offset);
        if (limit is < 1 or > 100)
            throw new ArgumentOutOfRangeException(nameof(limit));
        return Raw.InvokeFacadeAsync(new BotsGetPopularAppBots { Offset = offset, Limit = limit },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads bots recommended for a bot. A retry re-reads the snapshot.</summary>
    public ValueTask<UsersUsersBase> GetBotRecommendationsAsync(InputUserBase bot, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(bot);
        return Raw.InvokeFacadeAsync(new BotsGetBotRecommendations { Bot = bot },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Checks bot file-download parameters. A retry re-reads the answer.</summary>
    public ValueTask<bool> CheckBotDownloadFileParamsAsync(InputUserBase bot, string fileName, string url,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(bot);
        ArgumentNullException.ThrowIfNull(fileName);
        ArgumentNullException.ThrowIfNull(url);
        return Raw.InvokeFacadeAsync(new BotsCheckDownloadFileParams
        {
            Bot = bot,
            FileName = fileName,
            Url = url,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>
    /// Calls a custom method of a mini app. The bot defines the effect; an unknown outcome is not replayed.
    /// </summary>
    public ValueTask<DataJSON> InvokeBotWebViewCustomMethodAsync(InputUserBase bot, string method, DataJSON parameters,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(bot);
        ArgumentException.ThrowIfNullOrWhiteSpace(method);
        ArgumentNullException.ThrowIfNull(parameters);
        return Raw.InvokeFacadeAsync(new BotsInvokeWebViewCustomMethod
        {
            Bot = bot,
            CustomMethod = method,
            Params = parameters,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Bot-side: sends a custom request payload. An unknown outcome is not replayed.</summary>
    public ValueTask<DataJSON> SendBotCustomRequestAsync(string method, DataJSON parameters,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(method);
        ArgumentNullException.ThrowIfNull(parameters);
        return Raw.InvokeFacadeAsync(new BotsSendCustomRequest
        {
            CustomMethod = method,
            Params = parameters,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Bot-side: asks the client for a web-view button. An unknown outcome is not replayed.</summary>
    public ValueTask<BotsRequestedButton> RequestWebViewButtonAsync(InputUserBase userId, KeyboardButton button,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(userId);
        ArgumentNullException.ThrowIfNull(button);
        return Raw.InvokeFacadeAsync(new BotsRequestWebViewButton { UserId = userId, Button = button },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Reads a web-view button requested by a bot. A retry re-reads the answer.</summary>
    public ValueTask<KeyboardButton> GetRequestedWebViewButtonAsync(InputUserBase bot, string requestId,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(bot);
        ArgumentException.ThrowIfNullOrWhiteSpace(requestId);
        return Raw.InvokeFacadeAsync(new BotsGetRequestedWebViewButton { Bot = bot, WebappReqId = requestId },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Bot-side: answers a webhook JSON query. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> AnswerBotWebhookQueryAsync(long queryId, DataJSON data, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(data);
        return Raw.InvokeFacadeAsync(new BotsAnswerWebhookJSONQuery { QueryId = queryId, Data = data },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Bot-side: sets a user's emoji status. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> UpdateUserEmojiStatusAsync(InputUserBase user, EmojiStatusBase status,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(status);
        return Raw.InvokeFacadeAsync(new BotsUpdateUserEmojiStatus { UserId = user, EmojiStatus = status },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Bot-owner: enables or disables user emoji-status management. Repeating the same value is safe.</summary>
    public ValueTask<bool> ToggleUserEmojiStatusPermissionAsync(InputUserBase bot, bool enabled,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(bot);
        return Raw.InvokeFacadeAsync(new BotsToggleUserEmojiStatusPermission { Bot = bot, Enabled = enabled },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Bot-side: returns a join-chat query result. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> SetJoinChatResultsAsync(long queryId, JoinChatBotResultBase result,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(result);
        return Raw.InvokeFacadeAsync(new BotsSetJoinChatResults { QueryId = queryId, Result = result },
            timeout, unknownRetries: 0, cancellationToken);
    }
}
