using GrapeTD.Api.Schema;

namespace GrapeTD.Client;

public sealed partial class TelegramClient
{
    /// <summary>
    /// Replaces business working hours; pass null to clear them. The account must have a business profile.
    /// An unknown outcome is not replayed.
    /// </summary>
    public ValueTask<bool> UpdateBusinessWorkHoursAsync(BusinessWorkHours? hours, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountUpdateBusinessWorkHours { BusinessWorkHours = hours },
            timeout, unknownRetries: 0, cancellationToken);

    /// <summary>Replaces the business location; both values null clear it. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> UpdateBusinessLocationAsync(InputGeoPointBase? geoPoint = null, string? address = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountUpdateBusinessLocation
        {
            GeoPoint = geoPoint,
            Address = address,
        }, timeout, unknownRetries: 0, cancellationToken);

    /// <summary>Replaces the business greeting; null clears it. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> UpdateBusinessGreetingAsync(InputBusinessGreetingMessage? message,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountUpdateBusinessGreetingMessage { Message = message },
            timeout, unknownRetries: 0, cancellationToken);

    /// <summary>Replaces the business away message; null clears it. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> UpdateBusinessAwayMessageAsync(InputBusinessAwayMessage? message,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountUpdateBusinessAwayMessage { Message = message },
            timeout, unknownRetries: 0, cancellationToken);

    /// <summary>Replaces the business introduction; null clears it. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> UpdateBusinessIntroAsync(InputBusinessIntro? intro, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountUpdateBusinessIntro { Intro = intro },
            timeout, unknownRetries: 0, cancellationToken);

    /// <summary>Reads bots connected to the business account. A retry re-reads the snapshot.</summary>
    public ValueTask<AccountConnectedBots> GetConnectedBotsAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountGetConnectedBots(), timeout, unknownRetries: 1, cancellationToken);

    /// <summary>
    /// Connects a business bot or replaces its rights and recipient scope. An unknown outcome is not replayed.
    /// </summary>
    public ValueTask<UpdatesBase> UpdateConnectedBotAsync(InputUserBase bot, InputBusinessBotRecipients recipients,
        BusinessBotRights? rights = null, bool deleted = false, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(bot);
        ArgumentNullException.ThrowIfNull(recipients);
        return Raw.InvokeFacadeAsync(new AccountUpdateConnectedBot
        {
            Bot = bot,
            Recipients = recipients,
            Rights = rights,
            Deleted = deleted,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>
    /// Disconnects a business bot. The schema still requires a recipient scope; an empty scope is sent and is
    /// ignored by the server when <c>deleted</c> is set. An unknown outcome is not replayed.
    /// </summary>
    public ValueTask<UpdatesBase> RemoveConnectedBotAsync(InputUserBase bot, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(bot);
        return Raw.InvokeFacadeAsync(new AccountUpdateConnectedBot
        {
            Bot = bot,
            Recipients = new InputBusinessBotRecipients(),
            Deleted = true,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Pauses or resumes a connected bot for one chat. Repeating the same value is safe.</summary>
    public ValueTask<bool> ToggleConnectedBotPausedAsync(InputPeerBase peer, bool paused, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        return Raw.InvokeFacadeAsync(new AccountToggleConnectedBotPaused { Peer = peer, Paused = paused },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Disables a connected bot for one chat. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> DisablePeerConnectedBotAsync(InputPeerBase peer, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        return Raw.InvokeFacadeAsync(new AccountDisablePeerConnectedBot { Peer = peer },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Reads a bot business connection. A retry re-reads the same updates.</summary>
    public ValueTask<UpdatesBase> GetBotBusinessConnectionAsync(string connectionId, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(connectionId);
        return Raw.InvokeFacadeAsync(new AccountGetBotBusinessConnection { ConnectionId = connectionId },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads business chat links. A retry re-reads the snapshot.</summary>
    public ValueTask<AccountBusinessChatLinks> GetBusinessChatLinksAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountGetBusinessChatLinks(), timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Creates a business chat link. An unknown outcome is not replayed.</summary>
    public ValueTask<BusinessChatLink> CreateBusinessChatLinkAsync(string message,
        MessageEntityBase[]? entities = null, string? title = null, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(message);
        return Raw.InvokeFacadeAsync(new AccountCreateBusinessChatLink
        {
            Link = new InputBusinessChatLink
            {
                Message = message,
                Entities = entities,
                Title = title,
            },
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Edits a business chat link. An unknown outcome is not replayed.</summary>
    public ValueTask<BusinessChatLink> EditBusinessChatLinkAsync(string slug, string message,
        MessageEntityBase[]? entities = null, string? title = null, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(slug);
        ArgumentException.ThrowIfNullOrWhiteSpace(message);
        return Raw.InvokeFacadeAsync(new AccountEditBusinessChatLink
        {
            Slug = slug,
            Link = new InputBusinessChatLink
            {
                Message = message,
                Entities = entities,
                Title = title,
            },
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Deletes a business chat link. Deleting an absent link is harmless.</summary>
    public ValueTask<bool> DeleteBusinessChatLinkAsync(string slug, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(slug);
        return Raw.InvokeFacadeAsync(new AccountDeleteBusinessChatLink { Slug = slug },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Resolves a business chat link. A retry re-reads the snapshot.</summary>
    public ValueTask<AccountResolvedBusinessChatLinks> ResolveBusinessChatLinkAsync(string slug,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(slug);
        return Raw.InvokeFacadeAsync(new AccountResolveBusinessChatLink { Slug = slug },
            timeout, unknownRetries: 1, cancellationToken);
    }
}
