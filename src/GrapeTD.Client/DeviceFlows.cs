using GrapeTD.Api.Schema;

namespace GrapeTD.Client;

public sealed partial class TelegramClient
{
    /// <summary>Reads automatic media download settings for all network classes. A retry re-reads them.</summary>
    public ValueTask<AccountAutoDownloadSettings> GetAutoDownloadSettingsAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountGetAutoDownloadSettings(), timeout, unknownRetries: 1, cancellationToken);

    /// <summary>
    /// Replaces auto-download settings for one network class. Repeating the same payload is safe.
    /// </summary>
    public ValueTask<bool> SaveAutoDownloadSettingsAsync(AutoDownloadSettings settings, bool low = false,
        bool high = false, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);
        return Raw.InvokeFacadeAsync(new AccountSaveAutoDownloadSettings
        {
            Settings = settings,
            Low = low,
            High = high,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads automatic saved-gift settings. A retry re-reads the snapshot.</summary>
    public ValueTask<AccountAutoSaveSettings> GetAutoSaveSettingsAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountGetAutoSaveSettings(), timeout, unknownRetries: 1, cancellationToken);

    /// <summary>
    /// Replaces auto-save settings globally or for one peer. Repeating the same payload is safe.
    /// </summary>
    public ValueTask<bool> SaveAutoSaveSettingsAsync(AutoSaveSettings settings, InputPeerBase? peer = null,
        bool users = false, bool chats = false, bool broadcasts = false, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);
        return Raw.InvokeFacadeAsync(new AccountSaveAutoSaveSettings
        {
            Settings = settings,
            Peer = peer,
            Users = users,
            Chats = chats,
            Broadcasts = broadcasts,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Deletes per-peer auto-save exceptions. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> DeleteAutoSaveExceptionsAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountDeleteAutoSaveExceptions(), timeout, unknownRetries: 0, cancellationToken);

    /// <summary>
    /// Registers a push token for this account. The same token identifies the same device, so a retry is safe.
    /// The secret is supplied by the push provider and is not logged or persisted by the client.
    /// </summary>
    public ValueTask<bool> RegisterPushDeviceAsync(int tokenType, string token, byte[]? secret = null,
        bool noMuted = false, bool appSandbox = false, long[]? otherUids = null, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(tokenType);
        ArgumentException.ThrowIfNullOrWhiteSpace(token);
        return Raw.InvokeFacadeAsync(new AccountRegisterDevice
        {
            TokenType = tokenType,
            Token = token,
            Secret = secret ?? [],
            NoMuted = noMuted,
            AppSandbox = appSandbox,
            OtherUids = otherUids ?? [],
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Removes a push token. Removing an absent token is harmless, so a retry is safe.</summary>
    public ValueTask<bool> UnregisterPushDeviceAsync(int tokenType, string token, long[]? otherUids = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(tokenType);
        ArgumentException.ThrowIfNullOrWhiteSpace(token);
        return Raw.InvokeFacadeAsync(new AccountUnregisterDevice
        {
            TokenType = tokenType,
            Token = token,
            OtherUids = otherUids ?? [],
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Sets the local passcode lock period. Repeating the same period is safe.</summary>
    public ValueTask<bool> SetDeviceLockPeriodAsync(int periodSeconds, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(periodSeconds);
        return Raw.InvokeFacadeAsync(new AccountUpdateDeviceLocked { Period = periodSeconds },
            timeout, unknownRetries: 1, cancellationToken);
    }
}
