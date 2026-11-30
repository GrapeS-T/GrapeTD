using GrapeTD.Api.Schema;

namespace GrapeTD.Client;

public sealed partial class TelegramClient
{
    /// <summary>Reads notification settings for a peer scope. A retry re-reads the snapshot.</summary>
    public ValueTask<PeerNotifySettings> GetNotifySettingsAsync(InputNotifyPeerBase peer, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        return Raw.InvokeFacadeAsync(new AccountGetNotifySettings { Peer = peer },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Replaces notification settings for a peer scope. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> UpdateNotifySettingsAsync(InputNotifyPeerBase peer, InputPeerNotifySettings settings,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(peer);
        ArgumentNullException.ThrowIfNull(settings);
        return Raw.InvokeFacadeAsync(new AccountUpdateNotifySettings { Peer = peer, Settings = settings },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Restores default notification settings. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> ResetNotifySettingsAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountResetNotifySettings(), timeout, unknownRetries: 0, cancellationToken);

    /// <summary>
    /// Reads peers whose notification settings differ from the defaults. A retry re-reads the same update set;
    /// applying the returned updates twice is harmless.
    /// </summary>
    public ValueTask<UpdatesBase> GetNotifyExceptionsAsync(InputNotifyPeerBase? peer = null,
        bool compareSound = false, bool compareStories = false, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountGetNotifyExceptions
        {
            Peer = peer,
            CompareSound = compareSound,
            CompareStories = compareStories,
        }, timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads reaction notification settings. A retry re-reads the snapshot.</summary>
    public ValueTask<ReactionsNotifySettings> GetReactionsNotifySettingsAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountGetReactionsNotifySettings(), timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Replaces reaction notification settings. An unknown outcome is not replayed.</summary>
    public ValueTask<ReactionsNotifySettings> SetReactionsNotifySettingsAsync(ReactionsNotifySettings settings,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);
        return Raw.InvokeFacadeAsync(new AccountSetReactionsNotifySettings { Settings = settings },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Reads whether contact sign-up notifications are silent. A retry re-reads the answer.</summary>
    public ValueTask<bool> GetContactSignUpNotificationAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountGetContactSignUpNotification(), timeout, unknownRetries: 1,
            cancellationToken);

    /// <summary>Sets the contact sign-up notification mode. Repeating the same value is safe.</summary>
    public ValueTask<bool> SetContactSignUpNotificationAsync(bool silent, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountSetContactSignUpNotification { Silent = silent },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads saved notification ringtones. A retry re-reads the snapshot.</summary>
    public ValueTask<AccountSavedRingtonesBase> GetSavedRingtonesAsync(long hash = 0, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountGetSavedRingtones { Hash = hash },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Saves or removes a notification ringtone. Repeating the same value is safe.</summary>
    public ValueTask<AccountSavedRingtoneBase> SaveRingtoneAsync(InputDocumentBase document, bool unsave = false,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(document);
        return Raw.InvokeFacadeAsync(new AccountSaveRingtone { Id = document, Unsave = unsave },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>
    /// Uploads a notification ringtone. The file must already be available through the media pipeline;
    /// an unknown outcome is not replayed.
    /// </summary>
    public ValueTask<DocumentBase> UploadRingtoneAsync(InputFileBase file, string fileName, string mimeType,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(file);
        ArgumentException.ThrowIfNullOrWhiteSpace(fileName);
        ArgumentException.ThrowIfNullOrWhiteSpace(mimeType);
        return Raw.InvokeFacadeAsync(new AccountUploadRingtone
        {
            File = file,
            FileName = fileName,
            MimeType = mimeType,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Enables or disables sponsored messages. Repeating the same value is safe.</summary>
    public ValueTask<bool> ToggleSponsoredMessagesAsync(bool enabled, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountToggleSponsoredMessages { Enabled = enabled },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads paid-message revenue for a user. A retry re-reads the snapshot.</summary>
    public ValueTask<AccountPaidMessagesRevenue> GetPaidMessagesRevenueAsync(InputUserBase user,
        InputPeerBase? parentPeer = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        return Raw.InvokeFacadeAsync(new AccountGetPaidMessagesRevenue
        {
            UserId = user,
            ParentPeer = parentPeer,
        }, timeout, unknownRetries: 1, cancellationToken);
    }
}
