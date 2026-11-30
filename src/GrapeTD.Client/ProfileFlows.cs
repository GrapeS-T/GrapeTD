using GrapeTD.Api.Schema;

namespace GrapeTD.Client;

/// <summary>Result of changing the account username.</summary>
public closed record class UsernameChangeResult;
/// <summary>The username passed the server check and was assigned.</summary>
public sealed record class UsernameChanged(UserBase User) : UsernameChangeResult;
/// <summary>The username is syntactically valid but unavailable.</summary>
public sealed record class UsernameUnavailable(string Username) : UsernameChangeResult;

public sealed partial class TelegramClient
{
    /// <summary>Reads the full profile of the current account. A retry re-reads the snapshot.</summary>
    public ValueTask<UsersUserFull> GetOwnProfileAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new UsersGetFullUser { Id = new InputUserSelf() },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads the full profile of a user. A retry re-reads the snapshot.</summary>
    public ValueTask<UsersUserFull> GetUserProfileAsync(InputUserBase user, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        return Raw.InvokeFacadeAsync(new UsersGetFullUser { Id = user },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads basic users by reference. A retry re-reads the snapshot.</summary>
    public ValueTask<UserBase[]> GetUsersAsync(InputUserBase[] users, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(users);
        return Raw.InvokeFacadeAsync(new UsersGetUsers { Id = users },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads the conditions required to contact users. A retry re-reads the snapshot.</summary>
    public ValueTask<RequirementToContactBase[]> GetContactRequirementsAsync(InputUserBase[] users,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(users);
        return Raw.InvokeFacadeAsync(new UsersGetRequirementsToContact { Id = users },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Updates the current account's name or bio. An unknown outcome is not replayed.</summary>
    public ValueTask<UserBase> UpdateProfileAsync(string? firstName = null, string? lastName = null,
        string? about = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        if (firstName is null && lastName is null && about is null)
            throw new ArgumentException("At least one profile field must be supplied.", nameof(firstName));
        return Raw.InvokeFacadeAsync(new AccountUpdateProfile
        {
            FirstName = firstName,
            LastName = lastName,
            About = about,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Checks username availability without changing it. A retry re-reads the answer.</summary>
    public ValueTask<bool> CheckUsernameAsync(string username, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ValidateUsername(username);
        return Raw.InvokeFacadeAsync(new AccountCheckUsername { Username = username },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Checks, then assigns a username. The assignment is never replayed after an unknown outcome.</summary>
    public async ValueTask<UsernameChangeResult> SetUsernameAsync(string username, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ValidateUsername(username);
        if (!await CheckUsernameAsync(username, timeout, cancellationToken).ConfigureAwait(false))
            return new UsernameUnavailable(username);
        var user = await Raw.InvokeFacadeAsync(new AccountUpdateUsername { Username = username },
            timeout, unknownRetries: 0, cancellationToken).ConfigureAwait(false);
        return new UsernameChanged(user);
    }

    /// <summary>Removes the account username. An unknown outcome is not replayed.</summary>
    public ValueTask<UserBase> ClearUsernameAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountUpdateUsername { Username = "" },
            timeout, unknownRetries: 0, cancellationToken);

    /// <summary>Sets or clears the birthday. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> UpdateBirthdayAsync(int day, int month, int? year = null, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        if (day is < 1 or > 31)
            throw new ArgumentOutOfRangeException(nameof(day));
        if (month is < 1 or > 12)
            throw new ArgumentOutOfRangeException(nameof(month));
        if (year is < 1900 or > 2100)
            throw new ArgumentOutOfRangeException(nameof(year));
        return Raw.InvokeFacadeAsync(new AccountUpdateBirthday
        {
            Birthday = new Birthday { Day = day, Month = month, Year = year },
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Removes the birthday. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> ClearBirthdayAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountUpdateBirthday(), timeout, unknownRetries: 0, cancellationToken);

    /// <summary>Sets the personal channel shown on the profile. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> SetPersonalChannelAsync(InputChannelBase channel, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(channel);
        return Raw.InvokeFacadeAsync(new AccountUpdatePersonalChannel { Channel = channel },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Removes the personal channel. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> ClearPersonalChannelAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountUpdatePersonalChannel { Channel = new InputChannelEmpty() },
            timeout, unknownRetries: 0, cancellationToken);

    /// <summary>Sets the profile or peer color. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> UpdateProfileColorAsync(PeerColorBase? color, bool forProfile = true,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountUpdateColor { Color = color, ForProfile = forProfile },
            timeout, unknownRetries: 0, cancellationToken);

    /// <summary>Sets an emoji status with an optional expiry. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> SetEmojiStatusAsync(long documentId, int? until = null, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(documentId);
        return Raw.InvokeFacadeAsync(new AccountUpdateEmojiStatus
        {
            EmojiStatus = new EmojiStatus { DocumentId = documentId, Until = until },
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Sets a collectible emoji status. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> SetCollectibleEmojiStatusAsync(long collectibleId, long documentId, int? until = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(collectibleId);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(documentId);
        return Raw.InvokeFacadeAsync(new AccountUpdateEmojiStatus
        {
            EmojiStatus = new EmojiStatusCollectible
            {
                CollectibleId = collectibleId,
                DocumentId = documentId,
                Until = until,
            },
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Clears the emoji status. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> ClearEmojiStatusAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountUpdateEmojiStatus { EmojiStatus = new EmojiStatusEmpty() },
            timeout, unknownRetries: 0, cancellationToken);

    /// <summary>Reads default emoji statuses. A retry re-reads the snapshot.</summary>
    public ValueTask<AccountEmojiStatusesBase> GetDefaultEmojiStatusesAsync(long hash = 0, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountGetDefaultEmojiStatuses { Hash = hash },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads recent emoji statuses. A retry re-reads the snapshot.</summary>
    public ValueTask<AccountEmojiStatusesBase> GetRecentEmojiStatusesAsync(long hash = 0, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountGetRecentEmojiStatuses { Hash = hash },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads collectible emoji statuses. A retry re-reads the snapshot.</summary>
    public ValueTask<AccountEmojiStatusesBase> GetCollectibleEmojiStatusesAsync(long hash = 0,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountGetCollectibleEmojiStatuses { Hash = hash },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Clears the recent emoji status history. An unknown outcome is not replayed.</summary>
    public ValueTask<bool> ClearRecentEmojiStatusesAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountClearRecentEmojiStatuses(), timeout, unknownRetries: 0, cancellationToken);

    /// <summary>Reads the account's sensitive-content setting. A retry re-reads the snapshot.</summary>
    public ValueTask<AccountContentSettings> GetContentSettingsAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountGetContentSettings(), timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Enables or disables sensitive content. Repeating the same value is safe.</summary>
    public ValueTask<bool> SetSensitiveContentEnabledAsync(bool enabled, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountSetContentSettings { SensitiveEnabled = enabled },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads one page of a user's profile photos. A retry reads a new page snapshot.</summary>
    public ValueTask<PhotosPhotosBase> GetProfilePhotosAsync(InputUserBase user, int offset = 0, long maxId = 0,
        int limit = 100, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (limit is < 1 or > 100)
            throw new ArgumentOutOfRangeException(nameof(limit));
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfNegative(maxId);
        return Raw.InvokeFacadeAsync(new PhotosGetUserPhotos
        {
            UserId = user,
            Offset = offset,
            MaxId = maxId,
            Limit = limit,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>
    /// Selects an already uploaded profile photo. Uploading a new file belongs to the media pipeline;
    /// use Raw for <c>photos.uploadProfilePhoto</c> after uploading. An unknown outcome is not replayed.
    /// </summary>
    public ValueTask<PhotosPhoto> SetProfilePhotoAsync(InputPhotoBase photo, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(photo);
        return Raw.InvokeFacadeAsync(new PhotosUpdateProfilePhoto { Id = photo },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Deletes profile photos. An unknown outcome is not replayed.</summary>
    public ValueTask<long[]> DeleteProfilePhotosAsync(InputPhotoBase[] photos, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(photos);
        return Raw.InvokeFacadeAsync(new PhotosDeletePhotos { Id = photos },
            timeout, unknownRetries: 0, cancellationToken);
    }

    private static void ValidateUsername(string username)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(username);
        if (username.StartsWith('@'))
            throw new ArgumentException("Pass the username without a leading '@'.", nameof(username));
    }

    /// <summary>Reorders the account's usernames. Repeating the same order is safe.</summary>
    public ValueTask<bool> ReorderUsernamesAsync(string[] order, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(order);
        return Raw.InvokeFacadeAsync(new AccountReorderUsernames { Order = order },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Enables or disables one of the account's usernames. Repeating the same value is safe.</summary>
    public ValueTask<bool> ToggleUsernameAsync(string username, bool active, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ValidateUsername(username);
        return Raw.InvokeFacadeAsync(new AccountToggleUsername { Username = username, Active = active },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Selects the main profile tab. Repeating the same tab is safe.</summary>
    public ValueTask<bool> SetMainProfileTabAsync(ProfileTabBase tab, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(tab);
        return Raw.InvokeFacadeAsync(new AccountSetMainProfileTab { Tab = tab },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads saved music IDs of the current account. A retry re-reads the snapshot.</summary>
    public ValueTask<AccountSavedMusicIdsBase> GetSavedMusicIdsAsync(long hash = 0, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountGetSavedMusicIds { Hash = hash },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads saved music of a user. A retry reads a new page snapshot.</summary>
    public ValueTask<UsersSavedMusicBase> GetSavedMusicAsync(InputUserBase user, int offset = 0, int limit = 100,
        long hash = 0, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (limit is < 1 or > 100)
            throw new ArgumentOutOfRangeException(nameof(limit));
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        return Raw.InvokeFacadeAsync(new UsersGetSavedMusic
        {
            Id = user,
            Offset = offset,
            Limit = limit,
            Hash = hash,
        }, timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Reads saved music by document ID. A retry re-reads the snapshot.</summary>
    public ValueTask<UsersSavedMusicBase> GetSavedMusicByIdAsync(InputUserBase user,
        InputDocumentBase[] documents, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(documents);
        return Raw.InvokeFacadeAsync(new UsersGetSavedMusicByID { Id = user, Documents = documents },
            timeout, unknownRetries: 1, cancellationToken);
    }

    /// <summary>Suggests a birthday to a user. An unknown outcome is not replayed.</summary>
    public ValueTask<UpdatesBase> SuggestBirthdayAsync(InputUserBase user, Birthday birthday,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(birthday);
        return Raw.InvokeFacadeAsync(new UsersSuggestBirthday { Id = user, Birthday = birthday },
            timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Reads emoji suitable for a profile photo. A retry re-reads the list.</summary>
    public ValueTask<EmojiListBase> GetDefaultProfilePhotoEmojisAsync(long hash = 0, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountGetDefaultProfilePhotoEmojis { Hash = hash },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads emoji suitable for a group photo. A retry re-reads the list.</summary>
    public ValueTask<EmojiListBase> GetDefaultGroupPhotoEmojisAsync(long hash = 0, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountGetDefaultGroupPhotoEmojis { Hash = hash },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads emoji suitable for a profile background. A retry re-reads the list.</summary>
    public ValueTask<EmojiListBase> GetDefaultBackgroundEmojisAsync(long hash = 0, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountGetDefaultBackgroundEmojis { Hash = hash },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads channel emoji statuses. A retry re-reads the snapshot.</summary>
    public ValueTask<AccountEmojiStatusesBase> GetChannelDefaultEmojiStatusesAsync(long hash = 0,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountGetChannelDefaultEmojiStatuses { Hash = hash },
            timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Reads emoji allowed as channel statuses. A retry re-reads the list.</summary>
    public ValueTask<EmojiListBase> GetChannelRestrictedStatusEmojisAsync(long hash = 0, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountGetChannelRestrictedStatusEmojis { Hash = hash },
            timeout, unknownRetries: 1, cancellationToken);
}
