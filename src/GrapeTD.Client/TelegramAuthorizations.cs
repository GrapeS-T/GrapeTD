using GrapeTD.Api.Schema;

namespace GrapeTD.Client;

/// <summary>Authorization management, logout and phone number changes.</summary>
public sealed partial class TelegramClient
{
    /// <summary>Lists active sessions and the authorization TTL in days.</summary>
    public ValueTask<AccountAuthorizations> GetAuthorizationsAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountGetAuthorizations(), timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Terminates another session by its hash, or declines an unconfirmed one.</summary>
    public ValueTask<bool> ResetAuthorizationAsync(long hash, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfZero(hash);
        return Raw.InvokeFacadeAsync(new AccountResetAuthorization { Hash = hash }, timeout, unknownRetries: 0,
            cancellationToken);
    }

    /// <summary>Terminates every session except the current one.</summary>
    public ValueTask<bool> ResetOtherAuthorizationsAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AuthResetAuthorizations(), timeout, unknownRetries: 0, cancellationToken);

    /// <summary>
    /// Changes per-session settings. <paramref name="confirm"/> accepts a new unconfirmed session;
    /// <see cref="ConfirmAuthorizationAsync"/> and <see cref="DenyAuthorizationAsync"/> are shortcuts.
    /// </summary>
    public ValueTask<bool> ChangeAuthorizationSettingsAsync(long hash, bool? encryptedRequestsDisabled = null,
        bool? callRequestsDisabled = null, bool confirm = false, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfZero(hash);
        return Raw.InvokeFacadeAsync(new AccountChangeAuthorizationSettings
        {
            Hash = hash,
            EncryptedRequestsDisabled = encryptedRequestsDisabled,
            CallRequestsDisabled = callRequestsDisabled,
            Confirmed = confirm,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Confirms a new session that Telegram reported as unconfirmed.</summary>
    public ValueTask<bool> ConfirmAuthorizationAsync(long hash, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        ChangeAuthorizationSettingsAsync(hash, confirm: true, timeout: timeout, cancellationToken: cancellationToken);

    /// <summary>Declines a new unconfirmed session.</summary>
    public ValueTask<bool> DenyAuthorizationAsync(long hash, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        ResetAuthorizationAsync(hash, timeout, cancellationToken);

    /// <summary>Sets how long inactive sessions stay authorized, in days (1..365).</summary>
    public ValueTask<bool> SetAuthorizationTtlAsync(int days, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(days, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(days, 365);
        return Raw.InvokeFacadeAsync(new AccountSetAuthorizationTTL { AuthorizationTtlDays = days }, timeout,
            unknownRetries: 0, cancellationToken);
    }

    /// <summary>Lists websites logged in through Telegram Login.</summary>
    public ValueTask<AccountWebAuthorizations> GetWebAuthorizationsAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountGetWebAuthorizations(), timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Logs out one website session by its hash.</summary>
    public ValueTask<bool> ResetWebAuthorizationAsync(long hash, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfZero(hash);
        return Raw.InvokeFacadeAsync(new AccountResetWebAuthorization { Hash = hash }, timeout, unknownRetries: 0,
            cancellationToken);
    }

    /// <summary>Logs out every website session.</summary>
    public ValueTask<bool> ResetWebAuthorizationsAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountResetWebAuthorizations(), timeout, unknownRetries: 0, cancellationToken);

    /// <summary>
    /// Logs out on the server, clears the saved account snapshot and disposes the client; the instance
    /// cannot be reused afterwards. The returned future auth token may be supplied to a later login.
    /// </summary>
    public ValueTask<AuthLoggedOut> LogOutAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.LogOutAndForgetAsync(timeout, cancellationToken);

    /// <summary>Sends a code to a new phone number from an authorized session.</summary>
    public ValueTask<AuthSentCodeBase> SendChangePhoneCodeAsync(string phoneNumber, CodeSettings? settings = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneNumber);
        return Raw.InvokeFacadeAsync(new AccountSendChangePhoneCode
        {
            PhoneNumber = phoneNumber,
            Settings = settings ?? new CodeSettings(),
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Confirms the phone number change and returns the updated user.</summary>
    public ValueTask<UserBase> ChangePhoneAsync(string phoneNumber, string phoneCodeHash, string phoneCode,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneNumber);
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneCodeHash);
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneCode);
        return Raw.InvokeFacadeAsync(new AccountChangePhone
        {
            PhoneNumber = phoneNumber,
            PhoneCodeHash = phoneCodeHash,
            PhoneCode = phoneCode,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Sends a code for a phone confirmation link (<c>account.confirmPhone</c> flow).</summary>
    public ValueTask<AuthSentCodeBase> SendConfirmPhoneCodeAsync(string hash, CodeSettings? settings = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(hash);
        return Raw.InvokeFacadeAsync(new AccountSendConfirmPhoneCode
        {
            Hash = hash,
            Settings = settings ?? new CodeSettings(),
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Confirms a phone number using the hash from a confirmation link and the received code.</summary>
    public ValueTask<bool> ConfirmPhoneAsync(string phoneCodeHash, string phoneCode, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneCodeHash);
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneCode);
        return Raw.InvokeFacadeAsync(new AccountConfirmPhone
        {
            PhoneCodeHash = phoneCodeHash,
            PhoneCode = phoneCode,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Sends a verification code to a phone number that is not being changed.</summary>
    public ValueTask<AuthSentCodeBase> SendVerifyPhoneCodeAsync(string phoneNumber, CodeSettings? settings = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneNumber);
        return Raw.InvokeFacadeAsync(new AccountSendVerifyPhoneCode
        {
            PhoneNumber = phoneNumber,
            Settings = settings ?? new CodeSettings(),
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Verifies a phone number with the code from <see cref="SendVerifyPhoneCodeAsync"/>.</summary>
    public ValueTask<bool> VerifyPhoneAsync(string phoneNumber, string phoneCodeHash, string phoneCode,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneNumber);
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneCodeHash);
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneCode);
        return Raw.InvokeFacadeAsync(new AccountVerifyPhone
        {
            PhoneNumber = phoneNumber,
            PhoneCodeHash = phoneCodeHash,
            PhoneCode = phoneCode,
        }, timeout, unknownRetries: 0, cancellationToken);
    }
}
