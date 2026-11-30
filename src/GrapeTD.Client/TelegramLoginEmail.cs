using GrapeTD.Api.Schema;

namespace GrapeTD.Client;

/// <summary>Login email setup and change branches of the pinned Telegram layer.</summary>
public sealed partial class TelegramClient
{
    /// <summary>Sends a code to the login email address during a <see cref="SignInEmailSetupRequired"/> step.</summary>
    public ValueTask<AccountSentEmailCode> SendLoginEmailCodeAsync(string phoneNumber, string phoneCodeHash,
        string email, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneNumber);
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneCodeHash);
        ArgumentException.ThrowIfNullOrWhiteSpace(email);
        return Raw.InvokeFacadeAsync(new AccountSendVerifyEmailCode
        {
            Purpose = new EmailVerifyPurposeLoginSetup
            {
                PhoneNumber = phoneNumber,
                PhoneCodeHash = phoneCodeHash,
            },
            Email = email,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>
    /// Confirms the login email code. The returned step is the login code delivery to the new email
    /// address, so the normal <see cref="SignInAsync"/> continues the flow.
    /// </summary>
    public async ValueTask<SignInResult> VerifyLoginEmailAsync(string phoneNumber, string phoneCodeHash,
        string code, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneNumber);
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneCodeHash);
        ArgumentException.ThrowIfNullOrWhiteSpace(code);
        var verified = await Raw.InvokeFacadeAsync(new AccountVerifyEmail
        {
            Purpose = new EmailVerifyPurposeLoginSetup
            {
                PhoneNumber = phoneNumber,
                PhoneCodeHash = phoneCodeHash,
            },
            Verification = new EmailVerificationCode { Code = code },
        }, timeout, unknownRetries: 0, cancellationToken).ConfigureAwait(false);
        return verified switch
        {
            AccountEmailVerifiedLogin login => AuthorizationProjection.SignInStep(login.SentCode, phoneNumber),
            _ => throw new InvalidDataException("Telegram returned an account email result for a login email verification."),
        };
    }

    /// <summary>Asks Telegram to send the login code again after the user removed the login email.</summary>
    public async ValueTask<SignInResult> ResetLoginEmailAsync(string phoneNumber, string phoneCodeHash,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneNumber);
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneCodeHash);
        var sentCode = await Raw.InvokeFacadeAsync(new AuthResetLoginEmail
        {
            PhoneNumber = phoneNumber,
            PhoneCodeHash = phoneCodeHash,
        }, timeout, unknownRetries: 0, cancellationToken).ConfigureAwait(false);
        return AuthorizationProjection.SignInStep(sentCode, phoneNumber);
    }

    /// <summary>Sends a code to a new login email address from an authorized session.</summary>
    public ValueTask<AccountSentEmailCode> SendEmailChangeCodeAsync(string email, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(email);
        return Raw.InvokeFacadeAsync(new AccountSendVerifyEmailCode
        {
            Purpose = new EmailVerifyPurposeLoginChange(),
            Email = email,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Confirms the login email change code and returns the verified address.</summary>
    public async ValueTask<AccountEmailVerified> VerifyEmailChangeAsync(string code, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(code);
        var verified = await Raw.InvokeFacadeAsync(new AccountVerifyEmail
        {
            Purpose = new EmailVerifyPurposeLoginChange(),
            Verification = new EmailVerificationCode { Code = code },
        }, timeout, unknownRetries: 0, cancellationToken).ConfigureAwait(false);
        return verified switch
        {
            AccountEmailVerified changed => changed,
            _ => throw new InvalidDataException("Telegram returned a login email result for a login email change."),
        };
    }
}
