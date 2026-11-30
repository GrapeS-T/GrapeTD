using GrapeTD.Api.Schema;
using GrapeTD.Crypto;
using GrapeTD.MtProto;

namespace GrapeTD.Client;

/// <summary>The outcome of a cloud password change.</summary>
public abstract record class PasswordChangeResult;

/// <summary>Telegram accepted the new password settings.</summary>
public sealed record class PasswordChanged : PasswordChangeResult;

/// <summary>
/// Telegram applied the new password but sent a code to the recovery email; confirm it with
/// <see cref="TelegramClient.ConfirmPasswordEmailAsync"/> to enable recovery.
/// </summary>
public sealed record class PasswordEmailConfirmationRequired(int CodeLength) : PasswordChangeResult;

/// <summary>Cloud password lifecycle: set, change, remove, settings, recovery email and the reset wait.</summary>
public sealed partial class TelegramClient
{
    /// <summary>Reads the cloud password state, including the hint and any pending reset date.</summary>
    public ValueTask<AccountPassword> GetCloudPasswordAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountGetPassword(), timeout, unknownRetries: 1, cancellationToken);

    /// <summary>Sets the first cloud password. Fails with <see cref="InvalidOperationException"/> when one exists.</summary>
    public ValueTask<PasswordChangeResult> EnablePasswordAsync(ReadOnlyMemory<char> newPassword, string hint,
        string? recoveryEmail = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        if (newPassword.IsEmpty)
            throw new ArgumentException("The new password must not be empty.", nameof(newPassword));
        ArgumentNullException.ThrowIfNull(hint);
        return UpdatePasswordAsync(ReadOnlyMemory<char>.Empty, requireExisting: false,
            state => BuildNewPasswordSettings(state, newPassword, hint, recoveryEmail), timeout, cancellationToken);
    }

    /// <summary>Replaces an existing cloud password. Fails with <see cref="InvalidOperationException"/> when none exists.</summary>
    public ValueTask<PasswordChangeResult> ChangePasswordAsync(ReadOnlyMemory<char> currentPassword,
        ReadOnlyMemory<char> newPassword, string hint, string? recoveryEmail = null, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        if (newPassword.IsEmpty)
            throw new ArgumentException("The new password must not be empty.", nameof(newPassword));
        ArgumentNullException.ThrowIfNull(hint);
        return UpdatePasswordAsync(currentPassword, requireExisting: true,
            state => BuildNewPasswordSettings(state, newPassword, hint, recoveryEmail), timeout, cancellationToken);
    }

    /// <summary>Removes the cloud password; the current password is required for the SRP proof.</summary>
    public ValueTask<PasswordChangeResult> RemovePasswordAsync(ReadOnlyMemory<char> currentPassword,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        UpdatePasswordAsync(currentPassword, requireExisting: true, _ => BuildRemovalSettings(), timeout,
            cancellationToken);

    /// <summary>Reads the recovery email configured for the cloud password.</summary>
    public async ValueTask<AccountPasswordSettings> GetPasswordSettingsAsync(ReadOnlyMemory<char> currentPassword,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        var budget = Raw.CreateBudget(timeout);
        for (int attempt = 0; ; ++attempt)
        {
            var state = await GetPasswordStateAsync(loginDcId: null, budget, cancellationToken).ConfigureAwait(false);
            if (!state.HasPassword)
                throw new InvalidOperationException("The account has no cloud password.");
            using var proof = CreatePasswordProof(state, currentPassword);
            try
            {
                return await Raw.InvokeFacadeAsync(new AccountGetPasswordSettings { Password = proof.Input },
                    budget.Remaining(), unknownRetries: 1, cancellationToken).ConfigureAwait(false);
            }
            catch (RpcErrorException error) when (attempt == 0 && error.ErrorType == "SRP_ID_INVALID")
            {
                // Refresh the server challenge; the deadline is shared by the loop.
            }
        }
    }

    /// <summary>Confirms the recovery email code sent after a password change.</summary>
    public ValueTask<bool> ConfirmPasswordEmailAsync(string code, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(code);
        return Raw.InvokeFacadeAsync(new AccountConfirmPasswordEmail { Code = code }, timeout, unknownRetries: 0,
            cancellationToken);
    }

    /// <summary>Requests another recovery email confirmation code.</summary>
    public ValueTask<bool> ResendPasswordEmailAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountResendPasswordEmail(), timeout, unknownRetries: 0, cancellationToken);

    /// <summary>Cancels the pending recovery email confirmation.</summary>
    public ValueTask<bool> CancelPasswordEmailAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountCancelPasswordEmail(), timeout, unknownRetries: 0, cancellationToken);

    /// <summary>Starts unauthenticated cloud password recovery and returns the masked email pattern.</summary>
    public ValueTask<AuthPasswordRecovery> RequestPasswordRecoveryAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AuthRequestPasswordRecovery(), timeout, unknownRetries: 0, cancellationToken);

    /// <summary>Checks a recovery code without consuming it.</summary>
    public ValueTask<bool> CheckRecoveryPasswordAsync(string code, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(code);
        return Raw.InvokeFacadeAsync(new AuthCheckRecoveryPassword { Code = code }, timeout, unknownRetries: 1,
            cancellationToken);
    }

    /// <summary>
    /// Completes recovery with the emailed code, optionally replacing the password, and authorizes this
    /// session. The new password verifier is derived locally from the server's <c>new_algo</c>.
    /// </summary>
    public async ValueTask<SignInResult> RecoverPasswordAsync(string code,
        ReadOnlyMemory<char>? newPassword = null, string? hint = null, string? recoveryEmail = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(code);
        if (newPassword is { Length: 0 })
            throw new ArgumentException("The new password must not be empty.", nameof(newPassword));
        if (newPassword is null && (hint is not null || recoveryEmail is not null))
            throw new ArgumentException("A hint or recovery email requires a new password.", nameof(newPassword));

        var budget = Raw.CreateBudget(timeout);
        AccountPasswordInputSettings? settings = null;
        if (newPassword is { } password)
        {
            var state = await Raw.InvokeFacadeAsync(new AccountGetPassword(), budget.Remaining(),
                unknownRetries: 1, cancellationToken).ConfigureAwait(false);
            RejectSecureValues(state);
            settings = BuildNewPasswordSettings(state, password, hint ?? string.Empty, recoveryEmail);
        }
        var authorization = await Raw.InvokeFacadeAsync(new AuthRecoverPassword
        {
            Code = code,
            NewSettings = settings,
        }, budget.Remaining(), unknownRetries: 0, cancellationToken).ConfigureAwait(false);
        return AuthorizationProjection.SignInFrom(authorization);
    }

    /// <summary>Starts the seven-day cloud password reset available from an authorized session.</summary>
    public ValueTask<AccountResetPasswordResultBase> RequestPasswordResetAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountResetPassword(), timeout, unknownRetries: 0, cancellationToken);

    /// <summary>Cancels a pending cloud password reset.</summary>
    public ValueTask<bool> DeclinePasswordResetAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        Raw.InvokeFacadeAsync(new AccountDeclinePasswordReset(), timeout, unknownRetries: 0, cancellationToken);

    private async ValueTask<PasswordChangeResult> UpdatePasswordAsync(ReadOnlyMemory<char> currentPassword,
        bool requireExisting, Func<AccountPassword, AccountPasswordInputSettings> build, TimeSpan? timeout,
        CancellationToken cancellationToken)
    {
        var budget = Raw.CreateBudget(timeout);
        for (int attempt = 0; ; ++attempt)
        {
            var state = await GetPasswordStateAsync(loginDcId: null, budget, cancellationToken).ConfigureAwait(false);
            if (state.HasPassword != requireExisting)
                throw new InvalidOperationException(requireExisting
                    ? "The account has no cloud password."
                    : "The account already has a cloud password.");
            RejectSecureValues(state);
            using var proof = CreatePasswordProof(state, currentPassword);
            var settings = build(state);
            try
            {
                _ = await Raw.InvokeFacadeAsync(new AccountUpdatePasswordSettings
                {
                    Password = proof.Input,
                    NewSettings = settings,
                }, budget.Remaining(), unknownRetries: 0, cancellationToken).ConfigureAwait(false);
                return new PasswordChanged();
            }
            catch (RpcErrorException error) when (attempt == 0 && error.ErrorType == "SRP_ID_INVALID")
            {
                // Refresh the server challenge; the proof and deadline are not reused.
            }
            catch (RpcErrorException error) when (AuthorizationProjection.TryEmailConfirmation(error.ErrorType, out int codeLength))
            {
                return new PasswordEmailConfirmationRequired(codeLength);
            }
        }
    }

    private static AccountPasswordInputSettings BuildNewPasswordSettings(AccountPassword state,
        ReadOnlyMemory<char> newPassword, string hint, string? recoveryEmail)
    {
        if (state.NewAlgo is not PasswordKdfAlgoSHA256SHA256PBKDF2HMACSHA512iter100000SHA256ModPow algorithm)
            throw new NotSupportedException("Telegram returned an unsupported cloud password algorithm for new passwords.");

        var verifier = CloudPasswordHash.Create(newPassword.Span, algorithm.G, algorithm.P, algorithm.Salt1,
            algorithm.Salt2);
        return new AccountPasswordInputSettings
        {
            NewAlgo = new PasswordKdfAlgoSHA256SHA256PBKDF2HMACSHA512iter100000SHA256ModPow
            {
                Salt1 = verifier.Salt1.ToArray(),
                Salt2 = algorithm.Salt2,
                G = algorithm.G,
                P = algorithm.P,
            },
            NewPasswordHash = verifier.Hash.ToArray(),
            Hint = hint,
            Email = string.IsNullOrWhiteSpace(recoveryEmail) ? null : recoveryEmail,
        };
    }

    /// <summary>
    /// Secure values are encrypted with the cloud password; changing it requires re-encrypting them,
    /// which belongs to the Secret Chats subsystem and is not implemented here.
    /// </summary>
    private static void RejectSecureValues(AccountPassword state)
    {
        if (state.HasSecureValues)
            throw new NotSupportedException(
                "The account stores secure values; changing the cloud password requires re-encrypting them, " +
                "which is not supported.");
    }

    /// <summary>Removal per <c>account.updatePasswordSettings</c>: unknown algorithm, empty hash, no hint.</summary>
    private static AccountPasswordInputSettings BuildRemovalSettings() => new()
    {
        NewAlgo = new PasswordKdfAlgoUnknown(),
        NewPasswordHash = [],
    };
}
