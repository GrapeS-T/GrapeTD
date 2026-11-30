using System.Security.Cryptography;
using GrapeTD.Api.Schema;
using GrapeTD.Crypto;
using GrapeTD.MtProto;

namespace GrapeTD.Client;

public sealed partial class TelegramClient
{
    /// <summary>Whether the current home DC holds a Telegram user authorization.</summary>
    public bool IsAuthorized => Raw.IsAuthorized;

    /// <summary>Starts user authorization; this call does not retry after an unknown outcome.</summary>
    public ValueTask<AuthSentCodeBase> SendCodeAsync(string phoneNumber, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        SendCodeAsync(phoneNumber, new CodeSettings(), timeout, cancellationToken);

    /// <summary>Starts user authorization with explicit code settings, for example stored future auth tokens.</summary>
    public ValueTask<AuthSentCodeBase> SendCodeAsync(string phoneNumber, CodeSettings settings,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneNumber);
        ArgumentNullException.ThrowIfNull(settings);
        return SendCodeCoreAsync(phoneNumber, settings, timeout, cancellationToken);
    }

    /// <summary>Starts user authorization and returns the typed next step, including email setup and payment.</summary>
    public async ValueTask<SignInResult> BeginSignInAsync(string phoneNumber, CodeSettings? settings = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneNumber);
        var sentCode = await SendCodeCoreAsync(phoneNumber, settings ?? new CodeSettings(), timeout, cancellationToken)
            .ConfigureAwait(false);
        return AuthorizationProjection.SignInStep(sentCode, phoneNumber);
    }

    private ValueTask<AuthSentCodeBase> SendCodeCoreAsync(string phoneNumber, CodeSettings settings,
        TimeSpan? timeout, CancellationToken cancellationToken)
    {
        var profile = Raw.Profile;
        return Raw.InvokeFacadeAsync(new AuthSendCode
        {
            PhoneNumber = phoneNumber,
            ApiId = profile.ApiId,
            ApiHash = profile.ApiHash,
            Settings = settings,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Submits the login code; returns the next step, including a cloud password request.</summary>
    public ValueTask<SignInResult> SignInAsync(string phoneNumber, string phoneCodeHash, string code,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(code);
        return SignInCoreAsync(phoneNumber, phoneCodeHash, code, emailVerification: null, timeout, cancellationToken);
    }

    /// <summary>Submits an email verification code or Google/Apple token instead of a phone code.</summary>
    public ValueTask<SignInResult> SignInWithEmailVerificationAsync(string phoneNumber, string phoneCodeHash,
        EmailVerificationBase emailVerification, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(emailVerification);
        return SignInCoreAsync(phoneNumber, phoneCodeHash, phoneCode: null, emailVerification, timeout, cancellationToken);
    }

    /// <summary>Logs in with a Google ID token when Telegram offered that email login option.</summary>
    public ValueTask<SignInResult> SignInWithGoogleAsync(string phoneNumber, string phoneCodeHash, string idToken,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(idToken);
        return SignInWithEmailVerificationAsync(phoneNumber, phoneCodeHash,
            new EmailVerificationGoogle { Token = idToken }, timeout, cancellationToken);
    }

    /// <summary>Logs in with an Apple identity token when Telegram offered that email login option.</summary>
    public ValueTask<SignInResult> SignInWithAppleAsync(string phoneNumber, string phoneCodeHash, string idToken,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(idToken);
        return SignInWithEmailVerificationAsync(phoneNumber, phoneCodeHash,
            new EmailVerificationApple { Token = idToken }, timeout, cancellationToken);
    }

    private async ValueTask<SignInResult> SignInCoreAsync(string phoneNumber, string phoneCodeHash,
        string? phoneCode, EmailVerificationBase? emailVerification, TimeSpan? timeout,
        CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneNumber);
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneCodeHash);
        try
        {
            var authorization = await Raw.InvokeFacadeAsync(new AuthSignIn
            {
                PhoneNumber = phoneNumber,
                PhoneCodeHash = phoneCodeHash,
                PhoneCode = phoneCode,
                EmailVerification = emailVerification,
            }, timeout, unknownRetries: 0, cancellationToken).ConfigureAwait(false);
            return AuthorizationProjection.SignInFrom(authorization);
        }
        catch (RpcErrorException error) when (error.ErrorType == "SESSION_PASSWORD_NEEDED")
        {
            return new CloudPasswordRequired();
        }
    }

    /// <summary>Completes a pending sign-up after <see cref="SignUpRequired"/>.</summary>
    public async ValueTask<SignInResult> SignUpAsync(string phoneNumber, string phoneCodeHash, string firstName,
        string lastName, bool noJoinedNotifications = false, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneNumber);
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneCodeHash);
        ArgumentException.ThrowIfNullOrWhiteSpace(firstName);
        ArgumentNullException.ThrowIfNull(lastName);
        var authorization = await Raw.InvokeFacadeAsync(new AuthSignUp
        {
            PhoneNumber = phoneNumber,
            PhoneCodeHash = phoneCodeHash,
            FirstName = firstName,
            LastName = lastName,
            NoJoinedNotifications = noJoinedNotifications,
        }, timeout, unknownRetries: 0, cancellationToken).ConfigureAwait(false);
        return AuthorizationProjection.SignInFrom(authorization);
    }

    /// <summary>
    /// Requests another login code and returns the typed next step; Telegram may throttle or upgrade
    /// the delivery channel, and the reason is optional.
    /// </summary>
    public async ValueTask<SignInResult> ResendCodeAsync(string phoneNumber, string phoneCodeHash,
        string? reason = null, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneNumber);
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneCodeHash);
        var sentCode = await Raw.InvokeFacadeAsync(new AuthResendCode
        {
            PhoneNumber = phoneNumber,
            PhoneCodeHash = phoneCodeHash,
            Reason = string.IsNullOrWhiteSpace(reason) ? null : reason,
        }, timeout, unknownRetries: 0, cancellationToken).ConfigureAwait(false);
        return AuthorizationProjection.SignInStep(sentCode, phoneNumber);
    }

    /// <summary>Cancels a pending login code, for example when the user edits the phone number.</summary>
    public ValueTask<bool> CancelCodeAsync(string phoneNumber, string phoneCodeHash, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneNumber);
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneCodeHash);
        return Raw.InvokeFacadeAsync(new AuthCancelCode
        {
            PhoneNumber = phoneNumber,
            PhoneCodeHash = phoneCodeHash,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>Signs in a bot account with its bot token; this is not a user authorization flow.</summary>
    public async ValueTask<SignInResult> SignInAsBotAsync(string botAuthToken, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(botAuthToken);
        var profile = Raw.Profile;
        var authorization = await Raw.InvokeFacadeAsync(new AuthImportBotAuthorization
        {
            ApiId = profile.ApiId,
            ApiHash = profile.ApiHash,
            BotAuthToken = botAuthToken,
        }, timeout, unknownRetries: 0, cancellationToken).ConfigureAwait(false);
        return AuthorizationProjection.SignInFrom(authorization);
    }

    /// <summary>Computes and sends a cloud password proof. The password is not persisted or sent.</summary>
    public ValueTask<SignInResult> SignInWithPasswordAsync(ReadOnlyMemory<char> password,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default) =>
        CheckCloudPasswordAsync(password, loginDcId: null, timeout, cancellationToken);

    /// <summary>
    /// Completes a cloud password challenge on the DC that established the authorization, as required
    /// after a QR login migrated to the account's DC.
    /// </summary>
    public ValueTask<SignInResult> SignInWithPasswordAsync(ReadOnlyMemory<char> password, int loginDcId,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(loginDcId);
        return CheckCloudPasswordAsync(password, loginDcId, timeout, cancellationToken);
    }

    private async ValueTask<SignInResult> CheckCloudPasswordAsync(ReadOnlyMemory<char> password, int? loginDcId,
        TimeSpan? timeout, CancellationToken cancellationToken)
    {
        var budget = Raw.CreateBudget(timeout);
        for (int attempt = 0; ; ++attempt)
        {
            var state = await GetPasswordStateAsync(loginDcId, budget, cancellationToken).ConfigureAwait(false);
            using var proof = CreatePasswordProof(state, password);
            try
            {
                var authorization = await CheckPasswordAsync(proof.Input, loginDcId, budget, cancellationToken)
                    .ConfigureAwait(false);
                return AuthorizationProjection.SignInFrom(authorization);
            }
            catch (RpcErrorException error) when (attempt == 0 && error.ErrorType == "SRP_ID_INVALID")
            {
                // Refresh the server challenge. Do not reuse the proof or reset the deadline.
            }
        }
    }

    /// <summary>Reads the cloud password state on the current or a login DC.</summary>
    private ValueTask<AccountPassword> GetPasswordStateAsync(int? loginDcId, RpcBudget budget,
        CancellationToken cancellationToken) =>
        loginDcId is int dc
            ? Raw.InvokeOnLoginDcAsync(new AccountGetPassword(), dc, budget.Remaining(), unknownRetries: 1, cancellationToken)
            : Raw.InvokeFacadeAsync(new AccountGetPassword(), budget.Remaining(), unknownRetries: 1, cancellationToken);

    /// <summary>Sends <c>auth.checkPassword</c> and adopts the login DC after a migrated QR authorization.</summary>
    private async ValueTask<AuthAuthorizationBase> CheckPasswordAsync(InputCheckPasswordSRPBase password,
        int? loginDcId, RpcBudget budget, CancellationToken cancellationToken)
    {
        var authorization = loginDcId is int dc
            ? await Raw.InvokeOnLoginDcAsync(new AuthCheckPassword { Password = password }, dc, budget.Remaining(),
                unknownRetries: 0, cancellationToken).ConfigureAwait(false)
            : await Raw.InvokeFacadeAsync(new AuthCheckPassword { Password = password }, budget.Remaining(),
                unknownRetries: 0, cancellationToken).ConfigureAwait(false);
        if (loginDcId is int adopted && authorization is AuthAuthorization)
            Raw.AdoptHomeDc(adopted);
        return authorization;
    }

    /// <summary>Builds the SRP input for one challenge; the returned value zeroes A and M1 when disposed.</summary>
    private static PasswordProof CreatePasswordProof(AccountPassword state, ReadOnlyMemory<char> password)
    {
        if (!state.HasPassword)
            return new PasswordProof(new InputCheckPasswordEmpty(), a: null, m1: null);
        if (state.CurrentAlgo is not PasswordKdfAlgoSHA256SHA256PBKDF2HMACSHA512iter100000SHA256ModPow algorithm ||
            state.SrpB is null || state.SrpId is not long srpId)
            throw new NotSupportedException("Telegram returned an unsupported cloud password algorithm.");

        var parameters = new SrpParameters(algorithm.G, algorithm.P, algorithm.Salt1, algorithm.Salt2,
            state.SrpB, srpId);
        var proof = Srp.ComputeProof(password.Span, parameters);
        return new PasswordProof(new InputCheckPasswordSRP
        {
            SrpId = proof.SrpId,
            A = proof.A,
            M1 = proof.M1,
        }, proof.A, proof.M1);
    }

    private sealed class PasswordProof(InputCheckPasswordSRPBase input, byte[]? a, byte[]? m1) : IDisposable
    {
        internal InputCheckPasswordSRPBase Input { get; } = input;

        public void Dispose()
        {
            if (a is not null)
                CryptographicOperations.ZeroMemory(a);
            if (m1 is not null)
                CryptographicOperations.ZeroMemory(m1);
        }
    }
}
