using GrapeTD.Api.Schema;

namespace GrapeTD.Client;

/// <summary>Login confirmations that depend on a platform or payment provider.</summary>
public sealed partial class TelegramClient
{
    /// <summary>
    /// Polls a paid Telegram login form. The caller obtains the form ID and pays outside this library;
    /// Telegram decides whether the payment is complete.
    /// </summary>
    public async ValueTask<SignInResult> CheckPaidAuthAsync(string phoneNumber, string phoneCodeHash, long formId,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneNumber);
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneCodeHash);
        var sentCode = await Raw.InvokeFacadeAsync(new AuthCheckPaidAuth
        {
            PhoneNumber = phoneNumber,
            PhoneCodeHash = phoneCodeHash,
            FormId = formId,
        }, timeout, unknownRetries: 0, cancellationToken).ConfigureAwait(false);
        return AuthorizationProjection.SignInStep(sentCode, phoneNumber);
    }

    /// <summary>Reports a missing login code together with the mobile network code, when known.</summary>
    public ValueTask<bool> ReportMissingCodeAsync(string phoneNumber, string phoneCodeHash, string mnc,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneNumber);
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneCodeHash);
        ArgumentNullException.ThrowIfNull(mnc);
        return Raw.InvokeFacadeAsync(new AuthReportMissingCode
        {
            PhoneNumber = phoneNumber,
            PhoneCodeHash = phoneCodeHash,
            Mnc = mnc,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>
    /// Requests the Firebase-delivered login code. Exactly one platform attestation token must be supplied:
    /// Android uses SafetyNet or Play Integrity, iOS uses the push secret.
    /// </summary>
    public ValueTask<bool> RequestFirebaseSmsAsync(string phoneNumber, string phoneCodeHash,
        string? safetyNetToken = null, string? playIntegrityToken = null, string? iosPushSecret = null,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneNumber);
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneCodeHash);
        if (string.IsNullOrWhiteSpace(safetyNetToken) && string.IsNullOrWhiteSpace(playIntegrityToken) &&
            string.IsNullOrWhiteSpace(iosPushSecret))
            throw new ArgumentException(
                "A SafetyNet token, a Play Integrity token or an iOS push secret is required.", nameof(safetyNetToken));
        return Raw.InvokeFacadeAsync(new AuthRequestFirebaseSms
        {
            PhoneNumber = phoneNumber,
            PhoneCodeHash = phoneCodeHash,
            SafetyNetToken = string.IsNullOrWhiteSpace(safetyNetToken) ? null : safetyNetToken,
            PlayIntegrityToken = string.IsNullOrWhiteSpace(playIntegrityToken) ? null : playIntegrityToken,
            IosPushSecret = string.IsNullOrWhiteSpace(iosPushSecret) ? null : iosPushSecret,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>
    /// Starts a passkey (WebAuthn) login and returns the platform challenge in <c>options</c>. The
    /// credential assertion is produced by the platform authenticator, not by this library.
    /// </summary>
    public ValueTask<AuthPasskeyLoginOptions> InitPasskeyLoginAsync(TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        var profile = Raw.Profile;
        return Raw.InvokeFacadeAsync(new AuthInitPasskeyLogin
        {
            ApiId = profile.ApiId,
            ApiHash = profile.ApiHash,
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    /// <summary>
    /// Completes a passkey login with an assertion from the platform authenticator. <paramref name="fromDcId"/>
    /// and <paramref name="fromAuthKeyId"/> identify the DC that issued the challenge when it is not this one.
    /// </summary>
    public async ValueTask<SignInResult> FinishPasskeyLoginAsync(InputPasskeyCredential credential,
        int? fromDcId = null, long? fromAuthKeyId = null, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(credential);
        if (fromDcId.HasValue != fromAuthKeyId.HasValue)
            throw new ArgumentException("A source DC and a source auth key ID must be supplied together.",
                nameof(fromDcId));
        if (fromDcId is int dc)
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(dc);
        var authorization = await Raw.InvokeFacadeAsync(new AuthFinishPasskeyLogin
        {
            Credential = credential,
            FromDcId = fromDcId,
            FromAuthKeyId = fromAuthKeyId,
        }, timeout, unknownRetries: 0, cancellationToken).ConfigureAwait(false);
        return AuthorizationProjection.SignInFrom(authorization);
    }

    /// <summary>
    /// Signs in with a web authorization token issued by Telegram Login. The token is a credential;
    /// it is not stored by this library.
    /// </summary>
    public async ValueTask<SignInResult> SignInWithWebTokenAsync(string webAuthToken, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(webAuthToken);
        var profile = Raw.Profile;
        var authorization = await Raw.InvokeFacadeAsync(new AuthImportWebTokenAuthorization
        {
            ApiId = profile.ApiId,
            ApiHash = profile.ApiHash,
            WebAuthToken = webAuthToken,
        }, timeout, unknownRetries: 0, cancellationToken).ConfigureAwait(false);
        return AuthorizationProjection.SignInFrom(authorization);
    }
}
