using System.Buffers.Text;
using System.Globalization;
using GrapeTD.Api.Schema;

namespace GrapeTD.Client;

/// <summary>Pure projections from pinned-layer authorization results to typed facade steps.</summary>
internal static class AuthorizationProjection
{
    /// <summary>Local bound for a QR login token; the Telegram token is a few hundred bytes.</summary>
    internal const int MaxQrTokenBytes = 4096;

    internal static SignInResult SignInFrom(AuthAuthorizationBase authorization) => authorization switch
    {
        AuthAuthorization signedIn => new SignedIn(signedIn.User, signedIn.FutureAuthToken,
            signedIn.SetupPasswordRequired),
        AuthAuthorizationSignUpRequired required => new SignUpRequired(required.TermsOfService),
    };

    internal static SignInResult SignInStep(AuthSentCodeBase sentCode, string phoneNumber) => sentCode switch
    {
        AuthSentCode { Type: AuthSentCodeTypeSetUpEmailRequired setup } sent =>
            new SignInEmailSetupRequired(phoneNumber, sent.PhoneCodeHash, setup.AppleSigninAllowed,
                setup.GoogleSigninAllowed),
        AuthSentCode sent => new SignInCodeSent(phoneNumber, sent),
        AuthSentCodeSuccess success => SignInFrom(success.Authorization),
        AuthSentCodePaymentRequired required => new SignInPaymentRequired(phoneNumber, required),
    };

    /// <summary>Formats a QR login token as the <c>tg://login?token=</c> URL to display.</summary>
    internal static string BuildQrLoginUrl(ReadOnlySpan<byte> token) =>
        "tg://login?token=" + Base64Url.EncodeToString(token);

    /// <summary>Parses a <c>tg://login?token=</c> URL and rejects any other form.</summary>
    internal static byte[] DecodeQrLoginUrl(string loginUrl)
    {
        if (!Uri.TryCreate(loginUrl.Trim(), UriKind.Absolute, out var uri) ||
            !uri.Scheme.Equals("tg", StringComparison.OrdinalIgnoreCase) ||
            !uri.Host.Equals("login", StringComparison.OrdinalIgnoreCase) ||
            uri.AbsolutePath is not ("" or "/") || uri.UserInfo.Length != 0 || uri.Fragment.Length != 0)
            throw new FormatException("A Telegram QR login URL must have the form tg://login?token=<base64url>.");

        string? encoded = null;
        foreach (string pair in uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int separator = pair.IndexOf('=');
            string name = separator < 0 ? pair : pair[..separator];
            if (name != "token")
                throw new FormatException("The Telegram QR login URL contains an unknown parameter.");
            if (encoded is not null)
                throw new FormatException("The Telegram QR login URL contains more than one token.");
            encoded = Uri.UnescapeDataString(separator < 0 ? string.Empty : pair[(separator + 1)..]);
        }
        if (string.IsNullOrEmpty(encoded))
            throw new FormatException("The Telegram QR login URL has no token.");
        if (encoded.Length > 2 * MaxQrTokenBytes)
            throw new FormatException("The Telegram QR login token is too large.");

        byte[] token = Base64Url.DecodeFromChars(encoded);
        if (token.Length is 0 or > MaxQrTokenBytes)
            throw new FormatException($"The Telegram QR login token must be 1..{MaxQrTokenBytes} bytes.");
        return token;
    }

    /// <summary>Parses the <c>EMAIL_UNCONFIRMED_&lt;length&gt;</c> error that follows a password change.</summary>
    internal static bool TryEmailConfirmation(string errorType, out int codeLength)
    {
        const string prefix = "EMAIL_UNCONFIRMED_";
        codeLength = 0;
        if (!errorType.StartsWith(prefix, StringComparison.Ordinal))
            return false;
        return int.TryParse(errorType.AsSpan(prefix.Length), NumberStyles.None, CultureInfo.InvariantCulture,
            out codeLength) && codeLength > 0;
    }
}
