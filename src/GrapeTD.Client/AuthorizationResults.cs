using GrapeTD.Api.Schema;

namespace GrapeTD.Client;

/// <summary>The next step of a user authorization. The application inspects the variant instead of guessing.</summary>
public closed record class SignInResult;

/// <summary>
/// The session is authorized. <paramref name="FutureAuthToken"/> may be passed in <c>CodeSettings</c>
/// to skip a later code; <paramref name="SetupPasswordRequired"/> is Telegram's suggestion to enable 2FA.
/// </summary>
public sealed record class SignedIn(UserBase User, byte[]? FutureAuthToken = null,
    bool SetupPasswordRequired = false) : SignInResult;

/// <summary>The account uses a cloud password. Call <see cref="TelegramClient.SignInWithPasswordAsync"/>.</summary>
public sealed record class CloudPasswordRequired : SignInResult;

/// <summary>The phone is not registered. Call <see cref="TelegramClient.SignUpAsync"/>; the terms must be accepted first.</summary>
public sealed record class SignUpRequired(HelpTermsOfService? TermsOfService = null) : SignInResult;

/// <summary>A login code was sent. Ask the user for it, then call <see cref="TelegramClient.SignInAsync"/>.</summary>
public sealed record class SignInCodeSent(string PhoneNumber, AuthSentCode SentCode) : SignInResult;

/// <summary>
/// Telegram requires a login email. Call <see cref="TelegramClient.SendLoginEmailCodeAsync"/>, then
/// <see cref="TelegramClient.VerifyLoginEmailAsync"/>, or use the Google/Apple token overload.
/// </summary>
public sealed record class SignInEmailSetupRequired(string PhoneNumber, string PhoneCodeHash,
    bool AppleSigninAllowed, bool GoogleSigninAllowed) : SignInResult;

/// <summary>The account is only reachable through a paid Telegram Premium login form.</summary>
public sealed record class SignInPaymentRequired(string PhoneNumber, AuthSentCodePaymentRequired SentCode) : SignInResult;

/// <summary>A QR login token to display; <paramref name="LoginUrl"/> is the <c>tg://login?token=</c> URL.</summary>
public sealed record class QrLoginTokenIssued(AuthLoginToken Token, string LoginUrl) : SignInResult;

/// <summary>The scanned QR login needs the cloud password; submit it with the stated login DC.</summary>
public sealed record class QrLoginPasswordRequired(int LoginDcId) : SignInResult;
