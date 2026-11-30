using GrapeTD.Api.Schema;
using GrapeTD.Client;
using GrapeTD.Crypto;

namespace GrapeTD.Tests;

/// <summary>
/// Vectors for the new cloud-password verifier (gotd's published <c>TestSRP_NewHash</c> value), the
/// <c>tg://login?token=</c> format and the typed authorization projections.
/// </summary>
public static class AuthorizationVectors
{
    public static void Run()
    {
        CheckNewPasswordVerifier();
        CheckQrLoginUrl();
        CheckEmailConfirmationError();
        CheckSignInSteps();
        CheckSignInFrom();
    }

    private static void CheckNewPasswordVerifier()
    {
        byte[] prefix = Hex(VerifierSalt1);
        byte[] salt2 = Hex(VerifierSalt2);
        byte[] added = new byte[CloudPasswordVerifier.AddedSaltBytes];
        var verifier = CloudPasswordHash.Create("newPassword", 3, Hex(DhPrime), prefix, salt2, added);

        byte[] expectedSalt1 = new byte[prefix.Length + added.Length];
        prefix.CopyTo(expectedSalt1, 0);
        Require(verifier.Salt1.Span.SequenceEqual(expectedSalt1), "New password salt1 is not prefix | added salt.");
        Require(verifier.Hash.Span.SequenceEqual(Hex(PublishedVerifier)),
            "Published new-password verifier vector failed.");

        var first = CloudPasswordHash.Create("correct horse battery staple", 3, Hex(DhPrime), prefix, salt2);
        var second = CloudPasswordHash.Create("correct horse battery staple", 3, Hex(DhPrime), prefix, salt2);
        Require(first.Salt1.Length == prefix.Length + CloudPasswordVerifier.AddedSaltBytes,
            "Random verifier salt1 has an invalid size.");
        Require(first.Hash.Length == CloudPasswordVerifier.VerifierBytes, "Random verifier has an invalid size.");
        Require(!first.Salt1.Span.SequenceEqual(second.Salt1.Span), "Two verifiers reused the added salt.");

        RequireThrows<ArgumentException>(
            () => CloudPasswordHash.Create("x", 3, Hex(DhPrime), new byte[SrpParameters.MaxSaltBytes - 31], salt2),
            "Oversized new_algo.salt1 was accepted.");
        RequireThrows<ArgumentException>(
            () => CloudPasswordHash.Create("x", 3, Hex(DhPrime), prefix, new byte[SrpParameters.MaxSaltBytes + 1]),
            "Oversized new_algo.salt2 was accepted.");
        RequireThrows<ArgumentException>(
            () => CloudPasswordHash.Create(new string('a', Srp.MaxPasswordBytes + 1), 3, Hex(DhPrime), prefix, salt2),
            "Oversized new password was accepted.");
    }

    private static void CheckQrLoginUrl()
    {
        byte[] token = [1, 2, 3];
        string url = AuthorizationProjection.BuildQrLoginUrl(token);
        Require(url == "tg://login?token=AQID", "QR login URL has an unexpected form.");
        Require(AuthorizationProjection.DecodeQrLoginUrl(url).AsSpan().SequenceEqual(token),
            "QR login URL did not round-trip.");

        byte[] binary = [0xFB, 0xFF, 0x00, 0x10];
        Require(AuthorizationProjection.DecodeQrLoginUrl(AuthorizationProjection.BuildQrLoginUrl(binary))
            .AsSpan().SequenceEqual(binary), "Base64url token did not round-trip.");

        RequireThrows<FormatException>(
            () => AuthorizationProjection.DecodeQrLoginUrl("https://t.me/login?token=AQID"),
            "An HTTPS login URL was accepted.");
        RequireThrows<FormatException>(
            () => AuthorizationProjection.DecodeQrLoginUrl("tg://other?token=AQID"),
            "A non-login Telegram URL was accepted.");
        RequireThrows<FormatException>(
            () => AuthorizationProjection.DecodeQrLoginUrl("tg://login?token=AQID&extra=1"),
            "An unknown login URL parameter was accepted.");
        RequireThrows<FormatException>(
            () => AuthorizationProjection.DecodeQrLoginUrl("tg://login?token=AQID&token=AQID"),
            "A duplicate login token was accepted.");
        RequireThrows<FormatException>(
            () => AuthorizationProjection.DecodeQrLoginUrl("tg://login"), "A URL without a token was accepted.");
        RequireThrows<FormatException>(
            () => AuthorizationProjection.DecodeQrLoginUrl("tg://login?token=%%%"),
            "An invalid base64url token was accepted.");
        RequireThrows<FormatException>(
            () => AuthorizationProjection.DecodeQrLoginUrl("tg://login?token=AQID#fragment"),
            "A URL with a fragment was accepted.");
    }

    private static void CheckEmailConfirmationError()
    {
        Require(AuthorizationProjection.TryEmailConfirmation("EMAIL_UNCONFIRMED_6", out int length) && length == 6,
            "EMAIL_UNCONFIRMED_6 was not parsed.");
        Require(!AuthorizationProjection.TryEmailConfirmation("EMAIL_UNCONFIRMED_0", out _),
            "A zero confirmation code length was accepted.");
        Require(!AuthorizationProjection.TryEmailConfirmation("EMAIL_UNCONFIRMED_", out _),
            "An empty confirmation code length was accepted.");
        Require(!AuthorizationProjection.TryEmailConfirmation("EMAIL_UNCONFIRMED_6X", out _),
            "A non-numeric confirmation code length was accepted.");
        Require(!AuthorizationProjection.TryEmailConfirmation("EMAIL_UNCONFIRMED", out _),
            "A prefix without a separator was accepted.");
        Require(!AuthorizationProjection.TryEmailConfirmation("PASSWORD_HASH_INVALID", out _),
            "An unrelated RPC error was treated as an email confirmation.");
    }

    private static void CheckSignInSteps()
    {
        var setup = new AuthSentCode
        {
            Type = new AuthSentCodeTypeSetUpEmailRequired { GoogleSigninAllowed = true },
            PhoneCodeHash = "setup-hash",
        };
        var setupStep = AuthorizationProjection.SignInStep(setup, "+100") as SignInEmailSetupRequired;
        Require(setupStep is { PhoneNumber: "+100", PhoneCodeHash: "setup-hash", AppleSigninAllowed: false, GoogleSigninAllowed: true },
            "A login email setup step was not projected.");

        var sms = new AuthSentCode
        {
            Type = new AuthSentCodeTypeSms { Length = 5 },
            PhoneCodeHash = "sms-hash",
        };
        Require(AuthorizationProjection.SignInStep(sms, "+100") is SignInCodeSent
            { PhoneNumber: "+100", SentCode.PhoneCodeHash: "sms-hash" }, "A code delivery step was not projected.");

        var payment = new AuthSentCodePaymentRequired
        {
            PhoneCodeHash = "paid-hash",
            StoreProduct = "product",
            Currency = "USD",
            Amount = 100,
        };
        Require(AuthorizationProjection.SignInStep(payment, "+100") is SignInPaymentRequired
            { PhoneNumber: "+100", SentCode.PhoneCodeHash: "paid-hash" }, "A paid login step was not projected.");

        var success = new AuthSentCodeSuccess
        {
            Authorization = new AuthAuthorization { User = new UserEmpty { Id = 7 } },
        };
        var signedIn = AuthorizationProjection.SignInStep(success, "+100") as SignedIn;
        Require(signedIn is { User: UserEmpty { Id: 7 }, FutureAuthToken: null, SetupPasswordRequired: false },
            "An authorized sent-code was not projected.");
    }

    private static void CheckSignInFrom()
    {
        byte[] futureToken = [4, 5, 6];
        var authorized = new AuthAuthorization
        {
            User = new UserEmpty { Id = 9 },
            FutureAuthToken = futureToken,
            SetupPasswordRequired = true,
        };
        Require(AuthorizationProjection.SignInFrom(authorized) is SignedIn
            { User: UserEmpty { Id: 9 }, FutureAuthToken: [4, 5, 6], SetupPasswordRequired: true },
            "An authorization result lost its user, future auth token or setup-password flag.");

        var signUp = new AuthAuthorizationSignUpRequired
        {
            TermsOfService = new HelpTermsOfService { Id = new DataJSON { Data = "{\"id\":1}" }, Text = "terms" },
        };
        Require(AuthorizationProjection.SignInFrom(signUp) is SignUpRequired { TermsOfService.Text: "terms" },
            "A sign-up required result lost its terms of service.");
    }

    private static byte[] Hex(string value) =>
        Convert.FromHexString(value.Replace(" ", string.Empty).Replace("\n", string.Empty).Replace("\r", string.Empty));

    private static void Require(bool condition, string message)
    {
        if (!condition)
            throw new Exception(message);
    }

    private static void RequireThrows<T>(Action action, string message) where T : Exception
    {
        try
        {
            action();
        }
        catch (T)
        {
            return;
        }
        catch (Exception error)
        {
            throw new Exception($"{message} (got {error.GetType().Name})", error);
        }
        throw new Exception(message);
    }

    private const string VerifierSalt1 = "E6C8957DDF988D48";
    private const string VerifierSalt2 = "9F6344822B096CFF87EFA426F57857B6";

    private const string PublishedVerifier = """
        186AC18DCC5790BF6BBA21BD958D375EE5481AF0029E9BD7A9C68EC926BD5196
        D81F8CD8B58EE06C8A10ADEACC7F56E819FF514825DEB15B1FADEC6AAE17A244
        CB23488D17349CD4261A8BA4DA7B9C2CE5C40014DD9E362750ACF3AC89B8B8F5
        C618F0B6A572C38FFF3A554D8818A0B8E7B6015E1836128A1E4E2D5CF9971D1D
        D048AA181D861152EAE71553962680632387B89AC1865FDED7C8C3DAA64ED38D
        C25036663FA0CF7748C52EA19C187E70A752A8053E409D4894218A429393D033
        82E41E50B7415B3B8AD092FD0790F88D894E84DCA78F47F4218937D7AA99D88C
        87C09BCB8DA890E535026623CEA6FC8B3D25DB70CB42AAA48323927D87A8FCF1
        """;

    private const string DhPrime = """
        C71CAEB9C6B1C9048E6C522F70F13F73980D40238E3E21C14934D037563D930F
        48198A0AA7C14058229493D22530F4DBFA336F6E0AC925139543AED44CCE7C37
        20FD51F69458705AC68CD4FE6B6B13ABDC9746512969328454F18FAF8C595F64
        2477FE96BB2A941D5BCD1D4AC8CC49880708FA9B378E3C4F3A9060BEE67CF9A4
        A4A695811051907E162753B56B0F6B410DBA74D8A84B2A14B3144E0EF1284754
        FD17ED950D5965B4B9DD46582DB1178D169C6BC465B0D6FF9CA3928FEF5B9AE4
        E418FC15E83EBEA0F87FA9FF5EED70050DED2849F47BF959D956850CE929851F
        0D8115F635B105EE2E4E15D04B2454BF6F4FADF034B10403119CD8E3B92FCC5B
        """;
}
