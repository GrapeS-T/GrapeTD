using System.Security.Cryptography;
using GrapeTD.Api.Schema;
using GrapeTD.Crypto;
using GrapeTD.MtProto;

namespace GrapeTD.Client;

public closed record class SignInResult;
public sealed record class SignedIn(UserBase User) : SignInResult;
public sealed record class CloudPasswordRequired : SignInResult;
public sealed record class SignUpRequired : SignInResult;

public sealed partial class TelegramClient
{
    /// <summary>Starts user authorization; this call does not retry after an unknown outcome.</summary>
    public ValueTask<AuthSentCodeBase> SendCodeAsync(string phoneNumber, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneNumber);
        var profile = Raw.Profile;
        return Raw.InvokeFacadeAsync(new AuthSendCode
        {
            PhoneNumber = phoneNumber,
            ApiId = profile.ApiId,
            ApiHash = profile.ApiHash,
            Settings = new CodeSettings(),
        }, timeout, unknownRetries: 0, cancellationToken);
    }

    public async ValueTask<SignInResult> SignInAsync(string phoneNumber, string phoneCodeHash, string code,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneNumber);
        ArgumentException.ThrowIfNullOrWhiteSpace(phoneCodeHash);
        ArgumentException.ThrowIfNullOrWhiteSpace(code);
        try
        {
            var authorization = await Raw.InvokeFacadeAsync(new AuthSignIn
            {
                PhoneNumber = phoneNumber,
                PhoneCodeHash = phoneCodeHash,
                PhoneCode = code,
            }, timeout, unknownRetries: 0, cancellationToken).ConfigureAwait(false);
            return SignInFrom(authorization);
        }
        catch (RpcErrorException error) when (error.ErrorType == "SESSION_PASSWORD_NEEDED")
        {
            return new CloudPasswordRequired();
        }
    }

    /// <summary>Computes and sends a cloud password proof. The password is not persisted or sent.</summary>
    public async ValueTask<SignInResult> SignInWithPasswordAsync(ReadOnlyMemory<char> password,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        var budget = Raw.CreateBudget(timeout);
        for (int attempt = 0; ; ++attempt)
        {
            var state = await Raw.InvokeFacadeAsync(new AccountGetPassword(), budget.Remaining(), unknownRetries: 1,
                cancellationToken).ConfigureAwait(false);
            if (!state.HasPassword)
            {
                return SignInFrom(await Raw.InvokeFacadeAsync(new AuthCheckPassword { Password = new InputCheckPasswordEmpty() },
                    budget.Remaining(), unknownRetries: 0, cancellationToken).ConfigureAwait(false));
            }
            if (state.CurrentAlgo is not PasswordKdfAlgoSHA256SHA256PBKDF2HMACSHA512iter100000SHA256ModPow algorithm ||
                state.SrpB is null || state.SrpId is not long srpId)
                throw new NotSupportedException("Telegram returned an unsupported cloud password algorithm.");

            cancellationToken.ThrowIfCancellationRequested();
            var parameters = new SrpParameters(algorithm.G, algorithm.P, algorithm.Salt1, algorithm.Salt2, state.SrpB, srpId);
            var proof = Srp.ComputeProof(password.Span, parameters);
            try
            {
                var authorization = await Raw.InvokeFacadeAsync(new AuthCheckPassword
                {
                    Password = new InputCheckPasswordSRP { SrpId = proof.SrpId, A = proof.A, M1 = proof.M1 },
                }, budget.Remaining(), unknownRetries: 0, cancellationToken).ConfigureAwait(false);
                return SignInFrom(authorization);
            }
            catch (RpcErrorException error) when (attempt == 0 && error.ErrorType == "SRP_ID_INVALID")
            {
                // Refresh the server challenge. Do not reuse the proof or reset the deadline.
            }
            finally
            {
                CryptographicOperations.ZeroMemory(proof.A);
                CryptographicOperations.ZeroMemory(proof.M1);
            }
        }
    }

    private static SignInResult SignInFrom(AuthAuthorizationBase authorization) => authorization switch
    {
        AuthAuthorization signedIn => new SignedIn(signedIn.User),
        AuthAuthorizationSignUpRequired => new SignUpRequired(),
    };
}
