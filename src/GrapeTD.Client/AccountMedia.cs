using System.Security.Cryptography;
using GrapeTD.Api.Schema;

namespace GrapeTD.Client;

/// <summary>The result of a media RPC together with the DC that served it.</summary>
internal readonly record struct MediaInvokeResult<TResult>(TResult Result, int DcId);

public sealed partial class RawAccountClient
{
    /// <summary>
    /// Invokes one media RPC on an explicit DC or the current home DC. The call uses a media-role
    /// session, follows <c>FILE_MIGRATE_X</c> without changing the home DC, and never falls back to a
    /// CDN endpoint. An indeterminate outcome is reported, not replayed; the caller may re-read.
    /// </summary>
    internal async ValueTask<MediaInvokeResult<TResult>> InvokeMediaAsync<TResult>(IApiMethod<TResult> method,
        int? dcId, TimeSpan? timeout, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(method);
        if (dcId is { } explicitDc)
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(explicitDc);
        _calls.Enter();
        try
        {
            var budget = CreateBudget(timeout);
            using var deadline = new CancellationTokenSource(budget.Remaining(), _options.TimeProvider);
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token, cancellationToken);
            await AwaitInitializationAsync(deadline, cancellationToken, stop.Token).ConfigureAwait(false);
            int dc = dcId ?? HomeDcId;
            await TransferAuthorizationAsync(HomeDcId, dc, budget, stop.Token).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            _ = budget.Remaining();
            long id = Interlocked.Increment(ref _operationId);
            byte[] body = EncodeMethod(method);
            try
            {
                var (result, servedDc) = await DispatchCoreAsync(method, budget, _options.MaximumFloodWait,
                    unknownRetries: 0, cancellationToken, stop.Token, deadline.Token, id, dc, HomeDcId,
                    DcRole.Media, DispatchMode.Media, body).ConfigureAwait(false);
                return new MediaInvokeResult<TResult>(result, servedDc);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(body);
            }
        }
        finally
        {
            _calls.Exit();
        }
    }

    /// <summary>
    /// Invokes one login-token RPC on an explicit DC before that DC is the account home. The call uses
    /// an ordinary session there, never transfers an existing authorization, and turns a migration
    /// error into an exception. It does not adopt the target DC; the caller does that only after
    /// <see cref="AuthLoginTokenSuccess"/> confirmed the authorization.
    /// </summary>
    internal async ValueTask<TResult> InvokeOnLoginDcAsync<TResult>(IApiMethod<TResult> method, int dcId,
        TimeSpan? timeout, int unknownRetries, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(method);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(dcId);
        ArgumentOutOfRangeException.ThrowIfNegative(unknownRetries);
        _calls.Enter();
        try
        {
            var budget = CreateBudget(timeout);
            using var deadline = new CancellationTokenSource(budget.Remaining(), _options.TimeProvider);
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token, cancellationToken);
            await AwaitInitializationAsync(deadline, cancellationToken, stop.Token).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            _ = budget.Remaining();
            long id = Interlocked.Increment(ref _operationId);
            byte[] body = EncodeMethod(method);
            try
            {
                var (result, _) = await DispatchCoreAsync(method, budget, _options.MaximumFloodWait, unknownRetries,
                    cancellationToken, stop.Token, deadline.Token, id, dcId, HomeDcId, DcRole.Ordinary,
                    DispatchMode.Login, body).ConfigureAwait(false);
                return result;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(body);
            }
        }
        finally
        {
            _calls.Exit();
        }
    }
}
