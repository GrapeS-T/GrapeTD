using System.Security.Cryptography;
using GrapeTD.Api.Schema;
using GrapeTD.MtProto;

namespace GrapeTD.Client;

public sealed partial class RawAccountClient
{
    private readonly SemaphoreSlim _transferGate = new(1, 1);
    private readonly Lock _authorizedGate = new();
    private readonly HashSet<int> _authorizedDcs = [];

    /// <summary>Whether the current home DC holds a Telegram user authorization.</summary>
    public bool IsAuthorized => IsAuthorizedOn(HomeDcId);

    /// <summary>Monotonic clock shared with the account deadline and retry logic.</summary>
    internal TimeProvider TimeProvider => _options.TimeProvider;

    private void ObserveAuthorization(int dc, object? value)
    {
        if (value is not (AuthAuthorization or
            AuthSentCodeSuccess { Authorization: AuthAuthorization } or
            AuthLoginTokenSuccess { Authorization: AuthAuthorization } or
            AccountEmailVerifiedLogin { SentCode: AuthSentCodeSuccess { Authorization: AuthAuthorization } }))
            return;
        SetAuthorizedOn(dc);
        if (dc == HomeDcId)
            EnsureUpdateRecoveryStarted();
    }

    private bool IsAuthorizedOn(int dc)
    {
        lock (_authorizedGate)
            return _authorizedDcs.Contains(dc);
    }

    private void SetAuthorizedOn(int dc)
    {
        if (_offlineRpc is not null)
            EnsureOfflineDcKey(dc);
        lock (_authorizedGate)
            _authorizedDcs.Add(dc);
    }

    /// <summary>Forgets every in-memory authorization after the server revoked it.</summary>
    internal void ClearAuthorizations()
    {
        lock (_authorizedGate)
            _authorizedDcs.Clear();
    }

    /// <summary>
    /// Makes <paramref name="dcId"/> the account home DC after Telegram authorized the session there,
    /// for example after a QR login imported the token on the account's DC.
    /// </summary>
    internal void AdoptHomeDc(int dcId)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(dcId);
        _ = _directory.Resolve(dcId);
        SetAuthorizedOn(dcId);
        Volatile.Write(ref _homeDc, dcId);
        EnsureUpdateRecoveryStarted();
    }

    private async ValueTask TransferAuthorizationAsync(int sourceDc, int targetDc, RpcBudget budget, CancellationToken ct)
    {
        if (!IsAuthorizedOn(sourceDc) || IsAuthorizedOn(targetDc))
            return;
        await _transferGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (IsAuthorizedOn(targetDc))
                return;
            if (_offlineRpc is not null)
            {
                await _flood.WaitAsync(sourceDc, TimeSpan.Zero, budget, ct).ConfigureAwait(false);
                var offlineExport = await InvokeOfflineTransferAsync(sourceDc,
                    new AuthExportAuthorization { DcId = targetDc }, budget, ct).ConfigureAwait(false);
                try
                {
                    await _flood.WaitAsync(targetDc, TimeSpan.Zero, budget, ct).ConfigureAwait(false);
                    var offlineImported = await InvokeOfflineTransferAsync(targetDc,
                        new AuthImportAuthorization { Id = offlineExport.Id, Bytes = offlineExport.Bytes },
                        budget, ct).ConfigureAwait(false);
                    if (offlineImported is not AuthAuthorization)
                        throw new InvalidDataException("Telegram did not import the user authorization.");
                    SetAuthorizedOn(targetDc);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(offlineExport.Bytes);
                }
                return;
            }
            await _flood.WaitAsync(sourceDc, TimeSpan.Zero, budget, ct).ConfigureAwait(false);
            var source = await _sessions.GetAsync(sourceDc, ct).ConfigureAwait(false);
            var destination = await _sessions.GetAsync(targetDc, ct).ConfigureAwait(false);
            await _flood.WaitAsync(sourceDc, TimeSpan.Zero, budget, ct).ConfigureAwait(false);
            var export = await InvokeTransferAsync(sourceDc, source, new AuthExportAuthorization { DcId = targetDc }, budget, ct)
                .ConfigureAwait(false);
            try
            {
                await _flood.WaitAsync(targetDc, TimeSpan.Zero, budget, ct).ConfigureAwait(false);
                var imported = await InvokeTransferAsync(targetDc, destination, new AuthImportAuthorization { Id = export.Id, Bytes = export.Bytes },
                    budget, ct).ConfigureAwait(false);
                if (imported is not AuthAuthorization)
                    throw new InvalidDataException("Telegram did not import the user authorization.");
                SetAuthorizedOn(targetDc);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(export.Bytes);
            }
        }
        finally
        {
            _transferGate.Release();
        }
    }

    private async ValueTask<TResult> InvokeTransferAsync<TResult>(int dc, MtSession session,
        IApiMethod<TResult> method, RpcBudget budget, CancellationToken ct)
    {
        var body = GC.AllocateUninitializedArray<byte>(method.Size());
        try
        {
            WriteMethod(method, body);
            long id = Interlocked.Increment(ref _operationId);
            return await session.InvokeAsync(method.Name, id, body, method.Decode, budget.Remaining(), ct).ConfigureAwait(false);
        }
        catch (RpcErrorException error) when (RpcErrorNames.TryFloodWait(error.ErrorType, out int seconds))
        {
            throw new TelegramFloodWaitException(dc, _flood.Extend(dc, TimeSpan.FromSeconds(seconds)));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(body);
        }
    }
}
