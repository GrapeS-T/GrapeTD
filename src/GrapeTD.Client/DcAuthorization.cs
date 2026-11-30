using System.Security.Cryptography;
using GrapeTD.Api.Schema;
using GrapeTD.MtProto;

namespace GrapeTD.Client;

public sealed partial class RawAccountClient
{
    private readonly SemaphoreSlim _transferGate = new(1, 1);
    private readonly Lock _authorizedGate = new();
    private readonly HashSet<int> _authorizedDcs = [];

    private void ObserveAuthorization(int dc, object? value)
    {
        if (value is AuthAuthorization or AuthSentCodeSuccess { Authorization: AuthAuthorization })
            SetAuthorizedOn(dc);
    }

    private bool IsAuthorizedOn(int dc)
    {
        lock (_authorizedGate)
            return _authorizedDcs.Contains(dc);
    }

    private void SetAuthorizedOn(int dc)
    {
        lock (_authorizedGate)
            _authorizedDcs.Add(dc);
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
