using System.Security.Cryptography;
using GrapeTD.Api.Schema;
using GrapeTD.Crypto;
using GrapeTD.MtProto;

namespace GrapeTD.Client;

public sealed partial class RawAccountClient
{
    private readonly Lock _cdnKeysGate = new();
    private readonly Dictionary<int, RsaPublicKey> _cdnKeys = [];
    private readonly SemaphoreSlim _cdnConfigGate = new(1, 1);
    private readonly FloodWaitGate _cdnFlood;
    private readonly ApiConnectionInit _cdnInit;

    /// <summary>
    /// Invokes <c>upload.getCdnFile</c> on a separate CDN session. CDN public keys come from
    /// <c>help.getCdnConfig</c> over the authorized home session; the CDN never receives the account
    /// authorization, and its keys and session are never persisted or shared with ordinary DCs.
    /// </summary>
    internal async ValueTask<TResult> InvokeCdnAsync<TResult>(IApiMethod<TResult> method, int dcId,
        TimeSpan? timeout, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(method);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(dcId);
        if (method is not UploadGetCdnFile)
            throw new ArgumentException("A CDN data center accepts only upload.getCdnFile.", nameof(method));
        _calls.Enter();
        try
        {
            var budget = CreateBudget(timeout);
            using var deadline = new CancellationTokenSource(budget.Remaining(), _options.TimeProvider);
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token, cancellationToken);
            await AwaitInitializationAsync(deadline, cancellationToken, stop.Token).ConfigureAwait(false);
            if (!IsAuthorizedOn(HomeDcId))
                throw new InvalidOperationException("A CDN download requires an authorized home data center.");
            cancellationToken.ThrowIfCancellationRequested();
            _ = budget.Remaining();
            byte[] body = ApiRpc.WriteInitialQuery<IApiMethod<TResult>, TResult>(method, _cdnInit);
            long id = Interlocked.Increment(ref _operationId);
            try
            {
                bool refreshed = false;
                for (int attempt = 0; ; ++attempt)
                {
                    try
                    {
                        await _cdnFlood.WaitAsync(dcId, _options.MaximumFloodWait, budget, stop.Token).ConfigureAwait(false);
                        if (_offlineRpc is not null)
                        {
                            return await InvokeOfflineAttemptAsync(method, dcId, OfflineRoles.Cdn, id, attempt,
                                budget, cancellationToken, stop.Token).ConfigureAwait(false);
                        }
                        MtSession session;
                        try
                        {
                            session = await GetCdnSessionAsync(dcId, budget, stop.Token).ConfigureAwait(false);
                        }
                        catch (InvalidDataException) when (!refreshed)
                        {
                            // The CDN offered no fingerprint for the cached key: reload the public keys once.
                            refreshed = true;
                            ForgetCdnKey(dcId);
                            session = await GetCdnSessionAsync(dcId, budget, stop.Token).ConfigureAwait(false);
                        }
                        return await session.InvokeAsync<TResult>(method.Name, id, body, method.Decode, budget.Remaining(), cancellationToken)
                            .ConfigureAwait(false);
                    }
                    catch (RpcErrorException error) when (RpcErrorNames.TryFloodWait(error.ErrorType, out int seconds))
                    {
                        TimeSpan remaining = _cdnFlood.Extend(dcId, TimeSpan.FromSeconds(seconds));
                        if (remaining > _options.MaximumFloodWait || attempt >= 3)
                            throw new TelegramFloodWaitException(dcId, remaining);
                    }
                    catch (RpcOutcomeUnknownException)
                    {
                        // The CDN link failed, for example after the server deleted the key. Never replay;
                        // drop the session so the next call generates a fresh key.
                        await _sessions.ForgetAsync(new SessionKey(dcId, DcRole.Cdn)).ConfigureAwait(false);
                        throw;
                    }
                    catch (OperationCanceledException) when (deadline.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
                    {
                        throw new TimeoutException("The Telegram RPC deadline expired before CDN dispatch.");
                    }
                }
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

    private async ValueTask<MtSession> GetCdnSessionAsync(int dcId, RpcBudget budget, CancellationToken stop)
    {
        await EnsureCdnKeyAsync(dcId, budget, stop).ConfigureAwait(false);
        var key = new SessionKey(dcId, DcRole.Cdn);
        var session = await _sessions.GetAsync(key, stop).ConfigureAwait(false);
        if (!session.IsConnected)
        {
            // CDN sessions are not reconnected: a dead link may mean the server deleted the key.
            await _sessions.ForgetAsync(key).ConfigureAwait(false);
            session = await _sessions.GetAsync(key, stop).ConfigureAwait(false);
        }
        return session;
    }

    private RsaPublicKey GetCdnKey(int dcId)
    {
        lock (_cdnKeysGate)
        {
            if (_cdnKeys.TryGetValue(dcId, out var key))
                return key;
        }
        throw new InvalidOperationException($"No CDN public key is loaded for Telegram CDN DC {dcId}.");
    }

    private void ForgetCdnKey(int dcId)
    {
        lock (_cdnKeysGate)
            _cdnKeys.Remove(dcId);
    }

    private async ValueTask EnsureCdnKeyAsync(int dcId, RpcBudget budget, CancellationToken stop)
    {
        lock (_cdnKeysGate)
        {
            if (_cdnKeys.ContainsKey(dcId))
                return;
        }
        await _cdnConfigGate.WaitAsync(stop).ConfigureAwait(false);
        try
        {
            lock (_cdnKeysGate)
            {
                if (_cdnKeys.ContainsKey(dcId))
                    return;
            }
            CdnConfig config = await InvokeFacadeAsync(new HelpGetCdnConfig(), budget.Remaining(), unknownRetries: 0, stop)
                .ConfigureAwait(false);
            var keys = new Dictionary<int, RsaPublicKey>();
            foreach (var entry in config.PublicKeys)
            {
                if (entry.DcId <= 0)
                    continue;
                try
                {
                    keys[entry.DcId] = RsaPublicKey.FromPem(entry.PublicKey);
                }
                catch (ArgumentException)
                {
                    // A malformed entry is ignored; the requested DC must still have a usable key.
                }
            }
            lock (_cdnKeysGate)
            {
                _cdnKeys.Clear();
                foreach (var (id, key) in keys)
                    _cdnKeys[id] = key;
                if (_cdnKeys.ContainsKey(dcId))
                    return;
            }
            throw new InvalidDataException($"Telegram CDN configuration has no usable public key for CDN DC {dcId}.");
        }
        finally
        {
            _cdnConfigGate.Release();
        }
    }
}
