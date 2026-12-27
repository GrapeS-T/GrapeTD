using System.Net;
using System.Security.Cryptography;
using GrapeTD.Api.Schema;
using GrapeTD.Crypto;
using GrapeTD.MtProto;
using GrapeTD.Storage;
using GrapeTD.Updates;

namespace GrapeTD.Client;

internal readonly record struct OfflineAttempt(
    int DcId, string Role, long OperationId, int Attempt, TimeSpan Remaining);

internal interface IOfflineRpc
{
    ValueTask<T> InvokeAsync<T>(IApiMethod<T> method, OfflineAttempt attempt,
        CancellationToken cancellationToken);
}

internal static class OfflineRoles
{
    internal const string Ordinary = "ordinary";
    internal const string Background = "background";
    internal const string Media = "media";
    internal const string Login = "login";
    internal const string Cdn = "cdn";
    internal const string Transfer = "transfer";
}

/// <summary>
/// Synthetic in-memory key wrapper used exclusively by <see cref="TelegramClient.CreateOffline"/>
/// so snapshots can be saved and reloaded through the real persistence code without real keys.
/// </summary>
internal sealed class OfflineSessionKeyProtector : ISessionKeyProtector
{
    private static ReadOnlySpan<byte> SyntheticWrappingKey =>
    [
        0x4F, 0x46, 0x46, 0x4C, 0x49, 0x4E, 0x45, 0x5F,
        0x53, 0x59, 0x4E, 0x54, 0x48, 0x45, 0x54, 0x49,
        0x43, 0x5F, 0x4B, 0x45, 0x59, 0x5F, 0x4E, 0x4F,
        0x54, 0x5F, 0x53, 0x45, 0x43, 0x52, 0x45, 0x54,
    ];

    private readonly AesSessionKeyProtector _inner = new(SyntheticWrappingKey);

    public DcKeyData Protect(int dcId, ReadOnlySpan<byte> authKey) => _inner.Protect(dcId, authKey);

    public byte[] Unprotect(int dcId, DcKeyData protectedKey) => _inner.Unprotect(dcId, protectedKey);
}

public sealed partial class TelegramClient
{
    private TelegramClient(RawAccountClient raw, Calls.CallManagerOptions? calls)
    {
        Raw = raw;
        _callOptions = calls;
    }

    internal static TelegramClient CreateOffline(
        IOfflineRpc rpc,
        InMemorySessionStore sessionStore,
        TimeProvider? timeProvider = null,
        Func<ChannelHistoryWindow, CancellationToken, ValueTask>? applyChannelHistoryWindowAsync = null,
        int bootstrapDcId = 2,
        bool isolateBackgroundTraffic = true,
        TimeSpan? defaultTimeout = null,
        TimeSpan? maximumFloodWait = null,
        TimeSpan? shutdownTimeout = null,
        TimeSpan? reorderGracePeriod = null,
        string deviceModel = "OfflineTest",
        string systemVersion = "Offline",
        string appVersion = "0.0.0-offline",
        string systemLanguageCode = "en",
        string languageCode = "en")
    {
        ArgumentNullException.ThrowIfNull(rpc);
        ArgumentNullException.ThrowIfNull(sessionStore);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(bootstrapDcId);

        var endpoints = new Dictionary<int, IPEndPoint>
        {
            [1] = new(IPAddress.Loopback, 443),
            [2] = new(IPAddress.Loopback, 443),
            [3] = new(IPAddress.Loopback, 443),
            [4] = new(IPAddress.Loopback, 443),
            [5] = new(IPAddress.Loopback, 443),
        };
        endpoints.TryAdd(bootstrapDcId, new(IPAddress.Loopback, 443));

        var defaults = new TelegramClientOptions
        {
            Profile = new ClientProfile(1, "offline-synthetic-hash", deviceModel, systemVersion,
                appVersion, systemLanguageCode, languageCode),
            BootstrapEndpoints = endpoints,
            BootstrapDcId = bootstrapDcId,
            SessionStore = sessionStore,
            SessionKeyProtector = new OfflineSessionKeyProtector(),
            TimeProvider = timeProvider ?? TimeProvider.System,
            ApplyChannelHistoryWindowAsync = applyChannelHistoryWindowAsync,
            IsolateBackgroundTraffic = isolateBackgroundTraffic,
        };

        var options = new TelegramClientOptions
        {
            Profile = defaults.Profile,
            BootstrapEndpoints = defaults.BootstrapEndpoints,
            BootstrapDcId = defaults.BootstrapDcId,
            SessionStore = defaults.SessionStore,
            SessionKeyProtector = defaults.SessionKeyProtector,
            TimeProvider = defaults.TimeProvider,
            ApplyChannelHistoryWindowAsync = defaults.ApplyChannelHistoryWindowAsync,
            IsolateBackgroundTraffic = defaults.IsolateBackgroundTraffic,
            DefaultTimeout = defaultTimeout ?? defaults.DefaultTimeout,
            MaximumFloodWait = maximumFloodWait ?? defaults.MaximumFloodWait,
            ShutdownTimeout = shutdownTimeout ?? defaults.ShutdownTimeout,
            ReorderGracePeriod = reorderGracePeriod ?? defaults.ReorderGracePeriod,
        };

        return new TelegramClient(new RawAccountClient(options, rpc), calls: null);
    }

    internal void DeliverOfflineUpdates(UpdatesBase updates) => Raw.DeliverOfflineUpdates(updates);

    internal void DeliverOfflineResult<T>(IApiMethod<T> method, T value, OfflineAttempt attempt) =>
        Raw.DeliverOfflineResult(method, value, attempt);
}

public sealed partial class RawAccountClient
{
    private readonly IOfflineRpc? _offlineRpc;
    private readonly Lock _offlineGate = new();
    private readonly Dictionary<(long OperationId, int Attempt), PendingOfflineAttempt> _offlinePending = [];
    private bool _offlineDisposed;

    private sealed class PendingOfflineAttempt(int dcId, string role, string methodName, Type resultType)
    {
        internal int DcId { get; } = dcId;
        internal string Role { get; } = role;
        internal string MethodName { get; } = methodName;
        internal Type ResultType { get; } = resultType;
        internal bool WaitEnded { get; set; }
        internal bool Consumed { get; set; }
    }

    internal RawAccountClient(TelegramClientOptions options, IOfflineRpc offlineRpc)
        : this(options)
    {
        ArgumentNullException.ThrowIfNull(offlineRpc);
        _offlineRpc = offlineRpc;
    }

    private async ValueTask<TResult> InvokeOfflineAttemptAsync<TResult>(IApiMethod<TResult> method, int dc,
        string role, long operationId, int attempt, RpcBudget budget, CancellationToken cancellationToken,
        CancellationToken stop)
    {
        var key = (operationId, attempt);
        lock (_offlineGate)
        {
            ObjectDisposedException.ThrowIf(_offlineDisposed, this);
        }

        cancellationToken.ThrowIfCancellationRequested();
        stop.ThrowIfCancellationRequested();
        TimeSpan remaining = budget.Remaining();
        var attemptInfo = new OfflineAttempt(dc, role, operationId, attempt, remaining);

        lock (_offlineGate)
        {
            ObjectDisposedException.ThrowIf(_offlineDisposed, this);
            _offlinePending.Add(key, new PendingOfflineAttempt(dc, role, method.Name, typeof(TResult)));
        }

        ValueTask<TResult> call;
        try
        {
            call = _offlineRpc!.InvokeAsync(method, attemptInfo, stop);
        }
        catch
        {
            RemoveOfflinePending(key);
            throw;
        }

        if (call.IsCompleted)
        {
            try
            {
                TResult immediate = await call.ConfigureAwait(false);
                RemoveOfflinePending(key);
                return immediate;
            }
            catch
            {
                RemoveOfflinePending(key);
                throw;
            }
        }

        Task<TResult> task = call.AsTask();
        try
        {
            TResult result = await task.WaitAsync(stop).ConfigureAwait(false);
            RemoveOfflinePending(key);
            return result;
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested && (!task.IsCompleted || task.IsCanceled))
        {
            MarkOfflineWaitEnded(key);
            if (!task.IsCompleted)
                ObserveAbandonedOfflineTask(task);
            throw;
        }
        catch
        {
            RemoveOfflinePending(key);
            throw;
        }
    }

    private void ObserveOfflineCompletion<TResult>(IApiMethod<TResult> method, int dc, DcRole role, TResult result)
    {
        if (role == DcRole.Ordinary)
        {
            ObserveRpcResult(dc, method.Name, result, late: false);
            if (!IsAuthorizedOn(dc) || ExtractEmbeddedUpdates(result) is null)
                ObservePeers(result);
        }
        else
        {
            ObserveAuthorization(dc, result);
            ObservePeers(result);
        }
        if (dc == HomeDcId && IsAuthorizedOn(dc))
            ObserveAffectedPeerPts(method, result);
    }

    internal void DeliverOfflineUpdates(UpdatesBase updates)
    {
        if (_offlineRpc is null)
            throw new InvalidOperationException("DeliverOfflineUpdates is only valid on an offline TelegramClient.");
        ArgumentNullException.ThrowIfNull(updates);
        lock (_offlineGate)
        {
            ObjectDisposedException.ThrowIf(_offlineDisposed, this);
        }
        if (IsAuthorizedOn(HomeDcId))
            Deliver(updates);
        else
            DeliverAuthorizationUpdates(updates);
    }

    internal void DeliverOfflineResult<T>(IApiMethod<T> method, T value, OfflineAttempt attempt)
    {
        if (_offlineRpc is null)
            throw new InvalidOperationException("DeliverOfflineResult is only valid on an offline TelegramClient.");
        ArgumentNullException.ThrowIfNull(method);
        var key = (attempt.OperationId, attempt.Attempt);
        string role;
        lock (_offlineGate)
        {
            ObjectDisposedException.ThrowIf(_offlineDisposed, this);
            if (!_offlinePending.TryGetValue(key, out var entry))
                throw new InvalidOperationException("No pending offline attempt matches the supplied OfflineAttempt.");
            if (!entry.WaitEnded)
                throw new InvalidOperationException("DeliverOfflineResult is only allowed for late attempts whose waiter has already ended.");
            if (entry.Consumed)
                throw new InvalidOperationException("The offline attempt has already been delivered.");
            if (entry.DcId != attempt.DcId || entry.Role != attempt.Role ||
                entry.MethodName != method.Name || entry.ResultType != typeof(T))
                throw new InvalidOperationException("The supplied offline result does not match the pending attempt.");
            entry.Consumed = true;
            role = entry.Role;
            _offlinePending.Remove(key);
        }

        if (role is OfflineRoles.Ordinary or OfflineRoles.Login)
            ObserveRpcResult(attempt.DcId, method.Name, value, late: true);
        else
            ObservePeers(value);

        if (attempt.DcId == HomeDcId && IsAuthorizedOn(attempt.DcId))
            ObserveAffectedPeerPts(method, value);
    }

    private async ValueTask<TResult> InvokeOfflineTransferAsync<TResult>(int dc, IApiMethod<TResult> method,
        RpcBudget budget, CancellationToken ct)
    {
        long id = Interlocked.Increment(ref _operationId);
        try
        {
            return await InvokeOfflineAttemptAsync(method, dc, OfflineRoles.Transfer, id, attempt: 0,
                budget, ct, ct).ConfigureAwait(false);
        }
        catch (RpcErrorException error) when (RpcErrorNames.TryFloodWait(error.ErrorType, out int seconds))
        {
            throw new TelegramFloodWaitException(dc, _flood.Extend(dc, TimeSpan.FromSeconds(seconds)));
        }
    }

    private void RemoveOfflinePending((long OperationId, int Attempt) key)
    {
        lock (_offlineGate)
            _offlinePending.Remove(key);
    }

    private void MarkOfflineWaitEnded((long OperationId, int Attempt) key)
    {
        lock (_offlineGate)
        {
            if (_offlinePending.TryGetValue(key, out var entry))
                entry.WaitEnded = true;
        }
    }

    private void MarkOfflineDisposed()
    {
        lock (_offlineGate)
        {
            _offlineDisposed = true;
            _offlinePending.Clear();
        }
    }

    private static void ObserveAbandonedOfflineTask<TResult>(Task<TResult> task) =>
        _ = task.ContinueWith(static t => _ = t.Exception, CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);

    private void EnsureOfflineDcKey(int dcId)
    {
        if (_offlineRpc is null)
            return;
        lock (_keysGate)
        {
            if (_keys.ContainsKey(dcId))
                return;
        }
        byte[] syntheticKey = new byte[256];
        for (int i = 0; i < syntheticKey.Length; ++i)
            syntheticKey[i] = (byte)(((dcId * 31) + i + 1) & 0xFF);
        try
        {
            var protectedKey = _protector.Protect(dcId, syntheticKey);
            long id = AuthorizationKeyId(syntheticKey);
            lock (_keysGate)
                _keys.TryAdd(dcId, new(protectedKey, id, Salt: dcId, ClockOffset: 0, Session: null));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(syntheticKey);
        }
    }
}
