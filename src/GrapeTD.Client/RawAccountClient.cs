using System.Security.Cryptography;
using GrapeTD.Api.Schema;
using GrapeTD.Crypto;
using GrapeTD.MtProto;
using GrapeTD.Transport;
using GrapeTD.Storage;
using GrapeTD.Updates;

namespace GrapeTD.Client;

/// <summary>A strict typed RPC client for a single account. It does not retry an indeterminate operation.</summary>
public sealed partial class RawAccountClient : IAsyncDisposable
{
    private readonly TelegramClientOptions _options;
    private readonly ApiConnectionInit _init;
    private readonly DcDirectory _directory;
    private readonly AccountSessions<MtSession> _sessions;
    private readonly FloodWaitGate _flood;
    private readonly PeerStore _peers;
    private int _homeDc;
    private long _operationId;

    public RawAccountClient(TelegramClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.Profile);
        ArgumentNullException.ThrowIfNull(options.BootstrapEndpoints);
        ArgumentNullException.ThrowIfNull(options.TimeProvider);
        _ = new RpcBudget(options.TimeProvider, options.DefaultTimeout);
        ArgumentOutOfRangeException.ThrowIfLessThan(options.MaximumFloodWait, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.BootstrapDcId);
        ArgumentNullException.ThrowIfNull(options.SessionStore);
        _ = new RpcBudget(options.TimeProvider, options.SnapshotInterval);
        _ = new RpcBudget(options.TimeProvider, options.ShutdownTimeout);
        if (options.PeerCapacity is < 1 or > AccountSnapshot.MaxPeers)
            throw new ArgumentOutOfRangeException(nameof(options.PeerCapacity));
        if (options.SessionKeyProtector is null && options.SessionStore is not InMemorySessionStore)
            throw new ArgumentException("Durable storage requires a session-key protector.", nameof(options));
        _options = options;
        _homeDc = options.BootstrapDcId;
        var profile = options.Profile;
        _init = new ApiConnectionInit(profile.ApiId, profile.DeviceModel, profile.SystemVersion, profile.AppVersion,
            profile.SystemLanguageCode, profile.LanguagePack, profile.LanguageCode);
        _directory = new DcDirectory(options.BootstrapEndpoints);
        _ = _directory.Resolve(_homeDc);
        _flood = new(options.TimeProvider);
        _peers = new(new PeerStoreOptions { MaxEntries = options.PeerCapacity }, Guid.NewGuid().ToString("N"));
        _updates = new(new UpdateEngineOptions
        {
            TimeProvider = options.TimeProvider,
            AllowGlobalResetAfterDecodeFailure = options.AllowGlobalUpdateReset,
            ApplyChannelHistoryWindowAsync = options.ApplyChannelHistoryWindowAsync,
            CheckpointPeerLimit = options.PeerCapacity,
        }, new TelegramUpdateBackend(this), _peers);
        _sessions = new AccountSessions<MtSession>(OpenSessionAsync);
        if (options.SessionKeyProtector is null)
        {
            Span<byte> wrappingKey = stackalloc byte[32];
            RandomNumberGenerator.Fill(wrappingKey);
            _ownedProtector = new AesSessionKeyProtector(wrappingKey);
            CryptographicOperations.ZeroMemory(wrappingKey);
        }
        _protector = options.SessionKeyProtector ?? _ownedProtector!;
        _load = new(LoadSnapshotAsync);
        _snapshotWriter = new(options.SessionStore, CaptureSnapshot, options.TimeProvider, options.SnapshotInterval, ReportSnapshotFailure);
        _snapshotLoop = _snapshotWriter.RunAsync(_snapshotStop.Token);
    }

    public int HomeDcId => Volatile.Read(ref _homeDc);
    internal ClientProfile Profile => _options.Profile;
    internal RpcBudget CreateBudget(TimeSpan? timeout) => new(_options.TimeProvider, timeout ?? _options.DefaultTimeout);

    public ValueTask<TResult> InvokeAsync<TResult>(IApiMethod<TResult> method, TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(method);
        return InvokeCoreAsync(method, new RpcBudget(_options.TimeProvider, timeout ?? _options.DefaultTimeout),
            TimeSpan.Zero, 0, cancellationToken);
    }

    internal ValueTask<TResult> InvokeFacadeAsync<TResult>(IApiMethod<TResult> method, TimeSpan? timeout,
        int unknownRetries, CancellationToken cancellationToken) =>
        InvokeCoreAsync(method, new RpcBudget(_options.TimeProvider, timeout ?? _options.DefaultTimeout),
            _options.MaximumFloodWait, unknownRetries, cancellationToken);

    private readonly CallLifetime _calls = new();
    private readonly Lock _shutdownGate = new();
    private Task? _shutdown;

    private async ValueTask<TResult> InvokeCoreAsync<TResult>(IApiMethod<TResult> method, RpcBudget budget,
        TimeSpan maximumFloodWait, int unknownRetries, CancellationToken cancellationToken)
    {
        _calls.Enter();
        try
        {
            return await RouteAsync(method, budget, maximumFloodWait, unknownRetries, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _calls.Exit();
        }
    }

    private async ValueTask<TResult> RouteAsync<TResult>(IApiMethod<TResult> method, RpcBudget budget,
        TimeSpan maximumFloodWait, int unknownRetries, CancellationToken cancellationToken)
    {
        using var deadline = new CancellationTokenSource(budget.Remaining(), _options.TimeProvider);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token, cancellationToken);
        try { await _load.Value.WaitAsync(stop.Token).ConfigureAwait(false); }
        catch (OperationCanceledException) when (deadline.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException("The Telegram RPC deadline expired during account initialization.");
        }
        long id = Interlocked.Increment(ref _operationId);
        int dc = HomeDcId;
        if (IsAuthorizedOn(dc))
            EnsureUpdateRecoveryStarted();
        int currentHome = dc;
        cancellationToken.ThrowIfCancellationRequested();
        _ = budget.Remaining();
        int size = method.Size();
        if (size is < 4 or > (1 << 20) - 88 || (size & 3) != 0)
            throw new ArgumentException("The encoded RPC request is outside the configured frame budget.", nameof(method));
        var body = GC.AllocateUninitializedArray<byte>(size);
        try
        {
            WriteMethod(method, body);
            return await DispatchAsync(method, budget, maximumFloodWait, unknownRetries, cancellationToken,
                stop.Token, deadline.Token, id, dc, currentHome, body).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(body);
        }
    }

    private async ValueTask<TResult> DispatchAsync<TResult>(IApiMethod<TResult> method, RpcBudget budget,
        TimeSpan maximumFloodWait, int unknownRetries, CancellationToken cancellationToken,
        CancellationToken stop, CancellationToken deadline, long id, int dc, int currentHome, byte[] body)
    {
        for (int attempt = 0; ; ++attempt)
        {
            try
            {
                await _flood.WaitAsync(dc, maximumFloodWait, budget, stop).ConfigureAwait(false);
                var session = await _sessions.GetAsync(dc, stop).ConfigureAwait(false);
                // Session opening may have overlapped another operation receiving a flood wait.
                await _flood.WaitAsync(dc, maximumFloodWait, budget, stop).ConfigureAwait(false);
                TResult result = await session.InvokeAsync(method.Name, id, body, method.Decode, budget.Remaining(), cancellationToken)
                    .ConfigureAwait(false);
                ObserveAuthorization(dc, result);
                ObservePeers(result);
                return result;
            }
            catch (RpcErrorException error) when (RpcErrorNames.TryFloodWait(error.ErrorType, out int seconds))
            {
                TimeSpan remaining = _flood.Extend(dc, TimeSpan.FromSeconds(seconds));
                if (remaining > maximumFloodWait || attempt >= 3)
                    throw new TelegramFloodWaitException(dc, remaining);
            }
            catch (RpcErrorException error) when (attempt < 3 && RpcErrorNames.TryMigration(error.ErrorType, out int target, out bool moveHome) && target != dc)
            {
                await TransferAuthorizationAsync(currentHome, target, budget, stop).ConfigureAwait(false);
                if (moveHome)
                {
                    Interlocked.CompareExchange(ref _homeDc, target, currentHome);
                    currentHome = HomeDcId;
                }
                dc = target;
            }
            catch (RpcOutcomeUnknownException) when (unknownRetries > 0 && attempt < 3 && !stop.IsCancellationRequested)
            {
                --unknownRetries;
            }
            catch (OperationCanceledException) when (deadline.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
            {
                throw new TimeoutException("The Telegram RPC deadline expired before dispatch.");
            }
        }
    }

    private static void WriteMethod(IApiMethod method, Span<byte> body)
    {
        var writer = new GrapeTD.Tl.TlWriter(body);
        method.Write(ref writer);
        if (writer.Written != body.Length)
            throw new InvalidDataException("RPC request size changed during encoding.");
    }

    private async ValueTask<MtSession> OpenSessionAsync(int dc, CancellationToken lifetime)
    {
        using var deadline = new CancellationTokenSource(_options.DefaultTimeout, _options.TimeProvider);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(lifetime, deadline.Token);
        var budget = new RpcBudget(_options.TimeProvider, _options.DefaultTimeout);
        var endpoint = _directory.Resolve(dc);
        var route = _options.RouteFactory?.Invoke(endpoint) ?? TransportRoute.Direct(endpoint);
        if (!route.Destination.Equals(endpoint))
            throw new ArgumentException("The Telegram transport route targets a different endpoint.");
        const int limit = 1 << 20;
        var link = await TransportLink.ConnectAsync(route, limit, 2 * limit, stop.Token).ConfigureAwait(false);
        MtSession? session = null;
        try
        {
            var auth = RestoreDc(dc) ?? await AuthHandshake.CreateAsync(_options.TestMode ? checked(dc + 10000) : dc,
                link.SendAsync, async ct =>
                {
                    using var frame = await link.ReceiveAsync(ct).ConfigureAwait(false);
                    return frame.Memory.ToArray();
                }, stop.Token).ConfigureAwait(false);
            try
            {
                session = MtSession.Attach(new MtSessionOptions(auth, route)
                {
                    TimeProvider = _options.TimeProvider,
                    IncomingMessageHandler = message => OnIncoming(dc, message),
                    ResultHandler = message => ObserveResult(dc, message),
                    GapHandler = gap => OnSessionGap(dc, gap),
                }, link);
                RememberDc(dc, auth, session);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(auth.AuthKey);
            }
            byte[] query = ApiRpc.WriteInitialQuery<HelpGetConfig, Config>(new HelpGetConfig(), _init);
            Config config = await session.InvokeAsync<Config>("help.getConfig", query, HelpGetConfig.ReadResult,
                budget.Remaining(), stop.Token).ConfigureAwait(false);
            _directory.Apply(config, _options.TestMode, _options.PreferIpv6);
            MonitorLink(dc, session);
            return session;
        }
        catch
        {
            if (session is null)
                link.Dispose();
            else
                await session.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }
}
