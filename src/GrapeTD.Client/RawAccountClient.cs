using System.Net;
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
    private const int AccountFrameBytes = 1 << 20;
    private const int InFlightFrameBytes = 2 << 20;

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
        ArgumentOutOfRangeException.ThrowIfLessThan(options.ReorderGracePeriod, TimeSpan.Zero);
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
        // A CDN is untrusted: Telegram requires an anonymous initConnection header there.
        _cdnInit = new ApiConnectionInit(profile.ApiId, "n/a", "n/a", profile.AppVersion,
            profile.SystemLanguageCode, "", "");
        _directory = new DcDirectory(options.BootstrapEndpoints);
        _ = _directory.Resolve(_homeDc);
        _flood = new(options.TimeProvider);
        _cdnFlood = new(options.TimeProvider);
        _peers = new(new PeerStoreOptions { MaxEntries = options.PeerCapacity }, Guid.NewGuid().ToString("N"));
        if (options.SecretChats is { } secret)
            _secretChats = new(secret.Store, secret.KeyProtector, new TelegramSecretChatRpc(this), options.TimeProvider);
        _updates = new(new UpdateEngineOptions
        {
            TimeProvider = options.TimeProvider,
            AllowGlobalResetOnTooLong = _secretChats is null,
            AllowGlobalResetAfterDecodeFailure = _secretChats is null && options.AllowGlobalUpdateReset,
            ApplyChannelHistoryWindowAsync = options.ApplyChannelHistoryWindowAsync,
            CheckpointPeerLimit = options.PeerCapacity,
            ReorderGracePeriod = options.ReorderGracePeriod,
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
        await AwaitInitializationAsync(deadline, cancellationToken, stop.Token).ConfigureAwait(false);
        long id = Interlocked.Increment(ref _operationId);
        int dc = HomeDcId;
        if (IsAuthorizedOn(dc))
            EnsureUpdateRecoveryStarted();
        int currentHome = dc;
        cancellationToken.ThrowIfCancellationRequested();
        _ = budget.Remaining();
        DcRole role = SelectRoleForMethod(method.Name, _options.IsolateBackgroundTraffic, IsAuthorizedOn(dc));
        var body = role == DcRole.Background
            ? EncodeMethod(new InvokeWithoutUpdates<TResult> { Query = method })
            : EncodeMethod(method);
        try
        {
            var (result, _) = await DispatchCoreAsync(method, budget, maximumFloodWait, unknownRetries,
                cancellationToken, stop.Token, deadline.Token, id, dc, currentHome, role,
                DispatchMode.Standard, body).ConfigureAwait(false);
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(body);
        }
    }

    internal static DcRole SelectRoleForMethod(string methodName, bool isolateBackgroundTraffic, bool authorized) =>
        isolateBackgroundTraffic && authorized && IsBackgroundReadMethod(methodName)
            ? DcRole.Background
            : DcRole.Ordinary;

    internal static bool IsBackgroundReadMethod(string methodName) => methodName is
        "messages.getDialogs" or "messages.getHistory" or "messages.search" or "messages.searchGlobal" or
        "messages.getReplies" or "messages.getMessages" or "messages.getMessagesViews" or
        "channels.getFullChannel" or "channels.getParticipants" or "channels.getMessages" or
        "users.getFullUser" or "contacts.getContacts" or "photos.getUserPhotos";

    private async ValueTask AwaitInitializationAsync(CancellationTokenSource deadline,
        CancellationToken cancellationToken, CancellationToken stop)
    {
        try
        {
            await _load.Value.WaitAsync(stop).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (deadline.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException("The Telegram RPC deadline expired during account initialization.");
        }
    }

    private static byte[] EncodeMethod(IApiMethod method)
    {
        int size = method.Size();
        if (size is < 4 or > AccountFrameBytes - 88 || (size & 3) != 0)
            throw new ArgumentException("The encoded RPC request is outside the configured frame budget.", nameof(method));
        var body = GC.AllocateUninitializedArray<byte>(size);
        try
        {
            WriteMethod(method, body);
            return body;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(body);
            throw;
        }
    }

    private enum DispatchMode
    {
        /// <summary>An ordinary home-DC call: migrations transfer authorization and may move home.</summary>
        Standard,
        /// <summary>A media call: migrations transfer authorization but never move home.</summary>
        Media,
        /// <summary>A login-token call on the target DC: migrations are errors and home is adopted by the caller.</summary>
        Login,
    }

    private async ValueTask<(TResult Result, int Dc)> DispatchCoreAsync<TResult>(IApiMethod<TResult> method,
        RpcBudget budget, TimeSpan maximumFloodWait, int unknownRetries, CancellationToken cancellationToken,
        CancellationToken stop, CancellationToken deadline, long id, int dc, int currentHome, DcRole role,
        DispatchMode mode, byte[] body)
    {
        for (int attempt = 0; ; ++attempt)
        {
            try
            {
                await _flood.WaitAsync(dc, maximumFloodWait, budget, stop, method.Name).ConfigureAwait(false);
                if (_offlineRpc is not null)
                {
                    string offlineRole = mode switch
                    {
                        DispatchMode.Login => OfflineRoles.Login,
                        DispatchMode.Media => OfflineRoles.Media,
                        _ => role == DcRole.Background ? OfflineRoles.Background : OfflineRoles.Ordinary,
                    };
                    TResult offlineResult = await InvokeOfflineAttemptAsync(method, dc, offlineRole, id, attempt,
                        budget, cancellationToken, stop).ConfigureAwait(false);
                    ObserveOfflineCompletion(method, dc, role, offlineResult);
                    return (offlineResult, dc);
                }
                var session = await _sessions.GetAsync(new SessionKey(dc, role), stop).ConfigureAwait(false);
                // Session opening may have overlapped another operation receiving a flood wait.
                await _flood.WaitAsync(dc, maximumFloodWait, budget, stop, method.Name).ConfigureAwait(false);
                TResult result = await session.InvokeAsync(method.Name, id, body, method.Decode, budget.Remaining(), cancellationToken)
                    .ConfigureAwait(false);
                ObserveAuthorization(dc, result);
                ObservePeers(result);
                if (dc == HomeDcId && IsAuthorizedOn(dc))
                    ObserveAffectedPeerPts(method, result);
                return (result, dc);
            }
            catch (RpcErrorException error) when (RpcErrorNames.TryFloodWait(error.ErrorType, out int seconds))
            {
                TimeSpan remaining = _flood.Extend(dc, TimeSpan.FromSeconds(seconds), method.Name);
                if (remaining > maximumFloodWait || attempt >= 3)
                    throw new TelegramFloodWaitException(dc, remaining);
            }
            catch (RpcErrorException error) when (mode != DispatchMode.Login && attempt < 3 &&
                RpcErrorNames.TryMigration(error.ErrorType, out int target, out bool moveHome) && target != dc)
            {
                if (mode == DispatchMode.Media)
                {
                    // A media migration changes only the serving DC of this operation.
                    await TransferAuthorizationAsync(HomeDcId, target, budget, stop).ConfigureAwait(false);
                }
                else
                {
                    await TransferAuthorizationAsync(currentHome, target, budget, stop).ConfigureAwait(false);
                    if (moveHome)
                    {
                        Interlocked.CompareExchange(ref _homeDc, target, currentHome);
                        currentHome = HomeDcId;
                    }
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

    private async ValueTask<MtSession> OpenSessionAsync(SessionKey key, CancellationToken lifetime)
    {
        if (_offlineRpc is not null)
            throw new InvalidOperationException("Offline TelegramClient cannot open network sessions.");
        using var deadline = new CancellationTokenSource(_options.DefaultTimeout, _options.TimeProvider);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(lifetime, deadline.Token);
        var budget = new RpcBudget(_options.TimeProvider, _options.DefaultTimeout);
        int dc = key.DcId;
        bool cdn = key.Role == DcRole.Cdn;
        bool auxiliary = key.Role is DcRole.Media or DcRole.Background;
        if (auxiliary)
        {
            // Media and background connections carry the DC's ordinary authorization key and send no
            // init query: the ordinary session performs the handshake and the one-time initConnection
            // query for that key. Establishing it first also learns the discovered routes,
            // including media-only endpoints, and keeps the update stream on the ordinary session.
            await _sessions.GetAsync(dc, stop.Token).ConfigureAwait(false);
        }
        else if (!cdn && dc != _options.BootstrapDcId && !_directory.HasOrdinaryRoute(dc))
        {
            // A saved home DC may be absent from the static bootstrap set after a phone or QR
            // migration. Learn the discovered routes from the bootstrap DC first; that session
            // itself only needs its configured bootstrap endpoint, so this cannot recurse.
            await _sessions.GetAsync(_options.BootstrapDcId, stop.Token).ConfigureAwait(false);
        }
        IReadOnlyList<IPEndPoint> endpoints = key.Role switch
        {
            DcRole.Ordinary or DcRole.Background => _directory.ResolveAll(dc),
            DcRole.Media => _directory.ResolveMediaAll(dc),
            _ => _directory.ResolveCdnAll(dc),
        };
        IPEndPoint endpoint = endpoints[0];
        RsaPublicKey? cdnKey = cdn ? GetCdnKey(dc) : null;
        var route = _options.RouteFactory?.Invoke(endpoint)
            ?? TransportRoute.Direct(endpoint, endpoints.Count > 1 ? endpoints.Skip(1).ToArray() : null);
        if (!route.Destination.Equals(endpoint))
            throw new ArgumentException("The Telegram transport route targets a different endpoint.");
        var (link, frameBytes) = await ConnectSessionLinkAsync(route, key.Role, stop.Token).ConfigureAwait(false);
        MtSession? session = null;
        try
        {
            async ValueTask<byte[]> ReceiveAsync(CancellationToken ct)
            {
                using var frame = await link.ReceiveAsync(ct).ConfigureAwait(false);
                return frame.Memory.ToArray();
            }

            // A CDN session must never reuse the account's ordinary authorization key, and it is never
            // negated: the negative handshake id is only for a media cluster key, which is never created.
            int handshakeDcId = DcDirectory.HandshakeDcId(dc, _options.TestMode);
            DcAuthContext auth;
            if (cdn)
            {
                auth = await AuthHandshake.CreateAsync(handshakeDcId, cdnKey!, link.SendAsync, ReceiveAsync, stop.Token)
                    .ConfigureAwait(false);
            }
            else if (auxiliary)
            {
                // The ordinary session established the DC key above; media and background connections only carry it.
                auth = RestoreDc(dc) ?? throw new InvalidDataException(
                    $"No account authorization key is stored for Telegram DC {dc}.");
            }
            else
            {
                auth = RestoreDc(dc) ?? await AuthHandshake.CreateAsync(handshakeDcId, link.SendAsync, ReceiveAsync, stop.Token)
                    .ConfigureAwait(false);
            }
            try
            {
                // Only the ordinary session stores keys, refreshes configuration and feeds updates.
                bool ordinary = key.Role == DcRole.Ordinary;
                var options = new MtSessionOptions(auth, route)
                {
                    TimeProvider = _options.TimeProvider,
                    MaxFrameBytes = frameBytes,
                    MaxInFlightBytes = InFlightFrameBytes,
                    IncomingMessageHandler = ordinary ? message => OnIncoming(dc, message) : null,
                    ResultHandler = ordinary ? message => ObserveResult(dc, message) : null,
                    GapHandler = ordinary ? gap => OnSessionGap(dc, gap) : null,
                };
                session = MtSession.Attach(options, link);
                if (ordinary)
                {
                    RememberDc(dc, auth, session);
                    byte[] query = ApiRpc.WriteInitialQuery<HelpGetConfig, Config>(new HelpGetConfig(), _init);
                    Config config = await session.InvokeAsync<Config>("help.getConfig", query, HelpGetConfig.ReadResult,
                        budget.Remaining(), stop.Token).ConfigureAwait(false);
                    _directory.Apply(config, _options.TestMode, _options.PreferIpv6);
                }
                if (!cdn)
                    MonitorLink(dc, session, signalUpdates: ordinary);
                return session;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(auth.AuthKey);
            }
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

    internal static async ValueTask<(TransportLink Link, int FrameBytes)> ConnectSessionLinkAsync(
        TransportRoute route, DcRole role, CancellationToken cancellationToken)
    {
        // A full 1 MiB file chunk plus its TL and MTProto headers needs the next pool size class.
        // Only media/CDN links accept that class; one such frame consumes the existing receive budget.
        int frameBytes = role is DcRole.Ordinary or DcRole.Background ? AccountFrameBytes : InFlightFrameBytes;
        var link = await TransportLink.ConnectAsync(route, frameBytes, InFlightFrameBytes, cancellationToken)
            .ConfigureAwait(false);
        return (link, frameBytes);
    }
}
