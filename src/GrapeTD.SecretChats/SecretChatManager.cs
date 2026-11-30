using System.Security.Cryptography;

namespace GrapeTD.SecretChats;

/// <summary>Result of sending one managed secret chat message.</summary>
public sealed record SecretChatSendResult(long ChatId, SecretChatOutboundPacket Packet, int Date);

/// <summary>
/// Owns the secret chat devices, their persisted state, and the transport calls that carry their packets.
/// The manager never reports a packet as sent unless <see cref="ISecretChatRpc"/> completed.
/// </summary>
public sealed class SecretChatManager : IAsyncDisposable
{
    private readonly ISecretChatStore _store;
    private readonly ISecretChatKeyProtector _protector;
    private readonly ISecretChatRpc _rpc;
    private readonly TimeProvider _time;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Lock _stateGate = new();
    private readonly Dictionary<long, SecretChatSession> _chats = [];
    private int _durableQts;
    private int _maxReceivedQts;
    private bool _initialized;
    private bool _disposed;

    /// <summary>Creates a manager over a persistent store, an external key protector, and a transport.</summary>
    public SecretChatManager(
        ISecretChatStore store,
        ISecretChatKeyProtector protector,
        ISecretChatRpc rpc,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(protector);
        ArgumentNullException.ThrowIfNull(rpc);
        _store = store;
        _protector = protector;
        _rpc = rpc;
        _time = timeProvider ?? TimeProvider.System;
    }

    /// <summary>Highest qts value whose secret chat state is durably stored.</summary>
    public int DurableQts
    {
        get
        {
            lock (_stateGate)
                return _durableQts;
        }
    }

    /// <summary>Loaded chats, for diagnostics and update routing.</summary>
    public IReadOnlyList<SecretChatInfo> Chats
    {
        get
        {
            lock (_stateGate)
                return _chats.Values.Select(ToInfo).ToArray();
        }
    }

    /// <summary>Loads and decrypts persisted devices. Safe to call once.</summary>
    public async ValueTask InitializeAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_initialized)
                return;
            SecretChatStoreSnapshot? snapshot = await _store.LoadAsync(cancellationToken).ConfigureAwait(false);
            if (snapshot is not null)
            {
                // Restore is single-threaded: the manager is not usable before InitializeAsync returns.
                if (snapshot.Version != SecretChatStoreSnapshot.CurrentVersion)
                    throw new InvalidDataException($"Unsupported secret chat store version {snapshot.Version}.");
                foreach (SecretChatSnapshot chat in snapshot.Chats)
                {
                    SecretChatSession session = SecretChatSession.Restore(chat, _protector);
                    if (_chats.TryGetValue(session.ChatId, out SecretChatSession? existing))
                    {
                        if (existing.CurrentFingerprint != session.CurrentFingerprint)
                            throw new InvalidDataException("The secret chat store contains duplicate chat identities.");
                        continue;
                    }
                    _chats.Add(session.ChatId, session);
                }
                _durableQts = snapshot.DurableQts;
                _maxReceivedQts = Math.Max(_maxReceivedQts, snapshot.DurableQts);
            }
            _initialized = true;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Requests a new secret chat with a user and returns it once Telegram assigned an identifier.</summary>
    public async ValueTask<SecretChatInfo> CreateChatAsync(
        long userId,
        long userAccessHash,
        CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            EnsureInitialized();
            SecretChatDhConfig config = await _rpc.GetDhConfigAsync(0, cancellationToken).ConfigureAwait(false);
            var parameters = new SecretChatDhParameters(config.G, config.P);
            parameters.Validate();
            SecretChatSession session = SecretChatSession.CreateCreator(0, userId, userAccessHash, parameters);
            int randomId = RandomNumberGenerator.GetInt32(1, int.MaxValue);
            SecretChatChatInfo info = await _rpc.RequestEncryptionAsync(
                userId, userAccessHash, randomId, session.PublicValue, cancellationToken).ConfigureAwait(false);
            session.AssignChat(info.ChatId, info.AccessHash);
            session.MarkRequestSent();
            lock (_stateGate)
                _chats.Add(info.ChatId, session);
            await SaveAsync(cancellationToken).ConfigureAwait(false);
            return ToInfo(session);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Accepts an incoming <c>encryptedChatRequested</c> and calls <c>messages.acceptEncryption</c>.</summary>
    public async ValueTask<SecretChatInfo> AcceptChatAsync(long chatId, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            EnsureInitialized();
            SecretChatSession session = GetSession(chatId);
            if (session.Role != SecretChatRole.Acceptor)
                throw new InvalidOperationException("Only the accepting side can call acceptEncryption.");
            SecretChatChatInfo info = await _rpc.AcceptEncryptionAsync(
                chatId, session.AccessHash, session.PublicValue, session.AcceptFingerprint, cancellationToken)
                .ConfigureAwait(false);
            if (info.ChatId != chatId)
                throw new InvalidDataException("Telegram confirmed a different secret chat.");
            session.AssignChat(info.ChatId, info.AccessHash);
            session.MarkAcceptSent();
            var confirmed = new SecretChatAcceptedUpdate(chatId, info.AccessHash, info.Date, 0, 0, [],
                session.AcceptFingerprint);
            session.ApplyUpdate(confirmed, NowUnixSeconds());
            await SaveAsync(cancellationToken).ConfigureAwait(false);
            await FlushUnsentAsync(session, cancellationToken).ConfigureAwait(false);
            await SaveAsync(cancellationToken).ConfigureAwait(false);
            return ToInfo(session);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Routes one <c>updateEncryption</c> constructor to the matching device.</summary>
    public async ValueTask<SecretChatUpdateResult> ApplyChatUpdateAsync(
        SecretChatUpdate update,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(update);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            EnsureInitialized();
            if (update is SecretChatRequestedUpdate requested)
            {
                if (_chats.ContainsKey(requested.ChatId))
                    return new SecretChatUpdateResult(SecretChatSessionState.Empty, [], []);
                SecretChatDhConfig config = await _rpc.GetDhConfigAsync(0, cancellationToken).ConfigureAwait(false);
                var parameters = new SecretChatDhParameters(config.G, config.P);
                parameters.Validate();
                SecretChatSession created = SecretChatSession.CreateAcceptor(requested, parameters);
                lock (_stateGate)
                    _chats.Add(created.ChatId, created);
                await SaveAsync(cancellationToken).ConfigureAwait(false);
                return new SecretChatUpdateResult(created.State, [], []);
            }

            if (!_chats.TryGetValue(update.ChatId, out var session))
                return new SecretChatUpdateResult(SecretChatSessionState.Discarded, [], []);
            SecretChatUpdateResult result = session.ApplyUpdate(update, NowUnixSeconds());
            if (session.State == SecretChatSessionState.Discarded)
            {
                lock (_stateGate)
                    _chats.Remove(session.ChatId);
                await SaveAsync(cancellationToken).ConfigureAwait(false);
                return result;
            }
            await SaveAsync(cancellationToken).ConfigureAwait(false);
            await FlushUnsentAsync(session, cancellationToken).ConfigureAwait(false);
            await SaveAsync(cancellationToken).ConfigureAwait(false);
            return result;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Sends one text/media message and returns after the transport accepted it.</summary>
    public async ValueTask<SecretChatSendResult> SendTextAsync(
        long chatId,
        string text,
        SecretChatSendOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            EnsureInitialized();
            SecretChatSession session = GetSession(chatId);
            SecretChatOutboundPacket packet = session.SendText(text, options, NowUnixSeconds());
            await SaveAsync(cancellationToken).ConfigureAwait(false);
            int date = await SendPacketAsync(session, packet, cancellationToken).ConfigureAwait(false);
            session.ConfirmSent(packet.RandomId);
            await SaveAsync(cancellationToken).ConfigureAwait(false);
            return new SecretChatSendResult(chatId, packet, date);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Sends one service action and returns after the transport accepted it.</summary>
    public async ValueTask<SecretChatSendResult> SendServiceAsync(
        long chatId,
        SecretServiceAction action,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(action);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            EnsureInitialized();
            SecretChatSession session = GetSession(chatId);
            SecretChatOutboundPacket packet = session.SendService(action, NowUnixSeconds());
            await SaveAsync(cancellationToken).ConfigureAwait(false);
            int date = await SendPacketAsync(session, packet, cancellationToken).ConfigureAwait(false);
            session.ConfirmSent(packet.RandomId);
            await SaveAsync(cancellationToken).ConfigureAwait(false);
            return new SecretChatSendResult(chatId, packet, date);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Reports a live typing state through both the encrypted service action and the RPC.</summary>
    public async ValueTask SetTypingAsync(
        long chatId,
        bool typing,
        CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            EnsureInitialized();
            SecretChatSession session = GetSession(chatId);
            SecretChatOutboundPacket packet = session.SendService(
                new SecretTypingAction(typing ? new SendTypingAction() : new SendCancelAction()), NowUnixSeconds());
            await SaveAsync(cancellationToken).ConfigureAwait(false);
            _ = await SendPacketAsync(session, packet, cancellationToken).ConfigureAwait(false);
            session.ConfirmSent(packet.RandomId);
            await _rpc.SetTypingAsync(chatId, session.AccessHash, typing, cancellationToken).ConfigureAwait(false);
            await SaveAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>
    /// Processes one inbound <c>EncryptedMessage</c>. The chat state is persisted before this method returns,
    /// but <see cref="DurableQts"/> is not advanced until the caller durably applies the returned events.
    /// </summary>
    public async ValueTask<SecretChatInboundResult> AcceptEncryptedAsync(
        long chatId,
        byte[] packet,
        int qts,
        int date,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(packet);
        if (qts < 0)
            throw new ArgumentOutOfRangeException(nameof(qts));
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            EnsureInitialized();
            SecretChatSession session = GetSession(chatId);
            SecretChatReceiveResult result = session.Receive(packet, date, qts, NowUnixSeconds());
            lock (_stateGate)
                _maxReceivedQts = Math.Max(_maxReceivedQts, qts);
            if (result.Delivery == SecretChatDelivery.Fatal)
            {
                lock (_stateGate)
                    _chats.Remove(chatId);
                await SaveAsync(cancellationToken).ConfigureAwait(false);
                return new SecretChatInboundResult(
                    chatId, result.Delivery, result.Events, DurableQts, result.Problem);
            }
            await SaveAsync(cancellationToken).ConfigureAwait(false);
            foreach (SecretChatOutboundEntry resend in result.Resend)
                await SendResendAsync(session, resend, cancellationToken).ConfigureAwait(false);
            await FlushUnsentAsync(session, cancellationToken).ConfigureAwait(false);
            await SaveAsync(cancellationToken).ConfigureAwait(false);
            return new SecretChatInboundResult(chatId, result.Delivery, result.Events, DurableQts, result.Problem);
        }
        finally
        {
            _gate.Release();
        }
    }

    // Commit the application effect before saving the sequence. On failure, retry from
    // the previous device state so authenticated events aren't lost as duplicates.
    internal async ValueTask ApplyInboundAsync(long chatId, byte[] packet, int date, long randomId,
        SecretChatFileInfo? file, Func<SecretChatInboundResult, CancellationToken, ValueTask> apply,
        CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            EnsureInitialized();
            // Untracked chat identities do not belong to this device.
            if (!_chats.TryGetValue(chatId, out var session))
                return;
            if (session.State != SecretChatSessionState.Ready)
                throw new InvalidOperationException("Encrypted content arrived before the chat was ready.");

            var previous = session.ToSnapshot(_protector);
            SecretChatReceiveResult result;
            try
            {
                result = session.Receive(packet, date, 0, NowUnixSeconds(), file);
                if (result.Events.Count != 0)
                    await apply(new(chatId, result.Delivery, result.Events, _durableQts, result.Problem)
                    {
                        RandomId = randomId,
                    }, cancellationToken).ConfigureAwait(false);

                if (result.Delivery == SecretChatDelivery.Fatal)
                    lock (_stateGate)
                        _chats.Remove(chatId);
                await SaveAsync(cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                var restored = SecretChatSession.Restore(previous, _protector);
                lock (_stateGate)
                    _chats[chatId] = restored;
                session.ReleaseKeys();
                throw;
            }

            if (result.Delivery == SecretChatDelivery.Fatal)
                return;
            foreach (var resend in result.Resend)
                await SendResendAsync(session, resend, cancellationToken).ConfigureAwait(false);
            if (session.Unsent.Count != 0)
            {
                await FlushUnsentAsync(session, cancellationToken).ConfigureAwait(false);
                await SaveAsync(cancellationToken).ConfigureAwait(false);
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    internal async ValueTask CommitDifferenceQtsAsync(int qts, CancellationToken cancellationToken)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(qts);
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            EnsureInitialized();
            if (qts <= _durableQts)
                return;
            await SaveAsync(cancellationToken, qts).ConfigureAwait(false);
            lock (_stateGate)
            {
                _durableQts = qts;
                _maxReceivedQts = Math.Max(_maxReceivedQts, qts);
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>
    /// Confirms that events up to <paramref name="qts"/> are durably applied by the update consumer. Only a value
    /// already processed by this device may be confirmed; the method returns the new durable qts.
    /// </summary>
    public async ValueTask<int> ConfirmProcessedAsync(int qts, CancellationToken cancellationToken = default)
    {
        if (qts < 0)
            throw new ArgumentOutOfRangeException(nameof(qts));
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            EnsureInitialized();
            if (qts > _maxReceivedQts)
                throw new ArgumentOutOfRangeException(
                    nameof(qts), "Cannot confirm a qts the secret chat device has not processed.");
            if (qts > _durableQts)
            {
                await SaveAsync(cancellationToken, qts).ConfigureAwait(false);
                lock (_stateGate)
                    _durableQts = qts;
            }
            return _durableQts;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Calls <c>messages.receivedQueue</c> with the only valid argument: the durable qts.</summary>
    public async ValueTask<IReadOnlyList<long>> ReceivedQueueAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            EnsureInitialized();
            return await _rpc.ReceivedQueueAsync(_durableQts, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Discards a chat on the server and destroys its local keys.</summary>
    public async ValueTask DiscardChatAsync(
        long chatId,
        bool deleteHistory,
        CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            EnsureInitialized();
            SecretChatSession session = GetSession(chatId);
            await _rpc.DiscardEncryptionAsync(chatId, deleteHistory, cancellationToken).ConfigureAwait(false);
            session.ApplyUpdate(new SecretChatDiscardedUpdate(chatId, deleteHistory), NowUnixSeconds());
            lock (_stateGate)
                _chats.Remove(chatId);
            await SaveAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Starts a perfect-forward-secrecy re-key if one is due and sends its first packet.</summary>
    public async ValueTask<SecretChatSendResult?> MaybeStartRekeyAsync(
        long chatId,
        CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            EnsureInitialized();
            SecretChatSession session = GetSession(chatId);
            SecretChatOutboundPacket? packet = session.MaybeStartRekey(NowUnixSeconds());
            if (packet is null)
                return null;
            await SaveAsync(cancellationToken).ConfigureAwait(false);
            int date = await SendPacketAsync(session, packet, cancellationToken).ConfigureAwait(false);
            session.ConfirmSent(packet.RandomId);
            await SaveAsync(cancellationToken).ConfigureAwait(false);
            return new SecretChatSendResult(chatId, packet, date);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Retries every packet that was queued but not yet accepted by the transport.</summary>
    public async ValueTask FlushAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            EnsureInitialized();
            SecretChatSession[] sessions;
            lock (_stateGate)
                sessions = _chats.Values.ToArray();
            foreach (SecretChatSession session in sessions)
            {
                if (session.State == SecretChatSessionState.Discarded)
                    continue;
                await FlushUnsentAsync(session, cancellationToken).ConfigureAwait(false);
            }
            await SaveAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_disposed)
                return;
            _disposed = true;
            lock (_stateGate)
            {
                foreach (var session in _chats.Values)
                    session.ReleaseKeys();
                _chats.Clear();
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    private async ValueTask FlushUnsentAsync(SecretChatSession session, CancellationToken cancellationToken)
    {
        foreach (SecretChatUnsentPacket packet in session.Unsent.ToArray())
        {
            SecretChatOutboundPacket outbound = new(
                packet.RandomId, packet.Kind, packet.Packet, packet.File, packet.Silent);
            _ = await SendPacketAsync(session, outbound, cancellationToken).ConfigureAwait(false);
            session.ConfirmSent(packet.RandomId);
        }
    }

    private async ValueTask<int> SendPacketAsync(
        SecretChatSession session,
        SecretChatOutboundPacket packet,
        CancellationToken cancellationToken) => packet.Kind switch
        {
            SecretChatOutboundKind.EncryptedMessage => await _rpc.SendEncryptedAsync(
                session.ChatId, session.AccessHash, packet.RandomId, packet.Packet, packet.Silent, cancellationToken)
                .ConfigureAwait(false),
            SecretChatOutboundKind.EncryptedService => await _rpc.SendEncryptedServiceAsync(
                session.ChatId, session.AccessHash, packet.RandomId, packet.Packet, cancellationToken)
                .ConfigureAwait(false),
            SecretChatOutboundKind.EncryptedFile => await _rpc.SendEncryptedFileAsync(
                session.ChatId, session.AccessHash, packet.RandomId, packet.Packet, packet.File!, packet.Silent,
                cancellationToken).ConfigureAwait(false),
            _ => throw new ArgumentOutOfRangeException(nameof(packet), packet.Kind, "Unknown secret chat packet kind."),
        };

    private async ValueTask SendResendAsync(
        SecretChatSession session,
        SecretChatOutboundEntry entry,
        CancellationToken cancellationToken)
    {
        SecretChatOutboundPacket packet = new(entry.RandomId, entry.Kind, entry.Packet, entry.File, entry.Silent);
        _ = await SendPacketAsync(session, packet, cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask SaveAsync(CancellationToken cancellationToken, int? confirmedQts = null)
    {
        SecretChatStoreSnapshot snapshot;
        lock (_stateGate)
        {
            snapshot = new SecretChatStoreSnapshot
            {
                DurableQts = confirmedQts ?? _durableQts,
                Chats = _chats.Values.Select(session => session.ToSnapshot(_protector)).ToArray(),
            };
        }
        await _store.SaveAsync(snapshot, cancellationToken).ConfigureAwait(false);
    }

    private SecretChatSession GetSession(long chatId)
    {
        lock (_stateGate)
        {
            if (!_chats.TryGetValue(chatId, out SecretChatSession? session))
                throw new KeyNotFoundException($"Secret chat {chatId} is not managed by this device.");
            return session;
        }
    }

    private void EnsureInitialized()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!_initialized)
            throw new InvalidOperationException("Call InitializeAsync before using the secret chat manager.");
    }

    private long NowUnixSeconds() => _time.GetUtcNow().ToUnixTimeSeconds();

    private static SecretChatInfo ToInfo(SecretChatSession session) => new(
        session.ChatId,
        session.AccessHash,
        session.PeerUserId,
        session.Role,
        session.State,
        session.Layer,
        session.TtlSeconds,
        session.CurrentFingerprint);
}
