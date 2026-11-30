using System.Buffers.Binary;
using System.Security.Cryptography;

namespace GrapeTD.SecretChats;

/// <summary>
/// Protocol automaton for one secret chat: handshake, MTProto 2.0 packet encryption, sequence ordering,
/// perfect-forward-secrecy re-keying, service actions, TTL, and layer negotiation. Not thread-safe; a manager
/// serializes access.
/// </summary>
public sealed class SecretChatSession
{
    private readonly List<SecretChatUnsentPacket> _unsent = [];
    private readonly int _dhG;
    private readonly byte[] _dhP;
    private SecretChatKeyExchange? _handshake;
    private SecretChatCipher? _currentCipher;
    private SecretChatCipher? _otherCipher;
    private byte[]? _currentKey;
    private byte[]? _otherKey;
    private long _currentFingerprint;
    private long _otherFingerprint;
    private bool _canForgetOtherKey;
    private bool _sawNewKeyMessage;
    private bool _lastSwitchLocalInitiated;
    private int _lastOutSeqAtSwitch;
    private bool _peerUsesMtproto2;
    private int _observedPeerLayer;
    private SecretChatRekeyPhase _rekeyPhase;
    private long _rekeyExchangeId;
    private bool _rekeyInitiator;
    private SecretChatKeyExchange? _rekeyHandshake;
    private byte[]? _rekeyPendingKey;
    private long _rekeyPendingFingerprint;
    private byte[]? _rekeyPublicValue;
    private bool _rekeyCanAbort;
    private long _keyCreatedUnixSeconds;
    private int _messagesUnderKey;
    private byte[]? _visualization;

    private SecretChatSession(
        long chatId,
        long accessHash,
        long peerUserId,
        long peerAccessHash,
        SecretChatRole role,
        SecretChatDhParameters parameters)
    {
        ChatId = chatId;
        AccessHash = accessHash;
        PeerUserId = peerUserId;
        PeerAccessHash = peerAccessHash;
        Role = role;
        _dhG = parameters.G;
        _dhP = (byte[])parameters.P.Clone();
        _observedPeerLayer = SecretChatLayers.InitialPeerLayer;
        Sequence = new SecretChatSequenceState(role, SecretChatLayers.InitialPeerLayer);
    }

    /// <summary>Secret chat identifier; zero until the server assigns one.</summary>
    public long ChatId { get; private set; }

    /// <summary>Access hash used by encrypted-chat RPC.</summary>
    public long AccessHash { get; private set; }

    /// <summary>Peer user identifier.</summary>
    public long PeerUserId { get; }

    /// <summary>Peer user access hash, when known.</summary>
    public long PeerAccessHash { get; }

    /// <summary>This side's role.</summary>
    public SecretChatRole Role { get; }

    /// <summary>Lifecycle state.</summary>
    public SecretChatSessionState State { get; private set; }

    /// <summary>Whether the peer deleted history when discarding.</summary>
    public bool HistoryDeleted { get; private set; }

    /// <summary>Chat default self-destruct timer in seconds.</summary>
    public int TtlSeconds { get; private set; }

    /// <summary>Sequence, gap, and retransmission state.</summary>
    public SecretChatSequenceState Sequence { get; }

    /// <summary>Negotiated capabilities based on the highest peer layer observed.</summary>
    public SecretChatCapabilities Capabilities => new(_observedPeerLayer);

    /// <summary>Outgoing secret chat layer.</summary>
    public int Layer => Capabilities.OutgoingLayer;

    /// <summary>Current key fingerprint.</summary>
    public long CurrentFingerprint => _currentFingerprint;

    /// <summary>Whether a previous key is still retained.</summary>
    public bool HasOtherKey => _otherKey is not null;

    /// <summary>Packets generated but not yet confirmed by the transport.</summary>
    public IReadOnlyList<SecretChatUnsentPacket> Unsent => _unsent;

    /// <summary>Creates the initiating side of a new secret chat.</summary>
    public static SecretChatSession CreateCreator(
        long chatId,
        long peerUserId,
        long peerAccessHash,
        SecretChatDhParameters parameters)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        var session = new SecretChatSession(chatId, 0, peerUserId, peerAccessHash, SecretChatRole.Creator, parameters);
        session._handshake = SecretChatKeyExchange.CreateInitiator(parameters);
        return session;
    }

    /// <summary>Creates the accepting side from <c>encryptedChatRequested</c> and computes the shared key.</summary>
    public static SecretChatSession CreateAcceptor(SecretChatRequestedUpdate update, SecretChatDhParameters parameters)
    {
        ArgumentNullException.ThrowIfNull(update);
        ArgumentNullException.ThrowIfNull(parameters);
        var session = new SecretChatSession(
            update.ChatId, update.AccessHash, update.AdminId, 0, SecretChatRole.Acceptor, parameters);
        var handshake = SecretChatKeyExchange.CreateResponder(parameters);
        try
        {
            byte[] key = handshake.Complete(update.GA);
            session._handshake = handshake;
            session.InstallInitialKey(key, handshake.Fingerprint, 0);
            session.State = SecretChatSessionState.Empty;
            return session;
        }
        catch
        {
            handshake.Dispose();
            throw;
        }
    }

    /// <summary>Public value this side must pass to requestEncryption/acceptEncryption.</summary>
    public byte[] PublicValue
    {
        get
        {
            if (_handshake is not null)
                return _handshake.PublicValue;
            if (_rekeyHandshake is not null)
                return _rekeyHandshake.PublicValue;
            throw new InvalidOperationException("This secret chat has no pending Diffie-Hellman exchange.");
        }
    }

    /// <summary>Fingerprint computed by the accepting side before <c>messages.acceptEncryption</c>.</summary>
    public long AcceptFingerprint =>
        State is SecretChatSessionState.Empty or SecretChatSessionState.WaitAcceptResponse
            ? _currentFingerprint
            : throw new InvalidOperationException("No accept fingerprint is available.");

    /// <summary>Assigns the server chat identity to a freshly requested chat.</summary>
    public void AssignChat(long chatId, long accessHash)
    {
        if (chatId <= 0)
            throw new ArgumentOutOfRangeException(nameof(chatId));
        ChatId = chatId;
        if (accessHash != 0)
            AccessHash = accessHash;
    }

    /// <summary>Records that <c>messages.requestEncryption</c> was sent.</summary>
    public void MarkRequestSent()
    {
        if (State != SecretChatSessionState.Empty)
            throw new InvalidOperationException("The request was already sent.");
        State = SecretChatSessionState.WaitRequestResponse;
    }

    /// <summary>Records that <c>messages.acceptEncryption</c> was sent.</summary>
    public void MarkAcceptSent()
    {
        if (State != SecretChatSessionState.Empty)
            throw new InvalidOperationException("The accept was already sent.");
        State = SecretChatSessionState.WaitAcceptResponse;
    }

    /// <summary>Applies an <c>updateEncryption</c> constructor.</summary>
    public SecretChatUpdateResult ApplyUpdate(SecretChatUpdate update, long nowUnixSeconds)
    {
        ArgumentNullException.ThrowIfNull(update);
        if (update.ChatId != ChatId && ChatId != 0)
            throw new SecretChatProtocolException("Update belongs to another secret chat.");
        var events = new List<SecretChatEvent>();
        var outbound = new List<SecretChatOutboundPacket>();
        try
        {
            switch (update)
            {
                case SecretChatRequestedUpdate requested:
                    if (Role != SecretChatRole.Acceptor)
                        throw new SecretChatProtocolException("A creator cannot receive its own request.");
                    AccessHash = requested.AccessHash;
                    break;
                case SecretChatWaitingUpdate waiting:
                    if (waiting.AccessHash != 0)
                        AccessHash = waiting.AccessHash;
                    break;
                case SecretChatAcceptedUpdate accepted:
                    if (accepted.AccessHash != 0)
                        AccessHash = accepted.AccessHash;
                    ApplyAccepted(accepted, nowUnixSeconds, events, outbound);
                    break;
                case SecretChatDiscardedUpdate discarded:
                    Discard(discarded.HistoryDeleted, events);
                    break;
                case SecretChatEmptyUpdate:
                    break;
                default:
                    throw new ArgumentException($"Unsupported secret chat update {update.GetType()}.", nameof(update));
            }
        }
        catch (SecretChatProtocolException error)
        {
            if (State != SecretChatSessionState.Discarded)
            {
                Discard(HistoryDeleted, events);
                events.Add(new SecretChatFatalEvent(ChatId, error.Message));
            }
            return new SecretChatUpdateResult(State, events, outbound);
        }
        return new SecretChatUpdateResult(State, events, outbound);
    }

    /// <summary>Encrypts and queues one ordinary message.</summary>
    public SecretChatOutboundPacket SendText(string text, SecretChatSendOptions? options, long nowUnixSeconds)
    {
        ArgumentNullException.ThrowIfNull(text);
        options ??= new SecretChatSendOptions();
        EnsureReady();
        if (options.TtlSeconds < 0)
            throw new ArgumentOutOfRangeException(nameof(options), "TTL cannot be negative.");
        SecretMedia? media = options.Media;
        SecretChatFileInfo? file = options.File;
        bool requiresFile = media is SecretPhotoMedia or SecretVideoMedia or SecretDocumentMedia or SecretAudioMedia;
        if (requiresFile)
        {
            if (file is null)
                throw new ArgumentException("Encrypted media requires uploaded file information.", nameof(options));
            int expectedFingerprint = media switch
            {
                SecretPhotoMedia photo => SecretFileCryptor.ComputeFingerprint(photo.Key, photo.Iv),
                SecretVideoMedia video => SecretFileCryptor.ComputeFingerprint(video.Key, video.Iv),
                SecretDocumentMedia document => SecretFileCryptor.ComputeFingerprint(document.Key, document.Iv),
                SecretAudioMedia audio => SecretFileCryptor.ComputeFingerprint(audio.Key, audio.Iv),
                _ => 0,
            };
            if (expectedFingerprint != file.KeyFingerprint)
                throw new ArgumentException("Encrypted file fingerprint does not match the media key.", nameof(options));
            long plaintextSize = media switch
            {
                SecretPhotoMedia photo => photo.Size,
                SecretVideoMedia video => video.Size,
                SecretDocumentMedia document => document.Size,
                SecretAudioMedia audio => audio.Size,
                _ => 0,
            };
            long encryptedSize = (plaintextSize + 15) & ~15L;
            if (file.Size != encryptedSize)
                throw new ArgumentException("Encrypted file size does not match the padded media size.", nameof(options));
        }
        else if (file is not null)
        {
            throw new ArgumentException("A file can only accompany encrypted media.", nameof(options));
        }

        var content = new SecretTextContent
        {
            RandomId = NextRandomId(),
            Text = text,
            TtlSeconds = options.TtlSeconds,
            Media = media,
            Entities = options.Entities,
            ViaBotName = options.ViaBotName,
            ReplyToRandomId = options.ReplyToRandomId,
            GroupedId = options.GroupedId,
            Silent = options.Silent,
        };
        var kind = requiresFile ? SecretChatOutboundKind.EncryptedFile : SecretChatOutboundKind.EncryptedMessage;
        return QueuePacket(content, content.RandomId, kind, file, options.Silent, nowUnixSeconds);
    }

    /// <summary>Encrypts and queues one service message.</summary>
    public SecretChatOutboundPacket SendService(SecretServiceAction action, long nowUnixSeconds)
    {
        ArgumentNullException.ThrowIfNull(action);
        EnsureReady();
        long randomId = NextRandomId();
        var content = new SecretServiceContent { RandomId = randomId, Action = action };
        return QueuePacket(content, randomId, SecretChatOutboundKind.EncryptedService, null, false, nowUnixSeconds);
    }

    /// <summary>Encrypts and queues a typing action.</summary>
    public SecretChatOutboundPacket SendTyping(SendMessageAction action, long nowUnixSeconds)
    {
        ArgumentNullException.ThrowIfNull(action);
        return SendService(new SecretTypingAction(action), nowUnixSeconds);
    }

    /// <summary>
    /// Starts a perfect-forward-secrecy re-key when the current key is old enough or has carried enough messages.
    /// Returns the queued RequestKey packet, or <see langword="null"/> when no re-key is due.
    /// </summary>
    public SecretChatOutboundPacket? MaybeStartRekey(long nowUnixSeconds)
    {
        if (State != SecretChatSessionState.Ready || _rekeyPhase != SecretChatRekeyPhase.None || _otherKey is not null ||
            _messagesUnderKey == 0)
            return null;
        bool tooMany = _messagesUnderKey >= SecretChatLimits.RekeyMessageThreshold;
        bool tooOld = nowUnixSeconds - _keyCreatedUnixSeconds >= (long)SecretChatLimits.RekeyAge.TotalSeconds;
        if (!tooMany && !tooOld)
            return null;

        var parameters = new SecretChatDhParameters(_dhG, _dhP);
        _rekeyHandshake = SecretChatKeyExchange.CreateInitiator(parameters);
        _rekeyExchangeId = NextRandomId();
        _rekeyInitiator = true;
        _rekeyCanAbort = true;
        _rekeyPhase = SecretChatRekeyPhase.AwaitingAccept;
        _rekeyPublicValue = _rekeyHandshake.PublicValue;
        return SendService(new SecretRequestKeyAction(_rekeyExchangeId, _rekeyPublicValue), nowUnixSeconds);
    }

    /// <summary>Removes a packet from the unsent queue after the transport confirmed it.</summary>
    public void ConfirmSent(long randomId)
    {
        int index = _unsent.FindIndex(packet => packet.RandomId == randomId);
        if (index >= 0)
            _unsent.RemoveAt(index);
    }

    /// <summary>Feeds one outer encrypted packet into the protocol.</summary>
    public SecretChatReceiveResult Receive(byte[] packet, int date, int qts, long nowUnixSeconds)
        => Receive(packet, date, qts, nowUnixSeconds, null);

    internal SecretChatReceiveResult Receive(byte[] packet, int date, int qts, long nowUnixSeconds, SecretChatFileInfo? file)
    {
        ArgumentNullException.ThrowIfNull(packet);
        EnsureReady();
        var events = new List<SecretChatEvent>();
        var outbound = new List<SecretChatOutboundPacket>();
        var resend = new List<SecretChatOutboundEntry>();
        try
        {
            SecretChatDecryptedPacket decrypted = DecryptWithRetainedKeys(packet, out bool usedCurrentKey);
            DecryptedMessageLayer layer = SecretChatTlCodec.DecodeLayer(decrypted.Payload);
            if (layer.Layer >= SecretChatLayers.Mtproto2 && decrypted.Encryption == SecretChatEncryption.Mtproto1)
            {
                return Fatal("The peer used MTProto 1.0 for a layer 73 or later message.", events);
            }
            if (decrypted.Encryption == SecretChatEncryption.Mtproto2)
                _peerUsesMtproto2 = true;
            if (layer.Layer > _observedPeerLayer)
            {
                _observedPeerLayer = layer.Layer;
                events.Add(new SecretChatPeerLayerEvent(ChatId, layer.Layer));
                if (layer.Layer > SecretChatLayers.Current)
                    events.Add(new SecretChatPeerLayerNewerEvent(ChatId, layer.Layer));
            }
            if (usedCurrentKey && _otherKey is not null)
                _sawNewKeyMessage = true;

            SecretServiceAction? action = (layer.Message as SecretServiceContent)?.Action;
            bool isResend = action is SecretResendAction;
            if (action is SecretResendAction resendAction)
            {
                IReadOnlyList<SecretChatOutboundEntry>? requested =
                    Sequence.CollectResend(resendAction.StartSeqNo, resendAction.EndSeqNo);
                if (requested is null)
                    return Fatal("The peer requested messages that are no longer retained.", events);
                resend.AddRange(requested);
                action = new SecretNoopAction();
            }

            SecretChatSequenceCheck check = Sequence.Inspect(layer.InSeqNo, layer.OutSeqNo, layer.Layer);
            switch (check.Status)
            {
                case SecretChatSequenceStatus.Abort:
                    return Fatal(check.Problem ?? "Sequence check failed.", events);
                case SecretChatSequenceStatus.Duplicate:
                    TryForgetOldKey(check.InIndex, events);
                    return new SecretChatReceiveResult(SecretChatDelivery.Duplicate, events, outbound, resend);
                case SecretChatSequenceStatus.Gap:
                    Sequence.Queue(check.OutIndex, packet, qts, date, file);
                    SecretChatResendRequest? request = Sequence.BuildResendRequest();
                    if (request is not null)
                    {
                        events.Add(new SecretChatGapEvent(ChatId, request.StartIndex, request.EndIndex));
                        outbound.Add(SendService(
                            new SecretResendAction(request.StartSeqNo, request.EndSeqNo), nowUnixSeconds));
                    }
                    return new SecretChatReceiveResult(SecretChatDelivery.Queued, events, outbound, resend);
            }

            if (isResend)
            {
                // The action was served above; the message itself is still sequenced and acknowledged.
                Sequence.Accept(check, layer.Layer);
            }
            else
            {
                ProcessContent(layer.Message, layer.Layer, date, nowUnixSeconds, events, outbound, file);
                Sequence.Accept(check, layer.Layer);
                ++_messagesUnderKey;
            }
            TryForgetOldKey(check.InIndex, events);

            while (Sequence.TakeNextReady() is { } pending)
            {
                SecretChatDecryptedPacket pendingDecrypted =
                    DecryptWithRetainedKeys(pending.Packet, out bool pendingUsedCurrent);
                DecryptedMessageLayer pendingLayer = SecretChatTlCodec.DecodeLayer(pendingDecrypted.Payload);
                if (pendingLayer.Layer >= SecretChatLayers.Mtproto2 &&
                    pendingDecrypted.Encryption == SecretChatEncryption.Mtproto1)
                {
                    return Fatal("A queued message used MTProto 1.0 for layer 73 or later.", events);
                }
                if (pendingUsedCurrent && _otherKey is not null)
                    _sawNewKeyMessage = true;
                if (pendingLayer.Layer > _observedPeerLayer)
                {
                    _observedPeerLayer = pendingLayer.Layer;
                    events.Add(new SecretChatPeerLayerEvent(ChatId, pendingLayer.Layer));
                }
                if ((pendingLayer.Message as SecretServiceContent)?.Action is SecretResendAction queuedResend)
                {
                    IReadOnlyList<SecretChatOutboundEntry>? requested =
                        Sequence.CollectResend(queuedResend.StartSeqNo, queuedResend.EndSeqNo);
                    if (requested is null)
                        return Fatal("A queued resend request cannot be satisfied.", events);
                    resend.AddRange(requested);
                }
                else
                {
                    ProcessContent(pendingLayer.Message, pendingLayer.Layer, pending.Date, nowUnixSeconds, events, outbound, pending.File);
                }
                Sequence.CommitPending(pending, pendingLayer.InSeqNo / 2, pendingLayer.Layer);
                ++_messagesUnderKey;
                TryForgetOldKey(pendingLayer.InSeqNo / 2, events);
            }

            if (Sequence.HasGap)
            {
                SecretChatResendRequest? request = Sequence.BuildResendRequest();
                if (request is not null)
                {
                    events.Add(new SecretChatGapEvent(ChatId, request.StartIndex, request.EndIndex));
                    outbound.Add(SendService(
                        new SecretResendAction(request.StartSeqNo, request.EndSeqNo), nowUnixSeconds));
                }
            }
            return new SecretChatReceiveResult(SecretChatDelivery.Delivered, events, outbound, resend);
        }
        catch (SecretChatProtocolException error)
        {
            return Fatal(error.Message, events);
        }
        catch (CryptographicException)
        {
            return Fatal("The peer packet did not authenticate with any retained key.", events);
        }
        catch (InvalidDataException error)
        {
            return Fatal(error.Message, events);
        }
    }

    /// <summary>Serializes this chat, wrapping key material with <paramref name="protector"/>.</summary>
    public SecretChatSnapshot ToSnapshot(ISecretChatKeyProtector protector)
    {
        ArgumentNullException.ThrowIfNull(protector);
        return new SecretChatSnapshot
        {
            ChatId = ChatId,
            AccessHash = AccessHash,
            PeerUserId = PeerUserId,
            PeerAccessHash = PeerAccessHash,
            Role = Role,
            State = State,
            HistoryDeleted = HistoryDeleted,
            TtlSeconds = TtlSeconds,
            DhG = _dhG,
            DhP = _dhP,
            CurrentKey = Protect(protector, SecretChatKeyPurpose.AuthKey, _currentKey),
            OtherKey = Protect(protector, SecretChatKeyPurpose.OtherAuthKey, _otherKey),
            CurrentFingerprint = _currentFingerprint,
            OtherFingerprint = _otherFingerprint,
            CanForgetOtherKey = _canForgetOtherKey,
            SawNewKeyMessage = _sawNewKeyMessage,
            LastOutSeqAtSwitch = _lastOutSeqAtSwitch,
            PeerUsesMtproto2 = _peerUsesMtproto2,
            ObservedPeerLayer = _observedPeerLayer,
            RekeyPhase = _rekeyPhase,
            RekeyExchangeId = _rekeyExchangeId,
            RekeyInitiator = _rekeyInitiator,
            RekeyPrivateExponent = ProtectExponent(protector, SecretChatKeyPurpose.PrivateExponent, _rekeyHandshake),
            HandshakePrivateExponent = ProtectExponent(protector, SecretChatKeyPurpose.HandshakeExponent, _handshake),
            PendingKey = Protect(protector, SecretChatKeyPurpose.PendingKey, _rekeyPendingKey),
            PendingFingerprint = _rekeyPendingFingerprint,
            RekeyPublicValue = _rekeyPublicValue,
            RekeyCanAbort = _rekeyCanAbort,
            NotifyLayerPending = false,
            KeyCreatedUnixSeconds = _keyCreatedUnixSeconds,
            MessagesUnderKey = _messagesUnderKey,
            Visualization = _visualization,
            Sequence = new SecretChatSequenceSnapshot(
                Sequence.SentCount,
                Sequence.ReceivedCount,
                Sequence.PeerAcknowledged,
                Sequence.PeerLayer,
                Sequence.RequestedEndIndex,
                Sequence.Outbound.Values.ToArray(),
                Sequence.Pending.Values.ToArray()),
            Unsent = _unsent.ToArray(),
        };
    }

    /// <summary>Restores a session from a snapshot and unwraps its keys.</summary>
    public static SecretChatSession Restore(SecretChatSnapshot snapshot, ISecretChatKeyProtector protector)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(protector);
        if (snapshot.Version != SecretChatSnapshot.CurrentVersion)
            throw new InvalidDataException($"Unsupported secret chat snapshot version {snapshot.Version}.");
        var parameters = new SecretChatDhParameters(snapshot.DhG, snapshot.DhP);
        var session = new SecretChatSession(
            snapshot.ChatId, snapshot.AccessHash, snapshot.PeerUserId, snapshot.PeerAccessHash, snapshot.Role, parameters)
        {
            State = snapshot.State,
            HistoryDeleted = snapshot.HistoryDeleted,
            TtlSeconds = snapshot.TtlSeconds,
            _currentFingerprint = snapshot.CurrentFingerprint,
            _otherFingerprint = snapshot.OtherFingerprint,
            _canForgetOtherKey = snapshot.CanForgetOtherKey,
            _sawNewKeyMessage = snapshot.SawNewKeyMessage,
            _lastOutSeqAtSwitch = snapshot.LastOutSeqAtSwitch,
            _peerUsesMtproto2 = snapshot.PeerUsesMtproto2,
            _observedPeerLayer = snapshot.ObservedPeerLayer,
            _rekeyPhase = snapshot.RekeyPhase,
            _rekeyExchangeId = snapshot.RekeyExchangeId,
            _rekeyInitiator = snapshot.RekeyInitiator,
            _rekeyPendingFingerprint = snapshot.PendingFingerprint,
            _rekeyPublicValue = snapshot.RekeyPublicValue,
            _rekeyCanAbort = snapshot.RekeyCanAbort,
            _keyCreatedUnixSeconds = snapshot.KeyCreatedUnixSeconds,
            _messagesUnderKey = snapshot.MessagesUnderKey,
            _visualization = snapshot.Visualization,
        };
        session._currentKey = Unprotect(
            protector, SecretChatKeyPurpose.AuthKey, snapshot.CurrentKey, snapshot.ChatId);
        session._otherKey = Unprotect(
            protector, SecretChatKeyPurpose.OtherAuthKey, snapshot.OtherKey, snapshot.ChatId);
        session._rekeyPendingKey = Unprotect(
            protector, SecretChatKeyPurpose.PendingKey, snapshot.PendingKey, snapshot.ChatId);
        if (session._currentKey is not null)
            session._currentCipher = new SecretChatCipher(session._currentKey);
        if (session._otherKey is not null)
            session._otherCipher = new SecretChatCipher(session._otherKey);
        session._handshake = RestoreExchange(protector, SecretChatKeyPurpose.HandshakeExponent,
            snapshot.HandshakePrivateExponent, snapshot.ChatId, parameters);
        session._rekeyHandshake = RestoreExchange(protector, SecretChatKeyPurpose.PrivateExponent,
            snapshot.RekeyPrivateExponent, snapshot.ChatId, parameters);
        if (snapshot.State == SecretChatSessionState.Ready && session._currentKey is null)
            throw new InvalidDataException("Ready secret chat snapshot has no current key.");
        session.Sequence.Restore(
            snapshot.Sequence.SentCount,
            snapshot.Sequence.ReceivedCount,
            snapshot.Sequence.PeerAcknowledged,
            snapshot.Sequence.PeerLayer,
            snapshot.Sequence.RequestedEndIndex,
            snapshot.Sequence.Outbound,
            snapshot.Sequence.Pending);
        session._unsent.AddRange(snapshot.Unsent);
        return session;
    }

    private SecretChatProtectedKey? ProtectExponent(ISecretChatKeyProtector protector, SecretChatKeyPurpose purpose,
        SecretChatKeyExchange? exchange)
    {
        if (exchange is null)
            return null;
        byte[] exponent = exchange.ExportPrivate();
        try { return protector.Protect(ChatId, purpose, exponent); }
        finally { CryptographicOperations.ZeroMemory(exponent); }
    }

    private static SecretChatKeyExchange? RestoreExchange(ISecretChatKeyProtector protector, SecretChatKeyPurpose purpose,
        SecretChatProtectedKey? wrapped, long chatId, SecretChatDhParameters parameters)
    {
        byte[]? exponent = Unprotect(protector, purpose, wrapped, chatId);
        if (exponent is null)
            return null;
        try { return SecretChatKeyExchange.Restore(parameters, exponent); }
        finally { CryptographicOperations.ZeroMemory(exponent); }
    }

    private void ApplyAccepted(
        SecretChatAcceptedUpdate accepted,
        long nowUnixSeconds,
        List<SecretChatEvent> events,
        List<SecretChatOutboundPacket> outbound)
    {
        if (State == SecretChatSessionState.Ready)
            return;
        if (State == SecretChatSessionState.Discarded)
            throw new SecretChatProtocolException("The chat was discarded.");
        if (Role == SecretChatRole.Creator)
        {
            if (_handshake is null)
                throw new SecretChatProtocolException("No pending creator handshake.");
            byte[] key = _handshake.Complete(accepted.GAOrB);
            _handshake.VerifyFingerprint(accepted.KeyFingerprint);
            _handshake.Dispose();
            _handshake = null;
            InstallInitialKey(key, accepted.KeyFingerprint, nowUnixSeconds);
        }
        else
        {
            if (accepted.KeyFingerprint != _currentFingerprint)
                throw new SecretChatProtocolException("The server reported a different secret chat key fingerprint.");
            if (State != SecretChatSessionState.WaitAcceptResponse)
                throw new SecretChatProtocolException("Unexpected encryptedChat for the accepting side.");
            _handshake?.Dispose();
            _handshake = null;
        }
        State = SecretChatSessionState.Ready;
        events.Add(new SecretChatKeyChangedEvent(ChatId, _currentFingerprint, Role == SecretChatRole.Creator));
        outbound.Add(SendService(
            new SecretNotifyLayerAction(SecretChatLayers.Current), nowUnixSeconds));
    }

    private void ProcessContent(
        SecretMessageContent content,
        int layer,
        int date,
        long nowUnixSeconds,
        List<SecretChatEvent> events,
        List<SecretChatOutboundPacket> outbound,
        SecretChatFileInfo? file)
    {
        switch (content)
        {
            case SecretUnknownContent:
                events.Add(new SecretChatUnsupportedMessageEvent(ChatId, layer));
                return;
            case SecretTextContent text:
                events.Add(new SecretChatTextEvent(ChatId, date, text) { File = file });
                return;
            case SecretServiceContent service:
                events.Add(new SecretChatServiceEvent(ChatId, date, service.Action));
                ProcessAction(service.Action, nowUnixSeconds, events, outbound);
                return;
            default:
                throw new SecretChatProtocolException($"Unsupported message content {content.GetType()}.");
        }
    }

    private void ProcessAction(
        SecretServiceAction action,
        long nowUnixSeconds,
        List<SecretChatEvent> events,
        List<SecretChatOutboundPacket> outbound)
    {
        switch (action)
        {
            case SecretSetMessageTtlAction ttl:
                TtlSeconds = Math.Max(0, ttl.TtlSeconds);
                events.Add(new SecretChatTtlChangedEvent(ChatId, TtlSeconds));
                return;
            case SecretReadMessagesAction read:
                events.Add(new SecretChatReadEvent(ChatId, read.RandomIds));
                return;
            case SecretDeleteMessagesAction delete:
                events.Add(new SecretChatDeletedEvent(ChatId, delete.RandomIds));
                return;
            case SecretScreenshotMessagesAction screenshot:
                events.Add(new SecretChatScreenshotEvent(ChatId, screenshot.RandomIds));
                return;
            case SecretFlushHistoryAction:
                events.Add(new SecretChatHistoryFlushedEvent(ChatId));
                return;
            case SecretTypingAction typing:
                events.Add(new SecretChatTypingEvent(ChatId, typing.Action));
                return;
            case SecretNotifyLayerAction notify:
                if (notify.Layer > _observedPeerLayer)
                {
                    _observedPeerLayer = notify.Layer;
                    events.Add(new SecretChatPeerLayerEvent(ChatId, notify.Layer));
                }
                return;
            case SecretRequestKeyAction request:
            {
                SecretChatOutboundPacket? packet = HandleRequestKey(request, nowUnixSeconds, events);
                if (packet is not null)
                    outbound.Add(packet);
                return;
            }
            case SecretAcceptKeyAction accept:
            {
                SecretChatOutboundPacket? packet = HandleAcceptKey(accept, nowUnixSeconds, events);
                if (packet is not null)
                    outbound.Add(packet);
                return;
            }
            case SecretCommitKeyAction commit:
                HandleCommitKey(commit, nowUnixSeconds, events);
                return;
            case SecretAbortKeyAction abort:
                HandleAbortKey(abort, events);
                return;
            case SecretNoopAction:
                return;
            case SecretResendAction:
                // Handled before sequencing; a resend request never reaches this switch.
                return;
            default:
                throw new SecretChatProtocolException($"Unsupported service action {action.GetType()}.");
        }
    }

    private SecretChatOutboundPacket? HandleRequestKey(
        SecretRequestKeyAction request,
        long nowUnixSeconds,
        List<SecretChatEvent> events)
    {
        if (request.GA.Length != SecretChatLimits.AuthKeySize)
            throw new SecretChatProtocolException("RequestKey carries an invalid public value.");
        if (_rekeyPhase == SecretChatRekeyPhase.AwaitingAccept && _rekeyInitiator)
        {
            if (request.ExchangeId < _rekeyExchangeId)
                return null;
            if (request.ExchangeId == _rekeyExchangeId)
            {
                ClearRekey();
                return null;
            }
            ClearRekey();
        }
        if (_rekeyPhase == SecretChatRekeyPhase.AwaitingCommit)
        {
            if (request.ExchangeId == _rekeyExchangeId && _rekeyPendingKey is not null &&
                _rekeyPublicValue is not null)
            {
                return SendService(
                    new SecretAcceptKeyAction(
                        _rekeyExchangeId, _rekeyPublicValue, _rekeyPendingFingerprint), nowUnixSeconds);
            }
            return SendService(new SecretAbortKeyAction(request.ExchangeId), nowUnixSeconds);
        }
        if (_rekeyPhase != SecretChatRekeyPhase.None || _otherKey is not null)
            return SendService(new SecretAbortKeyAction(request.ExchangeId), nowUnixSeconds);

        var parameters = new SecretChatDhParameters(_dhG, _dhP);
        var handshake = SecretChatKeyExchange.CreateResponder(parameters);
        try
        {
            byte[] key = handshake.Complete(request.GA);
            _rekeyPendingKey = key;
            _rekeyPendingFingerprint = handshake.Fingerprint;
            _rekeyPublicValue = (byte[])handshake.PublicValue.Clone();
            _rekeyExchangeId = request.ExchangeId;
            _rekeyInitiator = false;
            _rekeyCanAbort = true;
            _rekeyPhase = SecretChatRekeyPhase.AwaitingCommit;
            return SendService(
                new SecretAcceptKeyAction(_rekeyExchangeId, _rekeyPublicValue, _rekeyPendingFingerprint),
                nowUnixSeconds);
        }
        finally
        {
            handshake.Dispose();
        }
    }

    private SecretChatOutboundPacket? HandleAcceptKey(
        SecretAcceptKeyAction accept,
        long nowUnixSeconds,
        List<SecretChatEvent> events)
    {
        if (_rekeyPhase != SecretChatRekeyPhase.AwaitingAccept || !_rekeyInitiator ||
            accept.ExchangeId != _rekeyExchangeId || _rekeyHandshake is null)
            throw new SecretChatProtocolException("Unexpected AcceptKey.");
        byte[] key = _rekeyHandshake.Complete(accept.GB);
        _rekeyHandshake.VerifyFingerprint(accept.KeyFingerprint);
        long fingerprint = _rekeyHandshake.Fingerprint;
        _rekeyHandshake.Dispose();
        _rekeyHandshake = null;
        _rekeyCanAbort = false;

        var commit = SendService(
            new SecretCommitKeyAction(_rekeyExchangeId, fingerprint), nowUnixSeconds);
        InstallRekeyKey(key, fingerprint, localInitiated: true, nowUnixSeconds);
        _rekeyPhase = SecretChatRekeyPhase.None;
        _rekeyExchangeId = 0;
        _rekeyPublicValue = null;
        _rekeyPendingKey = null;
        _rekeyPendingFingerprint = 0;
        events.Add(new SecretChatKeyChangedEvent(ChatId, fingerprint, true));
        return commit;
    }

    private void HandleCommitKey(SecretCommitKeyAction commit, long nowUnixSeconds, List<SecretChatEvent> events)
    {
        if (_rekeyPhase != SecretChatRekeyPhase.AwaitingCommit || _rekeyInitiator ||
            commit.ExchangeId != _rekeyExchangeId || _rekeyPendingKey is null)
            throw new SecretChatProtocolException("Unexpected CommitKey.");
        if (commit.KeyFingerprint != _rekeyPendingFingerprint)
            throw new SecretChatProtocolException("CommitKey fingerprint mismatch.");
        byte[] key = _rekeyPendingKey;
        long fingerprint = _rekeyPendingFingerprint;
        _rekeyPendingKey = null;
        _rekeyPendingFingerprint = 0;
        _rekeyPublicValue = null;
        _rekeyPhase = SecretChatRekeyPhase.None;
        _rekeyExchangeId = 0;
        _rekeyCanAbort = false;
        InstallRekeyKey(key, fingerprint, localInitiated: false, nowUnixSeconds);
        events.Add(new SecretChatKeyChangedEvent(ChatId, fingerprint, false));
    }

    private void HandleAbortKey(SecretAbortKeyAction abort, List<SecretChatEvent> events)
    {
        if (abort.ExchangeId != _rekeyExchangeId)
            return;
        if (!_rekeyCanAbort)
            throw new SecretChatProtocolException("The peer aborted a re-key after AcceptKey or CommitKey was sent.");
        ClearRekey();
        events.Add(new SecretChatKeyAbortedEvent(ChatId, abort.ExchangeId));
    }

    private void InstallInitialKey(byte[] key, long fingerprint, long nowUnixSeconds)
    {
        _currentCipher?.Dispose();
        _currentKey = key;
        _currentFingerprint = fingerprint;
        _currentCipher = new SecretChatCipher(key);
        _keyCreatedUnixSeconds = nowUnixSeconds;
        _messagesUnderKey = 0;
        _visualization = SecretChatKeyVisualization.Create(key, key).Bytes;
    }

    private void InstallRekeyKey(byte[] key, long fingerprint, bool localInitiated, long nowUnixSeconds)
    {
        _otherCipher?.Dispose();
        _otherKey = _currentKey;
        _otherFingerprint = _currentFingerprint;
        _otherCipher = _currentCipher;
        _currentKey = key;
        _currentFingerprint = fingerprint;
        _currentCipher = new SecretChatCipher(key);
        _canForgetOtherKey = true;
        _sawNewKeyMessage = !localInitiated;
        _lastSwitchLocalInitiated = localInitiated;
        _lastOutSeqAtSwitch = Sequence.SentCount;
        _keyCreatedUnixSeconds = nowUnixSeconds;
        _messagesUnderKey = 0;
        if (_visualization is null)
            _visualization = SecretChatKeyVisualization.Create(key, key).Bytes;
    }

    private void TryForgetOldKey(int inIndex, List<SecretChatEvent> events)
    {
        if (_otherKey is null || !_canForgetOtherKey || Sequence.HasGap)
            return;
        if (_lastSwitchLocalInitiated && (!_sawNewKeyMessage || inIndex < _lastOutSeqAtSwitch))
            return;
        _otherCipher?.Dispose();
        _otherCipher = null;
        if (_otherKey is not null)
            CryptographicOperations.ZeroMemory(_otherKey);
        _otherKey = null;
        _otherFingerprint = 0;
        _canForgetOtherKey = false;
        events.Add(new SecretChatOldKeyForgottenEvent(ChatId));
    }

    private SecretChatDecryptedPacket DecryptWithRetainedKeys(byte[] packet, out bool usedCurrentKey)
    {
        if (packet.Length < 24)
            throw new InvalidDataException("Secret chat packet is too short.");
        ReadOnlySpan<byte> authKeyId = packet.AsSpan(0, 8);
        SecretChatCipher? cipher = null;
        usedCurrentKey = false;
        if (_currentCipher is not null && CryptographicOperations.FixedTimeEquals(authKeyId, _currentCipher.AuthKeyId))
        {
            cipher = _currentCipher;
            usedCurrentKey = true;
        }
        else if (_otherCipher is not null &&
                 CryptographicOperations.FixedTimeEquals(authKeyId, _otherCipher.AuthKeyId))
        {
            cipher = _otherCipher;
        }
        if (cipher is null)
            throw new SecretChatProtocolException("The packet uses an authorization key this chat does not retain.");
        bool allowMtproto1 = !_peerUsesMtproto2 && _observedPeerLayer < SecretChatLayers.Mtproto2;
        return cipher.Decrypt(packet, Role, allowMtproto1);
    }

    private SecretChatOutboundPacket QueuePacket(
        SecretMessageContent content,
        long randomId,
        SecretChatOutboundKind kind,
        SecretChatFileInfo? file,
        bool silent,
        long nowUnixSeconds)
    {
        EnsureReady();
        SecretChatCapabilities capabilities = Capabilities;
        var sequence = Sequence.PeekOutbound();
        var layer = new DecryptedMessageLayer(
            RandomBytes(),
            capabilities.OutgoingLayer,
            sequence.InSeqNo,
            sequence.OutSeqNo,
            content);
        byte[] plaintext = SecretChatTlCodec.EncodeLayer(layer, capabilities);
        byte[] packet;
        try
        {
            packet = CurrentCipher().Encrypt(plaintext, Role, SecretChatEncryption.Mtproto2);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
        Sequence.CommitOutbound(sequence, randomId, packet, kind, file, silent);
        ++_messagesUnderKey;
        var outbound = new SecretChatOutboundPacket(randomId, kind, packet, file, silent);
        _unsent.Add(new SecretChatUnsentPacket(randomId, kind, packet, file, silent));
        return outbound;
    }

    private SecretChatCipher CurrentCipher()
    {
        if (_currentKey is null)
            throw new SecretChatProtocolException("The secret chat has no current key.");
        _currentCipher ??= new SecretChatCipher(_currentKey);
        return _currentCipher;
    }

    private void Discard(bool historyDeleted, List<SecretChatEvent> events)
    {
        HistoryDeleted = historyDeleted;
        State = SecretChatSessionState.Discarded;
        ReleaseKeys();
        events.Add(new SecretChatDiscardedEvent(ChatId, historyDeleted));
    }

    // Releases secrets without generating a protocol event or changing remote chat state.
    internal void ReleaseKeys()
    {
        _currentCipher?.Dispose();
        _otherCipher?.Dispose();
        _currentCipher = null;
        _otherCipher = null;
        if (_currentKey is not null)
            CryptographicOperations.ZeroMemory(_currentKey);
        if (_otherKey is not null)
            CryptographicOperations.ZeroMemory(_otherKey);
        _currentKey = null;
        _otherKey = null;
        _handshake?.Dispose();
        _handshake = null;
        ClearRekey();
    }

    private void ClearRekey()
    {
        _rekeyHandshake?.Dispose();
        _rekeyHandshake = null;
        if (_rekeyPendingKey is not null)
            CryptographicOperations.ZeroMemory(_rekeyPendingKey);
        _rekeyPendingKey = null;
        _rekeyPendingFingerprint = 0;
        _rekeyPublicValue = null;
        _rekeyPhase = SecretChatRekeyPhase.None;
        _rekeyExchangeId = 0;
        _rekeyCanAbort = false;
    }

    private SecretChatReceiveResult Fatal(string reason, List<SecretChatEvent> events)
    {
        var discardEvents = new List<SecretChatEvent>(events);
        Discard(HistoryDeleted, discardEvents);
        discardEvents.Add(new SecretChatFatalEvent(ChatId, reason));
        return new SecretChatReceiveResult(SecretChatDelivery.Fatal, discardEvents, [], [], reason);
    }

    private void EnsureReady()
    {
        if (State != SecretChatSessionState.Ready)
            throw new InvalidOperationException($"Secret chat is {State}, not Ready.");
    }

    private static long NextRandomId()
    {
        Span<byte> bytes = stackalloc byte[8];
        long value;
        do
        {
            RandomNumberGenerator.Fill(bytes);
            value = BinaryPrimitives.ReadInt64LittleEndian(bytes);
        }
        while (value == 0);
        return value;
    }

    private static byte[] RandomBytes()
    {
        byte[] bytes = new byte[SecretChatLimits.LayerRandomBytes];
        RandomNumberGenerator.Fill(bytes);
        return bytes;
    }

    private SecretChatProtectedKey? Protect(
        ISecretChatKeyProtector protector,
        SecretChatKeyPurpose purpose,
        byte[]? key)
        => key is null ? null : protector.Protect(ChatId, purpose, key);

    private static byte[]? Unprotect(
        ISecretChatKeyProtector protector,
        SecretChatKeyPurpose purpose,
        SecretChatProtectedKey? key,
        long chatId)
        => key is null ? null : protector.Unprotect(chatId, purpose, key);
}
