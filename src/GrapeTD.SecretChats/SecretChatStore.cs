using System.Buffers.Binary;
using System.Security.Cryptography;
using GrapeTD.Tl;

namespace GrapeTD.SecretChats;

/// <summary>Which secret chat secret a protected blob holds. Bound into the authentication tag.</summary>
public enum SecretChatKeyPurpose : byte
{
    /// <summary>The current chat authorization key.</summary>
    AuthKey = 1,

    /// <summary>The previous authorization key retained while gaps close.</summary>
    OtherAuthKey = 2,

    /// <summary>A re-key result not yet installed as current.</summary>
    PendingKey = 3,

    /// <summary>A Diffie-Hellman private exponent awaiting the peer's answer.</summary>
    PrivateExponent = 4,
    /// <summary>The private exponent for the initial chat handshake.</summary>
    HandshakeExponent = 5,
}

/// <summary>Wrapped key material as stored in a snapshot.</summary>
public sealed record SecretChatProtectedKey(byte[] Nonce, byte[] Ciphertext);

/// <summary>Wraps secret chat key material before it enters a snapshot.</summary>
public interface ISecretChatKeyProtector
{
    /// <summary>Authenticates and encrypts one key for one chat and purpose.</summary>
    SecretChatProtectedKey Protect(long chatId, SecretChatKeyPurpose purpose, ReadOnlySpan<byte> key);

    /// <summary>Authenticates and decrypts one key, throwing <see cref="InvalidDataException"/> on tampering.</summary>
    byte[] Unprotect(long chatId, SecretChatKeyPurpose purpose, SecretChatProtectedKey key);
}

/// <summary>Protects secret chat keys with AES-256-GCM under an application-owned key held outside the snapshot.</summary>
public sealed class AesGcmSecretChatKeyProtector : ISecretChatKeyProtector, IDisposable
{
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private readonly Lock _gate = new();
    private readonly byte[] _key;
    private bool _disposed;

    /// <summary>Creates a protector over a 32-byte application key.</summary>
    public AesGcmSecretChatKeyProtector(ReadOnlySpan<byte> key)
    {
        if (key.Length != 32)
            throw new ArgumentException("The secret chat protection key must be 32 bytes.", nameof(key));
        _key = key.ToArray();
    }

    /// <inheritdoc />
    public SecretChatProtectedKey Protect(long chatId, SecretChatKeyPurpose purpose, ReadOnlySpan<byte> key)
    {
        if (key.Length != SecretChatLimits.AuthKeySize)
            throw new ArgumentException("Secret chat key material must be 256 bytes.", nameof(key));
        Span<byte> nonce = stackalloc byte[NonceSize];
        RandomNumberGenerator.Fill(nonce);
        byte[] wrapped = new byte[key.Length + TagSize];
        Span<byte> context = stackalloc byte[13];
        WriteContext(chatId, purpose, context);
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            using var aes = new AesGcm(_key, TagSize);
            aes.Encrypt(nonce, key, wrapped.AsSpan(0, key.Length), wrapped.AsSpan(key.Length), context);
        }
        return new SecretChatProtectedKey(nonce.ToArray(), wrapped);
    }

    /// <inheritdoc />
    public byte[] Unprotect(long chatId, SecretChatKeyPurpose purpose, SecretChatProtectedKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Nonce.Length != NonceSize || key.Ciphertext.Length != SecretChatLimits.AuthKeySize + TagSize)
            throw new InvalidDataException("The snapshot does not contain a supported wrapped secret chat key.");
        Span<byte> context = stackalloc byte[13];
        WriteContext(chatId, purpose, context);
        byte[] plaintext = new byte[SecretChatLimits.AuthKeySize];
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            using var aes = new AesGcm(_key, TagSize);
            try
            {
                aes.Decrypt(
                    key.Nonce,
                    key.Ciphertext.AsSpan(0, SecretChatLimits.AuthKeySize),
                    key.Ciphertext.AsSpan(SecretChatLimits.AuthKeySize),
                    plaintext,
                    context);
                return plaintext;
            }
            catch (CryptographicException error)
            {
                CryptographicOperations.ZeroMemory(plaintext);
                throw new InvalidDataException("The wrapped secret chat key did not authenticate.", error);
            }
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
                return;
            CryptographicOperations.ZeroMemory(_key);
            _disposed = true;
        }
    }

    private static void WriteContext(long chatId, SecretChatKeyPurpose purpose, Span<byte> context)
    {
        "SCK1"u8.CopyTo(context);
        BinaryPrimitives.WriteInt64LittleEndian(context[4..], chatId);
        context[12] = (byte)purpose;
    }
}

/// <summary>Re-key state persisted across restarts.</summary>
public enum SecretChatRekeyPhase
{
    /// <summary>No re-keying instance is active.</summary>
    None,

    /// <summary>This side sent RequestKey and awaits AcceptKey.</summary>
    AwaitingAccept,

    /// <summary>This side sent AcceptKey and awaits CommitKey.</summary>
    AwaitingCommit,
}

/// <summary>Serializable sequence state.</summary>
public sealed record SecretChatSequenceSnapshot(
    int SentCount,
    int ReceivedCount,
    int PeerAcknowledged,
    int PeerLayer,
    int RequestedEndIndex,
    IReadOnlyList<SecretChatOutboundEntry> Outbound,
    IReadOnlyList<SecretChatPendingEntry> Pending);

/// <summary>One generated packet not yet confirmed by the transport.</summary>
public sealed record SecretChatUnsentPacket(
    long RandomId,
    SecretChatOutboundKind Kind,
    byte[] Packet,
    SecretChatFileInfo? File,
    bool Silent);

/// <summary>Complete persisted state of one secret chat.</summary>
public sealed record SecretChatSnapshot
{
    /// <summary>Snapshot format version written by this build.</summary>
    public const int CurrentVersion = 3;

    /// <summary>Format version of this snapshot.</summary>
    public int Version { get; init; } = CurrentVersion;

    /// <summary>Secret chat identifier.</summary>
    public required long ChatId { get; init; }

    /// <summary>Secret chat access hash used by RPC.</summary>
    public long AccessHash { get; init; }

    /// <summary>Peer user identifier.</summary>
    public required long PeerUserId { get; init; }

    /// <summary>Peer user access hash, when known.</summary>
    public long PeerAccessHash { get; init; }

    /// <summary>This side's role.</summary>
    public required SecretChatRole Role { get; init; }

    /// <summary>Handshake/session state.</summary>
    public required SecretChatSessionState State { get; init; }

    /// <summary>Whether the peer deleted the history when discarding the chat.</summary>
    public bool HistoryDeleted { get; init; }

    /// <summary>Default self-destruct timer in seconds.</summary>
    public int TtlSeconds { get; init; }

    /// <summary>Diffie-Hellman generator.</summary>
    public int DhG { get; init; }

    /// <summary>Diffie-Hellman prime, 256 bytes.</summary>
    public byte[] DhP { get; init; } = [];

    /// <summary>Current authorization key, wrapped.</summary>
    public SecretChatProtectedKey? CurrentKey { get; init; }

    /// <summary>Previous authorization key retained while gaps close, wrapped.</summary>
    public SecretChatProtectedKey? OtherKey { get; init; }

    /// <summary>Current key fingerprint.</summary>
    public long CurrentFingerprint { get; init; }

    /// <summary>Previous key fingerprint.</summary>
    public long OtherFingerprint { get; init; }

    /// <summary>Whether the previous key may be forgotten once gaps close.</summary>
    public bool CanForgetOtherKey { get; init; }

    /// <summary>Whether a message under the current key arrived after a switch.</summary>
    public bool SawNewKeyMessage { get; init; }

    /// <summary>Outbound sequence at the last key switch, used before forgetting the old key.</summary>
    public int LastOutSeqAtSwitch { get; init; }

    /// <summary>Whether the peer was observed using MTProto 2.0.</summary>
    public bool PeerUsesMtproto2 { get; init; }

    /// <summary>Highest peer layer observed in any packet.</summary>
    public int ObservedPeerLayer { get; init; }

    /// <summary>Re-key phase.</summary>
    public SecretChatRekeyPhase RekeyPhase { get; init; }

    /// <summary>Re-key exchange identifier.</summary>
    public long RekeyExchangeId { get; init; }

    /// <summary>Whether this side initiated the active re-key.</summary>
    public bool RekeyInitiator { get; init; }

    /// <summary>Private exponent of the active re-key, wrapped.</summary>
    public SecretChatProtectedKey? RekeyPrivateExponent { get; init; }

    /// <summary>Private exponent of the initial handshake, wrapped separately from re-keying.</summary>
    public SecretChatProtectedKey? HandshakePrivateExponent { get; init; }

    /// <summary>Pending re-key result, wrapped.</summary>
    public SecretChatProtectedKey? PendingKey { get; init; }

    /// <summary>Pending re-key fingerprint.</summary>
    public long PendingFingerprint { get; init; }

    /// <summary>Public value this side sent for the active re-key.</summary>
    public byte[]? RekeyPublicValue { get; init; }

    /// <summary>Whether the active re-key may still be aborted locally.</summary>
    public bool RekeyCanAbort { get; init; }

    /// <summary>Whether a layer notification still has to be delivered.</summary>
    public bool NotifyLayerPending { get; init; }

    /// <summary>Unix time when the current key was installed.</summary>
    public long KeyCreatedUnixSeconds { get; init; }

    /// <summary>Messages encrypted under the current key.</summary>
    public int MessagesUnderKey { get; init; }

    /// <summary>Key visualization material, when the chat is ready.</summary>
    public byte[]? Visualization { get; init; }

    /// <summary>Sequence counters, pending inbound, and unacknowledged outbound packets.</summary>
    public required SecretChatSequenceSnapshot Sequence { get; init; }

    /// <summary>Packets generated but not yet confirmed by the transport.</summary>
    public IReadOnlyList<SecretChatUnsentPacket> Unsent { get; init; } = [];
}

/// <summary>Whole-store snapshot: durable qts plus every secret chat.</summary>
public sealed record SecretChatStoreSnapshot
{
    /// <summary>Snapshot format version written by this build.</summary>
    public const int CurrentVersion = 1;

    /// <summary>Format version.</summary>
    public int Version { get; init; } = CurrentVersion;

    /// <summary>Highest qts for which every event is processed or durably queued.</summary>
    public int DurableQts { get; init; }

    /// <summary>All known secret chats.</summary>
    public required IReadOnlyList<SecretChatSnapshot> Chats { get; init; }
}

/// <summary>Persists secret chat state. Implementations must publish a snapshot only after a complete flush.</summary>
public interface ISecretChatStore
{
    /// <summary>Loads the committed snapshot, or <see langword="null"/> when none exists.</summary>
    ValueTask<SecretChatStoreSnapshot?> LoadAsync(CancellationToken cancellationToken = default);

    /// <summary>Commits one complete snapshot atomically.</summary>
    ValueTask SaveAsync(SecretChatStoreSnapshot snapshot, CancellationToken cancellationToken = default);

    /// <summary>Removes the snapshot.</summary>
    ValueTask ClearAsync(CancellationToken cancellationToken = default);
}

/// <summary>In-memory store for tests and for callers that persist elsewhere. Saves round-trip through the codec.</summary>
public sealed class InMemorySecretChatStore : ISecretChatStore
{
    private readonly Lock _gate = new();
    private byte[]? _bytes;

    /// <inheritdoc />
    public ValueTask<SecretChatStoreSnapshot?> LoadAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            if (_bytes is null)
                return ValueTask.FromResult<SecretChatStoreSnapshot?>(null);
            return ValueTask.FromResult<SecretChatStoreSnapshot?>(SecretChatStateCodec.DecodeStore(_bytes));
        }
    }

    /// <inheritdoc />
    public ValueTask SaveAsync(SecretChatStoreSnapshot snapshot, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        cancellationToken.ThrowIfCancellationRequested();
        byte[] bytes = SecretChatStateCodec.EncodeStore(snapshot);
        lock (_gate)
            _bytes = bytes;
        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask ClearAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
            _bytes = null;
        return ValueTask.CompletedTask;
    }
}

/// <summary>Writes the snapshot to one file with an atomic replace. Key material is wrapped, packets are ciphertext.</summary>
public sealed class FileSecretChatStore : ISecretChatStore
{
    private readonly string _path;
    private readonly Lock _gate = new();

    /// <summary>Creates a store at <paramref name="path"/>; the parent directory must exist.</summary>
    public FileSecretChatStore(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        _path = Path.GetFullPath(path);
    }

    /// <inheritdoc />
    public async ValueTask<SecretChatStoreSnapshot?> LoadAsync(CancellationToken cancellationToken = default)
    {
        byte[] bytes;
        lock (_gate)
        {
            if (!File.Exists(_path))
                return null;
        }
        bytes = await File.ReadAllBytesAsync(_path, cancellationToken).ConfigureAwait(false);
        return SecretChatStateCodec.DecodeStore(bytes);
    }

    /// <inheritdoc />
    public async ValueTask SaveAsync(SecretChatStoreSnapshot snapshot, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        byte[] bytes = SecretChatStateCodec.EncodeStore(snapshot);
        string directory = Path.GetDirectoryName(_path)!;
        string temporary = Path.Combine(directory, $".{Path.GetFileName(_path)}.{Guid.NewGuid():N}.tmp");
        try
        {
            await using (var stream = new FileStream(
                temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096,
                FileOptions.Asynchronous | FileOptions.WriteThrough))
            {
                await stream.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                stream.Flush(flushToDisk: true);
            }
            lock (_gate)
                File.Move(temporary, _path, overwrite: true);
        }
        catch
        {
            try { File.Delete(temporary); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            throw;
        }
    }

    /// <inheritdoc />
    public ValueTask ClearAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            if (File.Exists(_path))
                File.Delete(_path);
        }
        return ValueTask.CompletedTask;
    }
}

/// <summary>Binary codec for <see cref="SecretChatStoreSnapshot"/>. Not a wire format.</summary>
public static class SecretChatStateCodec
{
    private const uint StoreMagic = 0x53435347; // "GSCS"
    private const uint ChatMagic = 0x53434347;  // "GCCS"
    private const int MaxChats = 10_000;
    private const int MaxPackets = SecretChatLimits.MaxUnacknowledgedOutbound + SecretChatLimits.MaxPendingInbound + 64;

    /// <summary>Encodes a whole store snapshot.</summary>
    public static byte[] EncodeStore(SecretChatStoreSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        if (snapshot.Version != SecretChatStoreSnapshot.CurrentVersion)
            throw new ArgumentException($"Unsupported store snapshot version {snapshot.Version}.", nameof(snapshot));
        if (snapshot.DurableQts < 0)
            throw new ArgumentException("Durable qts cannot be negative.", nameof(snapshot));
        var writer = new TlBuilder();
        writer.WriteUInt32(StoreMagic);
        writer.WriteInt32(SecretChatStoreSnapshot.CurrentVersion);
        writer.WriteInt32(snapshot.DurableQts);
        writer.WriteInt32(snapshot.Chats.Count);
        foreach (SecretChatSnapshot chat in snapshot.Chats)
            WriteChat(writer, chat);
        return writer.ToArray();
    }

    /// <summary>Decodes a whole store snapshot and rejects unknown versions or trailing bytes.</summary>
    public static SecretChatStoreSnapshot DecodeStore(ReadOnlySpan<byte> bytes)
    {
        var reader = new TlReader(bytes);
        if (reader.ReadUInt32() != StoreMagic)
            throw new InvalidDataException("Secret chat store magic is wrong.");
        int version = reader.ReadInt32();
        if (version != SecretChatStoreSnapshot.CurrentVersion)
            throw new InvalidDataException($"Unsupported secret chat store version {version}.");
        int durableQts = reader.ReadInt32();
        if (durableQts < 0)
            throw new InvalidDataException("Durable qts is negative.");
        int chatCount = ReadCount(ref reader, MaxChats);
        var chats = new List<SecretChatSnapshot>(chatCount);
        var ids = new HashSet<long>();
        for (int index = 0; index < chatCount; ++index)
        {
            SecretChatSnapshot chat = ReadChat(ref reader);
            if (!ids.Add(chat.ChatId))
                throw new InvalidDataException("Secret chat store contains a duplicate chat.");
            chats.Add(chat);
        }
        reader.RequireEnd();
        return new SecretChatStoreSnapshot { Version = version, DurableQts = durableQts, Chats = chats };
    }

    private static void WriteChat(TlBuilder writer, SecretChatSnapshot chat)
    {
        if (chat.Version != SecretChatSnapshot.CurrentVersion)
            throw new ArgumentException($"Unsupported chat snapshot version {chat.Version}.", nameof(chat));
        writer.WriteUInt32(ChatMagic);
        writer.WriteInt32(chat.Version);
        writer.WriteInt64(chat.ChatId);
        writer.WriteInt64(chat.AccessHash);
        writer.WriteInt64(chat.PeerUserId);
        writer.WriteInt64(chat.PeerAccessHash);
        writer.WriteInt32((int)chat.Role);
        writer.WriteInt32((int)chat.State);
        writer.WriteInt32(chat.HistoryDeleted ? 1 : 0);
        writer.WriteInt32(chat.TtlSeconds);
        writer.WriteInt32(chat.DhG);
        writer.WriteBytes(chat.DhP);
        WriteProtected(writer, chat.CurrentKey);
        WriteProtected(writer, chat.OtherKey);
        writer.WriteInt64(chat.CurrentFingerprint);
        writer.WriteInt64(chat.OtherFingerprint);
        writer.WriteInt32(chat.CanForgetOtherKey ? 1 : 0);
        writer.WriteInt32(chat.SawNewKeyMessage ? 1 : 0);
        writer.WriteInt32(chat.LastOutSeqAtSwitch);
        writer.WriteInt32(chat.PeerUsesMtproto2 ? 1 : 0);
        writer.WriteInt32(chat.ObservedPeerLayer);
        writer.WriteInt32((int)chat.RekeyPhase);
        writer.WriteInt64(chat.RekeyExchangeId);
        writer.WriteInt32(chat.RekeyInitiator ? 1 : 0);
        WriteProtected(writer, chat.RekeyPrivateExponent);
        WriteProtected(writer, chat.PendingKey);
        writer.WriteInt64(chat.PendingFingerprint);
        WriteOptionalBytes(writer, chat.RekeyPublicValue);
        writer.WriteInt32(chat.RekeyCanAbort ? 1 : 0);
        writer.WriteInt32(chat.NotifyLayerPending ? 1 : 0);
        writer.WriteInt64(chat.KeyCreatedUnixSeconds);
        writer.WriteInt32(chat.MessagesUnderKey);
        WriteOptionalBytes(writer, chat.Visualization);
        WriteSequence(writer, chat.Sequence);
        writer.WriteInt32(chat.Unsent.Count);
        foreach (SecretChatUnsentPacket packet in chat.Unsent)
        {
            writer.WriteInt64(packet.RandomId);
            writer.WriteInt32((int)packet.Kind);
            writer.WriteBytes(packet.Packet);
            WriteFile(writer, packet.File);
            writer.WriteInt32(packet.Silent ? 1 : 0);
        }
        WriteProtected(writer, chat.HandshakePrivateExponent);
    }

    private static SecretChatSnapshot ReadChat(ref TlReader reader)
    {
        if (reader.ReadUInt32() != ChatMagic)
            throw new InvalidDataException("Secret chat snapshot magic is wrong.");
        int version = reader.ReadInt32();
        if (version is < 1 or > SecretChatSnapshot.CurrentVersion)
            throw new InvalidDataException($"Unsupported secret chat snapshot version {version}.");
        long chatId = reader.ReadInt64();
        long accessHash = reader.ReadInt64();
        long peerUserId = reader.ReadInt64();
        long peerAccessHash = reader.ReadInt64();
        var role = (SecretChatRole)reader.ReadInt32();
        var state = (SecretChatSessionState)reader.ReadInt32();
        if (!Enum.IsDefined(role) || !Enum.IsDefined(state))
            throw new InvalidDataException("Secret chat snapshot contains an unknown role or state.");
        bool historyDeleted = ReadBool(ref reader);
        int ttl = reader.ReadInt32();
        int dhG = reader.ReadInt32();
        byte[] dhP = reader.ReadBytes();
        if (ttl < 0 || dhP.Length != SecretChatLimits.AuthKeySize)
            throw new InvalidDataException("Secret chat snapshot has invalid TTL or DH parameters.");
        SecretChatProtectedKey? currentKey = ReadProtected(ref reader);
        SecretChatProtectedKey? otherKey = ReadProtected(ref reader);
        long currentFingerprint = reader.ReadInt64();
        long otherFingerprint = reader.ReadInt64();
        bool canForget = ReadBool(ref reader);
        bool sawNewKey = ReadBool(ref reader);
        int lastOutSeq = reader.ReadInt32();
        bool peerUsesMtproto2 = ReadBool(ref reader);
        int observedPeerLayer = reader.ReadInt32();
        var rekeyPhase = (SecretChatRekeyPhase)reader.ReadInt32();
        if (!Enum.IsDefined(rekeyPhase))
            throw new InvalidDataException("Secret chat snapshot contains an unknown re-key phase.");
        long exchangeId = reader.ReadInt64();
        bool rekeyInitiator = ReadBool(ref reader);
        SecretChatProtectedKey? privateExponent = ReadProtected(ref reader);
        SecretChatProtectedKey? pendingKey = ReadProtected(ref reader);
        long pendingFingerprint = reader.ReadInt64();
        byte[]? rekeyPublic = ReadOptionalBytes(ref reader);
        bool rekeyCanAbort = ReadBool(ref reader);
        bool notifyPending = ReadBool(ref reader);
        long keyCreated = reader.ReadInt64();
        int messagesUnderKey = reader.ReadInt32();
        byte[]? visualization = ReadOptionalBytes(ref reader);
        if (visualization is { Length: not 36 })
            throw new InvalidDataException("Secret chat snapshot visualization has an invalid length.");
        SecretChatSequenceSnapshot sequence = ReadSequence(ref reader, version);
        int unsentCount = ReadCount(ref reader, MaxPackets);
        var unsent = new List<SecretChatUnsentPacket>(unsentCount);
        for (int index = 0; index < unsentCount; ++index)
        {
            long randomId = reader.ReadInt64();
            var kind = (SecretChatOutboundKind)reader.ReadInt32();
            if (!Enum.IsDefined(kind))
                throw new InvalidDataException("Secret chat snapshot contains an unknown packet kind.");
            byte[] packet = reader.ReadBytes();
            SecretChatFileInfo? file = ReadFile(ref reader);
            bool silent = ReadBool(ref reader);
            if (kind == SecretChatOutboundKind.EncryptedFile && file is null)
                throw new InvalidDataException("Encrypted file packet has no file information.");
            unsent.Add(new SecretChatUnsentPacket(randomId, kind, packet, file, silent));
        }
        var handshake = version >= 2 ? ReadProtected(ref reader) : null;
        return new SecretChatSnapshot
        {
            Version = SecretChatSnapshot.CurrentVersion,
            ChatId = chatId,
            AccessHash = accessHash,
            PeerUserId = peerUserId,
            PeerAccessHash = peerAccessHash,
            Role = role,
            State = state,
            HistoryDeleted = historyDeleted,
            TtlSeconds = ttl,
            DhG = dhG,
            DhP = dhP,
            CurrentKey = currentKey,
            OtherKey = otherKey,
            CurrentFingerprint = currentFingerprint,
            OtherFingerprint = otherFingerprint,
            CanForgetOtherKey = canForget,
            SawNewKeyMessage = sawNewKey,
            LastOutSeqAtSwitch = lastOutSeq,
            PeerUsesMtproto2 = peerUsesMtproto2,
            ObservedPeerLayer = observedPeerLayer,
            RekeyPhase = rekeyPhase,
            RekeyExchangeId = exchangeId,
            RekeyInitiator = rekeyInitiator,
            RekeyPrivateExponent = privateExponent,
            HandshakePrivateExponent = handshake,
            PendingKey = pendingKey,
            PendingFingerprint = pendingFingerprint,
            RekeyPublicValue = rekeyPublic,
            RekeyCanAbort = rekeyCanAbort,
            NotifyLayerPending = notifyPending,
            KeyCreatedUnixSeconds = keyCreated,
            MessagesUnderKey = messagesUnderKey,
            Visualization = visualization,
            Sequence = sequence,
            Unsent = unsent,
        };
    }

    private static void WriteSequence(TlBuilder writer, SecretChatSequenceSnapshot sequence)
    {
        writer.WriteInt32(sequence.SentCount);
        writer.WriteInt32(sequence.ReceivedCount);
        writer.WriteInt32(sequence.PeerAcknowledged);
        writer.WriteInt32(sequence.PeerLayer);
        writer.WriteInt32(sequence.RequestedEndIndex);
        writer.WriteInt32(sequence.Outbound.Count);
        foreach (SecretChatOutboundEntry entry in sequence.Outbound)
        {
            writer.WriteInt32(entry.OutIndex);
            writer.WriteInt64(entry.RandomId);
            writer.WriteInt32((int)entry.Kind);
            writer.WriteBytes(entry.Packet);
            WriteFile(writer, entry.File);
            writer.WriteInt32(entry.Silent ? 1 : 0);
        }
        writer.WriteInt32(sequence.Pending.Count);
        foreach (SecretChatPendingEntry entry in sequence.Pending)
        {
            writer.WriteInt32(entry.OutIndex);
            writer.WriteBytes(entry.Packet);
            writer.WriteInt32(entry.Qts);
            writer.WriteInt32(entry.Date);
            WriteFile(writer, entry.File);
        }
    }

    private static SecretChatSequenceSnapshot ReadSequence(ref TlReader reader, int version)
    {
        int sentCount = reader.ReadInt32();
        int receivedCount = reader.ReadInt32();
        int peerAcknowledged = reader.ReadInt32();
        int peerLayer = reader.ReadInt32();
        int requestedEnd = reader.ReadInt32();
        if (sentCount < 0 || receivedCount < 0 || peerAcknowledged < 0 ||
            peerAcknowledged > sentCount || peerLayer < 0)
            throw new InvalidDataException("Secret chat sequence snapshot is inconsistent.");
        int outboundCount = ReadCount(ref reader, SecretChatLimits.MaxUnacknowledgedOutbound);
        var outbound = new List<SecretChatOutboundEntry>(outboundCount);
        for (int index = 0; index < outboundCount; ++index)
        {
            int outIndex = reader.ReadInt32();
            long randomId = reader.ReadInt64();
            var kind = (SecretChatOutboundKind)reader.ReadInt32();
            if (!Enum.IsDefined(kind))
                throw new InvalidDataException("Secret chat snapshot contains an unknown outbound kind.");
            byte[] packet = reader.ReadBytes();
            SecretChatFileInfo? file = ReadFile(ref reader);
            bool silent = ReadBool(ref reader);
            if (kind == SecretChatOutboundKind.EncryptedFile && file is null)
                throw new InvalidDataException("Encrypted file outbound packet has no file information.");
            if (outIndex < 0 || outIndex >= sentCount)
                throw new InvalidDataException("Secret chat snapshot contains an out-of-range outbound index.");
            outbound.Add(new SecretChatOutboundEntry(outIndex, randomId, kind, packet, file, silent));
        }
        int pendingCount = ReadCount(ref reader, SecretChatLimits.MaxPendingInbound);
        var pending = new List<SecretChatPendingEntry>(pendingCount);
        for (int index = 0; index < pendingCount; ++index)
        {
            int outIndex = reader.ReadInt32();
            byte[] packet = reader.ReadBytes();
            int qts = reader.ReadInt32();
            int date = reader.ReadInt32();
            if (qts < 0)
                throw new InvalidDataException("Pending secret chat message has negative qts.");
            pending.Add(new SecretChatPendingEntry(outIndex, packet, qts, date)
            {
                File = version >= 3 ? ReadFile(ref reader) : null,
            });
        }
        return new SecretChatSequenceSnapshot(
            sentCount, receivedCount, peerAcknowledged, peerLayer, requestedEnd, outbound, pending);
    }

    private static void WriteProtected(TlBuilder writer, SecretChatProtectedKey? key)
    {
        writer.WriteInt32(key is null ? 0 : 1);
        if (key is null)
            return;
        writer.WriteBytes(key.Nonce);
        writer.WriteBytes(key.Ciphertext);
    }

    private static SecretChatProtectedKey? ReadProtected(ref TlReader reader)
    {
        if (!ReadBool(ref reader))
            return null;
        byte[] nonce = reader.ReadBytes();
        byte[] ciphertext = reader.ReadBytes();
        if (nonce.Length != 12 || ciphertext.Length != SecretChatLimits.AuthKeySize + 16)
            throw new InvalidDataException("Wrapped secret chat key has an invalid length.");
        return new SecretChatProtectedKey(nonce, ciphertext);
    }

    private static void WriteOptionalBytes(TlBuilder writer, byte[]? value)
    {
        writer.WriteInt32(value is null ? 0 : 1);
        if (value is not null)
            writer.WriteBytes(value);
    }

    private static byte[]? ReadOptionalBytes(ref TlReader reader)
        => ReadBool(ref reader) ? reader.ReadBytes() : null;

    private static void WriteFile(TlBuilder writer, SecretChatFileInfo? file)
    {
        writer.WriteInt32(file is null ? 0 : 1);
        if (file is null)
            return;
        writer.WriteInt64(file.Id);
        writer.WriteInt64(file.AccessHash);
        writer.WriteInt64(file.Size);
        writer.WriteInt32(file.DcId);
        writer.WriteInt32(file.KeyFingerprint);
    }

    private static SecretChatFileInfo? ReadFile(ref TlReader reader)
    {
        if (!ReadBool(ref reader))
            return null;
        long id = reader.ReadInt64();
        long accessHash = reader.ReadInt64();
        long size = reader.ReadInt64();
        int dcId = reader.ReadInt32();
        int fingerprint = reader.ReadInt32();
        if (size < 0 || dcId < 0)
            throw new InvalidDataException("Encrypted file information is invalid.");
        return new SecretChatFileInfo(id, accessHash, size, dcId, fingerprint);
    }

    private static bool ReadBool(ref TlReader reader)
    {
        int value = reader.ReadInt32();
        return value switch
        {
            0 => false,
            1 => true,
            _ => throw new InvalidDataException("Secret chat snapshot contains a non-boolean value."),
        };
    }

    private static int ReadCount(ref TlReader reader, int maximum)
    {
        int count = reader.ReadInt32();
        if (count < 0 || count > maximum)
            throw new InvalidDataException($"Secret chat snapshot count {count} is out of range.");
        return count;
    }
}
