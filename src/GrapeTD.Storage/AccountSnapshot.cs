using System.Buffers.Binary;
using System.Collections.ObjectModel;
using System.Text;

namespace GrapeTD.Storage;

/// <summary>
/// One complete, versioned account snapshot. The snapshot is immutable and carries only state that
/// survives a process restart: the home DC, DC key material, salts and clock offset, confirmed
/// global and per-channel checkpoints with gap flags, and a bounded authorization-scoped peer set.
/// It never carries <c>session_id</c>, message counters, ACKs, or pending RPC.
/// </summary>
public sealed class AccountSnapshot
{
    /// <summary>Version of the snapshot payload written and accepted by this build.</summary>
    public const int CurrentVersion = 1;

    /// <summary>Smallest valid DC identifier.</summary>
    public const int MinDcId = 1;

    /// <summary>Largest valid DC identifier.</summary>
    public const int MaxDcId = 10_000;

    /// <summary>Maximum number of persisted channel checkpoints.</summary>
    public const int MaxChannels = 100_000;

    /// <summary>Maximum number of persisted peer records.</summary>
    public const int MaxPeers = 100_000;

    /// <summary>Maximum size of the application-protected DC key.</summary>
    public const int MaxProtectedKeyBytes = 1024;

    /// <summary>Maximum size of the key-wrapping salt.</summary>
    public const int MaxKeySaltBytes = 128;

    /// <summary>Maximum length, in characters, of an external protected-store reference.</summary>
    public const int MaxExternalReferenceLength = 1024;

    /// <summary>Maximum UTF-8 size of an external protected-store reference.</summary>
    public const int MaxExternalReferenceBytes = 4096;

    /// <summary>Maximum encoded snapshot payload size accepted by the decoder and stores.</summary>
    public const int MaxEncodedPayloadBytes = 8 * 1024 * 1024;

    /// <summary>Accepted magnitude of the persisted clock offset.</summary>
    public const long MaxClockOffsetSeconds = 10L * 366 * 24 * 60 * 60;

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private readonly ReadOnlyCollection<ChannelCheckpoint> _channels;
    private readonly ReadOnlyCollection<StoredPeer> _peers;

    /// <summary>Creates a snapshot, validating every value and copying both collections.</summary>
    public AccountSnapshot(
        int homeDcId,
        DcKeyData key,
        long serverSalt,
        long clockOffsetSeconds,
        GlobalCheckpoint global,
        IReadOnlyList<ChannelCheckpoint>? channels = null,
        IReadOnlyList<StoredPeer>? peers = null)
    {
        ValidateScalars(homeDcId, key, clockOffsetSeconds, global);

        var channelSource = channels ?? Array.Empty<ChannelCheckpoint>();
        var peerSource = peers ?? Array.Empty<StoredPeer>();
        if (channelSource.Count > MaxChannels)
            throw new ArgumentException("The snapshot has too many channel checkpoints.", nameof(channels));
        if (peerSource.Count > MaxPeers)
            throw new ArgumentException("The snapshot has too many peers.", nameof(peers));

        var channelCopy = new ChannelCheckpoint[channelSource.Count];
        for (int i = 0; i < channelCopy.Length; i++)
        {
            channelCopy[i] = channelSource[i];
        }

        var peerCopy = new StoredPeer[peerSource.Count];
        for (int i = 0; i < peerCopy.Length; i++)
        {
            peerCopy[i] = peerSource[i];
        }

        ValidateEntries(channelCopy, peerCopy);

        HomeDcId = homeDcId;
        DcKey = key;
        ServerSalt = serverSalt;
        ClockOffsetSeconds = clockOffsetSeconds;
        Global = global;
        _channels = Array.AsReadOnly(channelCopy);
        _peers = Array.AsReadOnly(peerCopy);
    }

    private AccountSnapshot(
        int homeDcId,
        DcKeyData key,
        long serverSalt,
        long clockOffsetSeconds,
        GlobalCheckpoint global,
        ChannelCheckpoint[] channels,
        StoredPeer[] peers)
    {
        HomeDcId = homeDcId;
        DcKey = key;
        ServerSalt = serverSalt;
        ClockOffsetSeconds = clockOffsetSeconds;
        Global = global;
        _channels = Array.AsReadOnly(channels);
        _peers = Array.AsReadOnly(peers);
    }

    /// <summary>Snapshot format version; always <see cref="CurrentVersion"/>.</summary>
    public int Version => CurrentVersion;

    /// <summary>The DC that owns the account.</summary>
    public int HomeDcId { get; }

    /// <summary>Protected DC key data, either a wrapped key or a protected-store reference.</summary>
    public DcKeyData DcKey { get; }

    /// <summary>Current MTProto server salt.</summary>
    public long ServerSalt { get; }

    /// <summary>Server clock minus local clock, in seconds.</summary>
    public long ClockOffsetSeconds { get; }

    /// <summary>Consumer-confirmed global update cursor.</summary>
    public GlobalCheckpoint Global { get; }

    /// <summary>Consumer-confirmed channel cursors, each with its own gap flag.</summary>
    public IReadOnlyList<ChannelCheckpoint> Channels => _channels;

    /// <summary>Bounded peer records, each scoped to its authorization.</summary>
    public IReadOnlyList<StoredPeer> Peers => _peers;

    internal byte[] Encode()
    {
        int size = GetEncodedSize();
        if (size > MaxEncodedPayloadBytes)
            throw new InvalidOperationException("The account snapshot exceeds the encoded size limit.");

        var buffer = new byte[size];
        int position = 0;

        WriteInt32(buffer, ref position, CurrentVersion);
        WriteInt32(buffer, ref position, HomeDcId);

        if (DcKey.IsProtected)
        {
            buffer[position++] = 1;
            var protectedKey = DcKey.ProtectedKey;
            WriteInt32(buffer, ref position, protectedKey.Length);
            protectedKey.CopyTo(buffer.AsSpan(position));
            position += protectedKey.Length;
            var keySalt = DcKey.KeySalt;
            WriteInt32(buffer, ref position, keySalt.Length);
            keySalt.CopyTo(buffer.AsSpan(position));
            position += keySalt.Length;
        }
        else
        {
            buffer[position++] = 2;
            int written = StrictUtf8.GetBytes(DcKey.ExternalReference!, buffer.AsSpan(position + 4));
            WriteInt32(buffer, ref position, written);
            position += written;
        }

        WriteInt64(buffer, ref position, ServerSalt);
        WriteInt64(buffer, ref position, ClockOffsetSeconds);
        WriteInt32(buffer, ref position, Global.Pts);
        WriteInt32(buffer, ref position, Global.Qts);
        WriteInt32(buffer, ref position, Global.Seq);
        WriteInt32(buffer, ref position, Global.Date);
        buffer[position++] = Global.HasGap ? (byte)1 : (byte)0;

        WriteInt32(buffer, ref position, _channels.Count);
        foreach (var channel in _channels)
        {
            WriteInt64(buffer, ref position, channel.ChannelId);
            WriteInt32(buffer, ref position, channel.Pts);
            buffer[position++] = (byte)((channel.HasGap ? 1 : 0) | (channel.PeerResolutionRequired ? 2 : 0) | (channel.ResetRequired ? 4 : 0));
        }

        WriteInt32(buffer, ref position, _peers.Count);
        foreach (var peer in _peers)
        {
            WriteInt64(buffer, ref position, peer.AuthorizationId);
            buffer[position++] = (byte)peer.Kind;
            WriteInt64(buffer, ref position, peer.Id);
            WriteInt64(buffer, ref position, peer.AccessHash);
            buffer[position++] = peer.IsMin ? (byte)1 : (byte)0;
        }

        if (position != size)
            throw new InvalidOperationException("The account snapshot encoder produced an unexpected size.");

        return buffer;
    }

    internal static AccountSnapshot Decode(ReadOnlySpan<byte> payload)
    {
        if (payload.Length > MaxEncodedPayloadBytes)
            throw new InvalidDataException("The encoded account snapshot exceeds the size limit.");

        try
        {
            var reader = new PayloadReader(payload);
            int version = reader.ReadInt32();
            if (version != CurrentVersion)
                throw new InvalidDataException($"Unsupported account snapshot format version {version}.");

            int homeDcId = reader.ReadInt32();
            var key = ReadKeyData(ref reader);
            long serverSalt = reader.ReadInt64();
            long clockOffsetSeconds = reader.ReadInt64();
            var global = new GlobalCheckpoint(
                reader.ReadInt32(),
                reader.ReadInt32(),
                reader.ReadInt32(),
                reader.ReadInt32(), reader.ReadBoolean());

            int channelCount = reader.ReadCount(13, MaxChannels);
            var channels = new ChannelCheckpoint[channelCount];
            for (int i = 0; i < channels.Length; i++)
            {
                long channelId = reader.ReadInt64();
                int pts = reader.ReadInt32();
                byte flags = reader.ReadByte();
                if ((flags & ~7) != 0)
                    throw new InvalidDataException("Invalid channel checkpoint flags.");
                channels[i] = new ChannelCheckpoint(channelId, pts, (flags & 1) != 0, (flags & 2) != 0, (flags & 4) != 0);
            }

            int peerCount = reader.ReadCount(26, MaxPeers);
            var peers = new StoredPeer[peerCount];
            for (int i = 0; i < peers.Length; i++)
            {
                long authorizationId = reader.ReadInt64();
                byte kindValue = reader.ReadByte();
                if (kindValue is not ((byte)PeerKind.User) and not ((byte)PeerKind.Chat) and not ((byte)PeerKind.Channel))
                    throw new InvalidDataException("The account snapshot contains an unknown peer kind.");
                long id = reader.ReadInt64();
                long accessHash = reader.ReadInt64();
                bool isMin = reader.ReadBoolean();
                peers[i] = new StoredPeer(authorizationId, (PeerKind)kindValue, id, accessHash, isMin);
            }

            reader.RequireEnd();
            ValidateScalars(homeDcId, key, clockOffsetSeconds, global);
            ValidateEntries(channels, peers);
            return new AccountSnapshot(homeDcId, key, serverSalt, clockOffsetSeconds, global, channels, peers);
        }
        catch (ArgumentException error)
        {
            throw new InvalidDataException("The account snapshot contains an invalid value.", error);
        }
    }

    private int GetEncodedSize()
    {
        int keySize;
        if (DcKey.IsProtected)
        {
            keySize = 1 + 4 + DcKey.ProtectedKey.Length + 4 + DcKey.KeySalt.Length;
        }
        else
        {
            keySize = 1 + 4 + StrictUtf8.GetByteCount(DcKey.ExternalReference!);
        }

        return 4 + 4 + keySize + 8 + 8 + 17 + 4 + (_channels.Count * 13) + 4 + (_peers.Count * 26);
    }

    private static void ValidateScalars(int homeDcId, DcKeyData key, long clockOffsetSeconds, GlobalCheckpoint global)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (homeDcId is < MinDcId or > MaxDcId)
            throw new ArgumentOutOfRangeException(nameof(homeDcId), homeDcId, "The home DC identifier is out of range.");
        if (clockOffsetSeconds is < -MaxClockOffsetSeconds or > MaxClockOffsetSeconds)
            throw new ArgumentOutOfRangeException(nameof(clockOffsetSeconds), clockOffsetSeconds, "The clock offset is out of range.");
        if (global.Pts < 0)
            throw new ArgumentOutOfRangeException(nameof(global), global, "The confirmed pts must not be negative.");
        if (global.Qts < 0)
            throw new ArgumentOutOfRangeException(nameof(global), global, "The confirmed qts must not be negative.");
        if (global.Seq < 0)
            throw new ArgumentOutOfRangeException(nameof(global), global, "The confirmed seq must not be negative.");
        if (global.Date < 0)
            throw new ArgumentOutOfRangeException(nameof(global), global, "The confirmed date must not be negative.");
    }

    private static void ValidateEntries(ReadOnlySpan<ChannelCheckpoint> channels, ReadOnlySpan<StoredPeer> peers)
    {
        var channelIds = new HashSet<long>();
        foreach (var channel in channels)
        {
            if (channel.ChannelId == 0)
                throw new ArgumentOutOfRangeException(nameof(channels), channel, "A channel identifier must not be zero.");
            if (channel.Pts < 0)
                throw new ArgumentOutOfRangeException(nameof(channels), channel, "A channel pts must not be negative.");
            if (!channelIds.Add(channel.ChannelId))
                throw new ArgumentException("The snapshot contains a duplicate channel checkpoint.", nameof(channels));
        }

        var peerKeys = new HashSet<(long AuthorizationId, PeerKind Kind, long Id)>();
        foreach (var peer in peers)
        {
            if (peer.AuthorizationId == 0)
                throw new ArgumentOutOfRangeException(nameof(peers), peer, "A peer authorization identifier must not be zero.");
            if (peer.Kind is not (PeerKind.User or PeerKind.Chat or PeerKind.Channel))
                throw new ArgumentOutOfRangeException(nameof(peers), peer, "A peer kind is invalid.");
            if (peer.Id == 0)
                throw new ArgumentOutOfRangeException(nameof(peers), peer, "A peer identifier must not be zero.");
            if (peer.AccessHash == 0)
                throw new ArgumentOutOfRangeException(nameof(peers), peer, "A peer access hash must not be zero.");
            if (!peerKeys.Add((peer.AuthorizationId, peer.Kind, peer.Id)))
                throw new ArgumentException("The snapshot contains a duplicate peer record.", nameof(peers));
        }
    }

    private static DcKeyData ReadKeyData(ref PayloadReader reader)
    {
        byte kind = reader.ReadByte();
        switch (kind)
        {
            case 1:
            {
                int keyLength = reader.ReadInt32();
                if (keyLength is < 1 or > MaxProtectedKeyBytes)
                    throw new InvalidDataException("The protected DC key length is out of range.");
                var protectedKey = reader.ReadBytes(keyLength);

                int saltLength = reader.ReadInt32();
                if (saltLength is < 1 or > MaxKeySaltBytes)
                    throw new InvalidDataException("The key salt length is out of range.");
                var keySalt = reader.ReadBytes(saltLength);

                return DcKeyData.Protected(protectedKey, keySalt);
            }

            case 2:
            {
                int referenceLength = reader.ReadInt32();
                if (referenceLength is < 1 or > MaxExternalReferenceBytes)
                    throw new InvalidDataException("The external key reference length is out of range.");

                string reference;
                try
                {
                    reference = StrictUtf8.GetString(reader.ReadBytes(referenceLength));
                }
                catch (DecoderFallbackException error)
                {
                    throw new InvalidDataException("The external key reference is not valid UTF-8.", error);
                }

                if (reference.Length > MaxExternalReferenceLength || reference.Any(char.IsControl))
                    throw new InvalidDataException("The external key reference is invalid.");
                return DcKeyData.Referenced(reference);
            }

            default:
                throw new InvalidDataException("The account snapshot contains an unknown key representation.");
        }
    }

    private static void WriteInt32(byte[] buffer, ref int position, int value)
    {
        BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(position), value);
        position += 4;
    }

    private static void WriteInt64(byte[] buffer, ref int position, long value)
    {
        BinaryPrimitives.WriteInt64LittleEndian(buffer.AsSpan(position), value);
        position += 8;
    }

    private ref struct PayloadReader
    {
        private readonly ReadOnlySpan<byte> _data;
        private int _position;

        public PayloadReader(ReadOnlySpan<byte> data)
        {
            _data = data;
            _position = 0;
        }

        private int Remaining => _data.Length - _position;

        public byte ReadByte()
        {
            Require(1);
            return _data[_position++];
        }

        public bool ReadBoolean()
        {
            byte value = ReadByte();
            return value switch
            {
                0 => false,
                1 => true,
                _ => throw new InvalidDataException("The account snapshot contains an invalid boolean value."),
            };
        }

        public int ReadInt32()
        {
            Require(4);
            int value = BinaryPrimitives.ReadInt32LittleEndian(_data.Slice(_position, 4));
            _position += 4;
            return value;
        }

        public long ReadInt64()
        {
            Require(8);
            long value = BinaryPrimitives.ReadInt64LittleEndian(_data.Slice(_position, 8));
            _position += 8;
            return value;
        }

        public ReadOnlySpan<byte> ReadBytes(int length)
        {
            if (length < 0)
                throw new InvalidDataException("The account snapshot contains a negative length.");
            Require(length);
            var bytes = _data.Slice(_position, length);
            _position += length;
            return bytes;
        }

        public int ReadCount(int minimumElementBytes, int maximum)
        {
            int count = ReadInt32();
            if (count < 0 || count > maximum)
                throw new InvalidDataException("The account snapshot contains an invalid collection count.");
            if ((long)count * minimumElementBytes > Remaining)
                throw new InvalidDataException("The account snapshot collection exceeds the remaining payload.");
            return count;
        }

        public void RequireEnd()
        {
            if (Remaining != 0)
                throw new InvalidDataException("The account snapshot contains trailing bytes.");
        }

        private void Require(int length)
        {
            if (length < 0 || length > Remaining)
                throw new InvalidDataException("The account snapshot ended inside a value.");
        }
    }
}
